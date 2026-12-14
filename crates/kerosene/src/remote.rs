//! The CLI as a client of a running server (FORMAT.md 11): the browser's
//! protocol, spoken over HTTPS with the vault's own CA. The password and
//! every key stay in this process; the server sees what it sees from a
//! browser: `K_auth`, `K_server`, sealed records and ciphertext.
//!
//! The HTTP side is deliberately small: HTTP/1.1 over one kept-alive TLS
//! connection per [`Http`], `Content-Length` or chunked bodies.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use kerosene_client::{
    BlobRef, DropIngest, Edit, Prepared, Tree, apply_drop_upload_to_edit, feed, open_drop_items_with_roster,
    tree_has_blob, verify_drop_blob_head,
};
use kerosene_crypto::secret::SecretBuf;
use kerosene_crypto::{
    BLOB_HEADER_LEN, BackupManifest, BlobDecryptor, BlobEncryptor, BlobId, CHUNK_SIZE, Ciphertext, DeviceId,
    DeviceKeyPair, DevicePublicKey, DeviceRole, DeviceRoster, DeviceRosterEntry, FileKey, LogEntry, LogEvent,
    Password, PublicParams, RecoveryKey, VaultHeader, VaultKeys, WrappedFileKey, blob_file_len,
    hash_blob_list,
};
use kerosene_vault::DeviceAuthEntry;
use kerosene_vault::seen::Seen;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use sha2::{Digest, Sha256};

use crate::secrets::anyhow_lite::{Error, Result};

fn err(msg: impl Into<String>) -> Error {
    msg.into().into()
}

/// An HTTP status other than 2xx, with the server's message.
#[derive(Debug)]
pub struct Status(pub u16, pub String);

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "server answered {}: {}", self.0, self.1)
    }
}

impl std::error::Error for Status {}

type Conn = BufReader<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>;

/// HTTPS to one server, trusting only the given CA. A clone shares the
/// session cookie and opens its own connection.
pub struct Http {
    host: String,
    port: u16,
    name: ServerName<'static>,
    config: Arc<rustls::ClientConfig>,
    connect_timeout: Option<Duration>,
    read_timeout: Duration,
    cookie: Option<String>,
    conn: Option<Box<Conn>>,
}

impl Clone for Http {
    fn clone(&self) -> Self {
        Http {
            host: self.host.clone(),
            port: self.port,
            name: self.name.clone(),
            config: Arc::clone(&self.config),
            connect_timeout: self.connect_timeout,
            read_timeout: self.read_timeout,
            cookie: self.cookie.clone(),
            conn: None,
        }
    }
}

impl Http {
    fn parse_url(url: &str) -> Result<(String, u16, ServerName<'static>)> {
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(|| err("the URL must start with https://"))?
            .trim_end_matches('/');
        let host_port = rest.split('/').next().unwrap_or(rest);
        let (host, port) = if let Some(after_open) = host_port.strip_prefix('[') {
            let (h, tail) = after_open
                .split_once(']')
                .ok_or_else(|| err("malformed IPv6 host"))?;
            let p = match tail.strip_prefix(':') {
                Some(ps) => ps.parse().map_err(|_| err("bad port"))?,
                None if tail.is_empty() => 443,
                None => return Err(err("malformed URL")),
            };
            (format!("[{h}]"), p)
        } else if let Some((h, p)) = host_port.rsplit_once(':') {
            (h.to_owned(), p.parse().map_err(|_| err("bad port"))?)
        } else {
            (host_port.to_owned(), 443)
        };
        let name = ServerName::try_from(host.trim_start_matches('[').trim_end_matches(']').to_owned())
            .map_err(|_| err("bad host name"))?;
        Ok((host, port, name))
    }

    /// `url` is `https://host:port`; `ca` the PEM CA certificate.
    pub fn new(url: &str, ca: &Path) -> Result<Http> {
        let (host, port, name) = Self::parse_url(url)?;
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(ca).map_err(|e| err(format!("{}: {e}", ca.display())))? {
            roots.add(cert.map_err(|e| err(format!("{}: {e}", ca.display())))?)?;
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Http {
            host,
            port,
            name,
            config: Arc::new(config),
            connect_timeout: None,
            read_timeout: Duration::from_secs(600),
            cookie: None,
            conn: None,
        })
    }

    /// Bootstrap-only constructor using a custom certificate verifier. Used
    /// ONLY by `kerosene trust` for the initial `/ca.crt` download before the
    /// downloaded CA is verified against the user-supplied SHA-256 fingerprint.
    pub fn new_bootstrap(
        url: &str,
        verifier: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    ) -> Result<Http> {
        let (host, port, name) = Self::parse_url(url)?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Http {
            host,
            port,
            name,
            config: Arc::new(config),
            connect_timeout: None,
            read_timeout: Duration::from_secs(600),
            cookie: None,
            conn: None,
        })
    }

    /// Sets both connect and read/write timeouts (default: no connect timeout,
    /// 600 s read timeout).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self.read_timeout = timeout;
        self
    }

    fn connect(&self) -> Result<Box<Conn>> {
        let bare = self.host.trim_start_matches('[').trim_end_matches(']');
        let tcp = if let Some(timeout) = self.connect_timeout {
            let addrs: Vec<_> = (bare, self.port).to_socket_addrs()?.collect();
            if addrs.is_empty() {
                return Err(err("could not resolve server address"));
            }
            let mut last_err = None;
            let mut connected = None;
            for addr in &addrs {
                match TcpStream::connect_timeout(addr, timeout) {
                    Ok(s) => {
                        connected = Some(s);
                        break;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            let stream = match connected {
                Some(s) => s,
                None => {
                    return Err(last_err
                        .map(Into::into)
                        .unwrap_or_else(|| err("could not connect to server address")));
                }
            };
            stream.set_write_timeout(Some(timeout))?;
            stream
        } else {
            TcpStream::connect((bare, self.port))?
        };
        tcp.set_read_timeout(Some(self.read_timeout))?;
        tcp.set_nodelay(true)?;
        let conn = rustls::ClientConnection::new(Arc::clone(&self.config), self.name.clone())?;
        Ok(Box::new(BufReader::with_capacity(
            256 * 1024,
            rustls::StreamOwned::new(conn, tcp),
        )))
    }

    /// One request; the body of a 2xx answer, else a [`Status`] error.
    pub fn request(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
        content_type: Option<&str>,
        extra: &[(&str, &str)],
    ) -> Result<Vec<u8>> {
        // A kept connection the server has since closed fails before the
        // request is read: send it again once, on a new connection.
        let reused = self.conn.is_some();
        let mut conn = match self.conn.take() {
            Some(c) => c,
            None => self.connect()?,
        };
        let (status, out, keep) = match self.exchange(&mut conn, method, path, body, content_type, extra) {
            Ok(x) => x,
            Err(Retry::Stale) if reused => {
                let mut fresh = self.connect()?;
                let x = self
                    .exchange(&mut fresh, method, path, body, content_type, extra)
                    .map_err(Retry::into_error)?;
                conn = fresh;
                x
            }
            Err(e) => return Err(e.into_error()),
        };
        if keep {
            self.conn = Some(conn);
        }
        if !(200..300).contains(&status) {
            let msg = serde_json::from_slice::<serde_json::Value>(&out)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_owned))
                .unwrap_or_else(|| String::from_utf8_lossy(&out).chars().take(200).collect());
            return Err(Box::new(Status(status, msg)));
        }
        Ok(out)
    }

    /// One request and answer on `conn`: status, body and whether the
    /// connection can carry another.
    fn exchange(
        &mut self,
        conn: &mut Conn,
        method: &str,
        path: &str,
        body: &[u8],
        content_type: Option<&str>,
        extra: &[(&str, &str)],
    ) -> std::result::Result<(u16, Vec<u8>, bool), Retry> {
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}:{}\r\nX-Kerosene: 1\r\nContent-Length: {}\r\n",
            self.host,
            self.port,
            body.len()
        );
        if let Some(t) = content_type {
            head.push_str(&format!("Content-Type: {t}\r\n"));
        }
        if let Some(c) = &self.cookie {
            head.push_str(&format!("Cookie: {c}\r\n"));
        }
        for (k, v) in extra {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        let tls = conn.get_mut();
        let sent = tls
            .write_all(head.as_bytes())
            .and_then(|()| tls.write_all(body))
            .and_then(|()| tls.flush());
        if sent.is_err() {
            return Err(Retry::Stale);
        }
        let r = conn;
        let mut line = String::new();
        match r.read_line(&mut line) {
            Ok(0) | Err(_) if line.is_empty() => return Err(Retry::Stale),
            Ok(_) => {}
            Err(e) => return Err(Retry::Fatal(e.into())),
        }
        let status: u16 = line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| Retry::Fatal(err("bad HTTP status line")))?;
        let (mut length, mut chunked, mut keep) = (None, false, true);
        loop {
            line.clear();
            if r.read_line(&mut line)? == 0 {
                return Err(Retry::Fatal(err("connection closed in the headers")));
            }
            let l = line.trim_end();
            if l.is_empty() {
                break;
            }
            let Some((k, v)) = l.split_once(':') else { continue };
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            match k.as_str() {
                "content-length" => length = Some(v.parse::<usize>().map_err(|_| err("bad Content-Length"))?),
                "transfer-encoding" => chunked = v.eq_ignore_ascii_case("chunked"),
                "connection" => keep &= !v.eq_ignore_ascii_case("close"),
                "set-cookie" => {
                    if let Some(c) = v.split(';').next().filter(|c| c.starts_with("kerosene_session=")) {
                        self.cookie = Some(c.to_owned());
                    }
                }
                _ => {}
            }
        }
        let mut out = Vec::new();
        if chunked {
            loop {
                line.clear();
                r.read_line(&mut line)?;
                let n = usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16)
                    .map_err(|_| err("bad chunk size"))?;
                if n == 0 {
                    break;
                }
                let at = out.len();
                out.resize(at + n, 0);
                r.read_exact(&mut out[at..])?;
                line.clear();
                r.read_line(&mut line)?;
            }
        } else if let Some(n) = length {
            out.resize(n, 0);
            r.read_exact(&mut out)?;
        } else {
            r.read_to_end(&mut out)?;
            keep = false;
        }
        Ok((status, out, keep))
    }

    fn json(&mut self, method: &str, path: &str, body: &str) -> Result<serde_json::Value> {
        let out = self.request(method, path, body.as_bytes(), Some("application/json"), &[])?;
        Ok(serde_json::from_slice(&out)?)
    }
}

/// Blob reads and uploads: what worker threads need, without the tree.
#[derive(Clone)]
pub struct Blobs {
    http: Http,
    keys: Arc<VaultKeys>,
}

/// A failed exchange: on a stale kept connection (nothing was answered),
/// or for good.
enum Retry {
    Stale,
    Fatal(Error),
}

impl Retry {
    fn into_error(self) -> Error {
        match self {
            Retry::Stale => err("the server closed the connection"),
            Retry::Fatal(e) => e,
        }
    }
}

impl<E: Into<Error>> From<E> for Retry {
    fn from(e: E) -> Self {
        Retry::Fatal(e.into())
    }
}

/// An unlocked session: keys, the checked tree and the server.
pub struct Remote {
    blobs: Blobs,
    tree: Tree,
    header: VaultHeader,
    roster: Option<DeviceRoster>,
    seen: Option<Seen>,
}

/// Where to remember what this client has seen, and whether an older
/// state is accepted (as for local vaults).
pub struct SeenOptions<'a> {
    pub dir: Option<&'a Path>,
    pub accept_older_state: bool,
}

impl Remote {
    /// Unlocks with the password (FORMAT.md 11.3): the public parameters
    /// are checked against the floor and what this client has seen, the
    /// header's MAC against the master key, and every record against the
    /// sealed state.
    pub fn unlock(http: Http, password: &Password, seen: SeenOptions<'_>) -> Result<Remote> {
        Self::unlock_password(http, password, None, seen)
    }

    /// Unlocks with the password and 32-byte hardware second-factor secret
    /// (FORMAT.md 14).
    pub fn unlock_with_hw(
        http: Http,
        password: &Password,
        hw_secret: &[u8; 32],
        seen: SeenOptions<'_>,
    ) -> Result<Remote> {
        Self::unlock_password(http, password, Some(hw_secret), seen)
    }

    fn unlock_password(
        mut http: Http,
        password: &Password,
        hw_secret: Option<&[u8; 32]>,
        seen: SeenOptions<'_>,
    ) -> Result<Remote> {
        let status = http.json("GET", "/api/status", "")?;
        let params = B64.decode(
            status["params"]
                .as_str()
                .ok_or_else(|| err("the server has no vault"))?,
        )?;
        let public = PublicParams::from_bytes(&params)?;
        let seen = seen
            .dir
            .map(|d| (Seen::new(d, public.vault_id()), seen.accept_older_state));
        let floor = match &seen {
            Some((s, _)) => s.kdf_floor()?,
            None => None,
        };
        public.check_floor(floor)?;
        let pk = match hw_secret {
            Some(hw) => public.derive_with_hw(password, hw)?,
            None => public.derive(password)?,
        };
        let raw_header = http.request(
            "POST",
            "/api/unlock/proof?target=password",
            pk.auth_key()?.as_slice(),
            Some("application/octet-stream"),
            &[],
        )?;
        let header = VaultHeader::parse(&raw_header)?;
        if header.vault_id() != *public.vault_id() {
            return Err(err("the server sent another vault's header"));
        }
        let keys = header.unlock_with_password_keys(&pk)?;
        http.request(
            "POST",
            "/api/unlock/key",
            keys.server_key()?.as_slice(),
            Some("application/octet-stream"),
            &[],
        )?;
        let highest = match &seen {
            Some((s, false)) => s.load()?.map(|s| s.counter),
            _ => None,
        };
        let roster_version = header.roster_digest().map_or(0, |d| d.version);
        if let Some((s, false)) = &seen {
            s.check_roster_version(roster_version)?;
        }
        let roster = if let Some(digest) = header.roster_digest() {
            let v = http.json("GET", "/api/devices/roster", "")?;
            let raw = B64.decode(
                v["roster"]
                    .as_str()
                    .ok_or_else(|| err("the server returned no device roster"))?,
            )?;
            Some(keys.open_roster(&raw, &digest)?)
        } else {
            None
        };
        let feed_bytes = http.request("GET", "/api/records.bin?since=0", &[], None, &[])?;
        let tree = Tree::load(&keys, feed::decode(&feed_bytes)?, highest)?;
        if let Some((s, false)) = &seen {
            s.check_same_counter_digest(tree.seq(), tree.state_digest())?;
        }
        let seen = seen.map(|(s, accept)| {
            if accept {
                let _ = std::fs::remove_file(s.path_for_reset());
            }
            s
        });
        if let Some(s) = &seen {
            s.raise_all(
                tree.seq(),
                Some(public.kdf()),
                roster_version,
                Some(*tree.state_digest()),
            )?;
        }
        Ok(Remote {
            blobs: Blobs {
                http,
                keys: Arc::new(keys),
            },
            tree,
            header,
            roster,
            seen,
        })
    }

    /// Panic lock with an enrolled device key (FORMAT.md 13.6): fetches a
    /// panic challenge, signs it with the action and target, and sends it.
    /// Works while the server is locked; needs no password.
    pub fn panic(
        mut http: Http,
        device: &DeviceKeyPair,
        action: kerosene_crypto::PanicAction,
        target: &DeviceId,
    ) -> Result<()> {
        let ch = http.json(
            "POST",
            "/api/panic/challenge",
            &serde_json::json!({ "device_id": device.device_id().to_string() }).to_string(),
        )?;
        let challenge: [u8; 32] = B64
            .decode(
                ch["challenge"]
                    .as_str()
                    .ok_or_else(|| err("server returned no challenge"))?,
            )?
            .try_into()
            .map_err(|_| err("bad challenge length"))?;
        let vault_id = ch["vault_id"]
            .as_str()
            .and_then(parse_hex16)
            .ok_or_else(|| err("bad vault_id"))?;
        let sig = device.sign_panic(&vault_id, &challenge, action, target)?;
        let mut body = serde_json::json!({
            "device_id": device.device_id().to_string(),
            "challenge": B64.encode(challenge),
            "action": action as u8,
            "signature": B64.encode(sig.to_bytes()),
        });
        if action == kerosene_crypto::PanicAction::LockAndBlock {
            body["target"] = serde_json::json!(target.to_string());
        }
        http.json("POST", "/api/panic", &body.to_string())?;
        Ok(())
    }

    /// Unlocks against a running server with an enrolled PQ device keypair
    /// (challenge-response Ed25519 + ML-DSA-65, then X25519 + ML-KEM-768 slot 4;
    /// FORMAT.md 13.4–13.6).
    pub fn unlock_device(mut http: Http, device: &DeviceKeyPair, seen: SeenOptions<'_>) -> Result<Remote> {
        let ch = http.json(
            "POST",
            "/api/unlock/device/challenge",
            &serde_json::json!({ "device_id": device.device_id().to_string() }).to_string(),
        )?;
        let challenge: [u8; 32] = B64
            .decode(
                ch["challenge"]
                    .as_str()
                    .ok_or_else(|| err("server returned no challenge"))?,
            )?
            .try_into()
            .map_err(|_| err("bad challenge length"))?;
        let vault_id_hex = ch["vault_id"]
            .as_str()
            .ok_or_else(|| err("server returned no vault_id"))?;
        let vault_id = parse_hex16(vault_id_hex).ok_or_else(|| err("bad vault_id"))?;
        let sig = device.sign_unlock_challenge(&vault_id, &challenge)?;
        let prove = http.json(
            "POST",
            "/api/unlock/device",
            &serde_json::json!({
                "device_id": device.device_id().to_string(),
                "challenge": B64.encode(challenge),
                "signature": B64.encode(sig.to_bytes()),
            })
            .to_string(),
        )?;
        let header_bytes = B64.decode(
            prove["header"]
                .as_str()
                .ok_or_else(|| err("server returned no header"))?,
        )?;
        let header = VaultHeader::parse(&header_bytes)?;
        if header.vault_id() != vault_id {
            return Err(err("the server sent another vault's header"));
        }
        let public = header
            .public_params()
            .ok_or_else(|| err("the header has no password slot"))?;
        let seen = seen
            .dir
            .map(|d| (Seen::new(d, &vault_id), seen.accept_older_state));
        let floor = match &seen {
            Some((s, _)) => s.kdf_floor()?,
            None => None,
        };
        public.check_floor(floor)?;
        let keys = header.unlock_with_device(device)?;
        let roster_version = header.roster_digest().map_or(0, |d| d.version);
        if let Some((s, false)) = &seen {
            s.check_roster_version(roster_version)?;
        }
        let roster = if let Some(digest) = header.roster_digest() {
            let raw = B64.decode(
                prove["roster"]
                    .as_str()
                    .ok_or_else(|| err("the server returned no device roster"))?,
            )?;
            Some(keys.open_roster(&raw, &digest)?)
        } else {
            None
        };
        http.request(
            "POST",
            "/api/unlock/key",
            keys.server_key()?.as_slice(),
            Some("application/octet-stream"),
            &[],
        )?;
        let highest = match &seen {
            Some((s, false)) => s.load()?.map(|s| s.counter),
            _ => None,
        };
        let feed_bytes = http.request("GET", "/api/records.bin?since=0", &[], None, &[])?;
        let tree = Tree::load(&keys, feed::decode(&feed_bytes)?, highest)?;
        if let Some((s, false)) = &seen {
            s.check_same_counter_digest(tree.seq(), tree.state_digest())?;
        }
        let seen = seen.map(|(s, accept)| {
            if accept {
                let _ = std::fs::remove_file(s.path_for_reset());
            }
            s
        });
        if let Some(s) = &seen {
            s.raise_all(
                tree.seq(),
                Some(public.kdf()),
                roster_version,
                Some(*tree.state_digest()),
            )?;
        }
        Ok(Remote {
            blobs: Blobs {
                http,
                keys: Arc::new(keys),
            },
            tree,
            header,
            roster,
            seen,
        })
    }

    pub fn header(&self) -> &VaultHeader {
        &self.header
    }

    pub fn roster(&self) -> Option<&DeviceRoster> {
        self.roster.as_ref()
    }

    /// Device IDs currently blocked by a panic lock on this server.
    pub fn blocked(&mut self) -> Result<Vec<DeviceId>> {
        let v = self.blobs.http.json("GET", "/api/devices/blocked", "")?;
        v["blocked"]
            .as_array()
            .ok_or_else(|| err("server returned no blocked list"))?
            .iter()
            .map(|x| {
                x.as_str()
                    .and_then(|s| DeviceId::from_hex(s).ok())
                    .ok_or_else(|| err("bad blocked device ID"))
            })
            .collect()
    }

    /// Keeps a blocked device: lifts the block without revoking it.
    pub fn unblock(&mut self, id: &DeviceId) -> Result<bool> {
        let v = self.blobs.http.json(
            "POST",
            "/api/devices/unblock",
            &serde_json::json!({ "device_id": id.to_string() }).to_string(),
        )?;
        Ok(v["was_blocked"].as_bool().unwrap_or(false))
    }

    /// Triggers an online snapshot on the server's configured `--backup-dir`
    /// (`POST /api/backup/snapshot`).
    pub fn backup_snapshot(&mut self) -> Result<serde_json::Value> {
        self.blobs.http.json("POST", "/api/backup/snapshot", "")
    }

    /// Verifies and signs every pending (unsigned) backup manifest on the
    /// server (`GET /api/backup/pending` -> verify state & blob list ->
    /// `POST /api/backup/sign`). Returns the counters signed.
    pub fn sign_pending_backups(&mut self) -> Result<Vec<u64>> {
        let v = self.blobs.http.json("GET", "/api/backup/pending", "")?;
        let Some(items) = v["pending"].as_array() else {
            return Ok(Vec::new());
        };
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let epoch = self.header.vault_sign_key().map_or(1, |k| k.epoch);
        let kp = self.blobs.keys.vault_sign_keypair(epoch)?;
        let mut signed = Vec::new();
        for item in items {
            let m_b64 = item["manifest"]
                .as_str()
                .ok_or_else(|| err("pending backup missing manifest"))?;
            let mut manifest = BackupManifest::parse(&B64.decode(m_b64)?)?;
            if manifest.vault_id != *self.blobs.keys.vault_id() {
                return Err(err("pending backup belongs to another vault"));
            }
            let state_digest = if manifest.state_counter == self.tree.seq() {
                check_tree_blobs_match(&self.tree, &manifest)?;
                *self.tree.state_digest()
            } else {
                // Vault moved on after the scheduled snapshot: fetch and verify
                // that snapshot's records and header under our keys.
                let feed_bytes = self.blobs.http.request(
                    "GET",
                    &format!("/api/backup/pending/{}/records.bin", manifest.state_counter),
                    &[],
                    None,
                    &[],
                )?;
                let hdr_bytes = self.blobs.http.request(
                    "GET",
                    &format!("/api/backup/pending/{}/header", manifest.state_counter),
                    &[],
                    None,
                    &[],
                )?;
                let hdr_sha: [u8; 32] = Sha256::digest(&hdr_bytes).into();
                if hdr_sha != manifest.header_sha256 {
                    return Err(err("pending backup header hash mismatch"));
                }
                let mut hdr = VaultHeader::parse(&hdr_bytes)?;
                if hdr.vault_id() != manifest.vault_id {
                    return Err(err("pending backup header vault mismatch"));
                }
                // Check header MAC via no-op remove_device_slot.
                hdr.remove_device_slot(&self.blobs.keys, &DeviceId::from_bytes([0u8; 16]))?;
                let snap_tree = Tree::load(&self.blobs.keys, feed::decode(&feed_bytes)?, None)?;
                if snap_tree.seq() != manifest.state_counter {
                    return Err(err("pending backup state counter mismatch"));
                }
                check_tree_blobs_match(&snap_tree, &manifest)?;
                *snap_tree.state_digest()
            };
            manifest.state_digest = state_digest;
            let sig = kp.sign_manifest(&manifest)?;
            let body = serde_json::json!({
                "counter": manifest.state_counter,
                "state_digest": B64.encode(state_digest),
                "signature": B64.encode(sig.to_bytes()),
            })
            .to_string();
            self.blobs.http.json("POST", "/api/backup/sign", &body)?;
            signed.push(manifest.state_counter);
        }
        Ok(signed)
    }

    /// Pulls a complete signed backup generation from the running server into
    /// a local backup directory `dest` (`kerosene backup DEST --url URL`).
    pub fn backup_to_local(
        &mut self,
        dest: &Path,
        keep: usize,
        progress: &mut dyn FnMut(&kerosene_vault::BackupReport),
    ) -> Result<kerosene_vault::BackupReport> {
        let feed_bytes = self
            .blobs
            .http
            .request("GET", "/api/records.bin?since=0", &[], None, &[])?;
        let tree = Tree::load(
            &self.blobs.keys,
            feed::decode(&feed_bytes)?,
            Some(self.tree.seq()),
        )?;
        let snap = feed::decode(&feed_bytes)?;
        let state_digest = *tree.state_digest();

        let (roster_raw, auth_entries) = if let Some(digest) = self.header.roster_digest() {
            let v = self.blobs.http.json("GET", "/api/devices/roster", "")?;
            let raw = B64.decode(
                v["roster"]
                    .as_str()
                    .ok_or_else(|| err("the server returned no device roster"))?,
            )?;
            let r = self.blobs.keys.open_roster(&raw, &digest)?;
            let auth = DeviceAuthEntry::from_roster(&r);
            (Some(raw), auth)
        } else {
            (None, Vec::new())
        };

        let mut http = self.blobs.http.clone();
        let report = kerosene_vault::write_remote_backup(
            dest,
            keep,
            &self.header,
            roster_raw.as_deref(),
            &auth_entries,
            &snap,
            &self.blobs.keys,
            state_digest,
            &mut |blob_id, dst_path| {
                let bytes = http
                    .request("GET", &format!("/api/blobs/{blob_id}"), &[], None, &[])
                    .map_err(|_| kerosene_vault::Error::Corrupt("failed to download blob for backup"))?;
                use std::os::unix::fs::OpenOptionsExt as _;
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(dst_path)
                    .map_err(|e| kerosene_vault::Error::Io {
                        context: "create remote backup blob",
                        source: e,
                    })?;
                std::io::Write::write_all(&mut f, &bytes).map_err(|e| kerosene_vault::Error::Io {
                    context: "write remote backup blob",
                    source: e,
                })?;
                Ok(())
            },
            progress,
        )?;
        Ok(report)
    }

    /// Rotates the recovery phrase on the running server (FORMAT.md 11.3):
    /// fetches the current header with `K_auth_pw`, checks it opens to this
    /// session's keys, rotates the recovery slot and verifier client-side, and
    /// `PUT`s the new header with `base = SHA-256(current_header)`. Retries
    /// once on `409 Conflict` so a concurrent device enrollment or revocation
    /// is never overwritten.
    pub fn rotate_recovery(
        &mut self,
        password: &Password,
        hw_secret: Option<&[u8; 32]>,
    ) -> Result<RecoveryKey> {
        let params = self
            .header
            .public_params()
            .ok_or_else(|| err("the header has no password slot"))?;
        let pk = match hw_secret {
            Some(hw) => params.derive_with_hw(password, hw)?,
            None => params.derive(password)?,
        };
        let auth = pk.auth_key()?;
        let mut rng = kerosene_client::os_rng();
        for attempt in 0..2 {
            let cur_hdr_bytes = self.blobs.http.request(
                "POST",
                "/api/header/current",
                auth.as_slice(),
                Some("application/octet-stream"),
                &[],
            )?;
            let base: [u8; 32] = Sha256::digest(&cur_hdr_bytes).into();
            let mut header = VaultHeader::parse(&cur_hdr_bytes)?;
            let opened = header
                .unlock_with_password_keys(&pk)
                .map_err(|_| err("the server's header failed a check"))?;
            if opened.server_key()?.as_slice() != self.blobs.keys.server_key()?.as_slice() {
                return Err(err("the server's header failed a check"));
            }
            let recovery = header.rotate_recovery(&mut rng, &self.blobs.keys)?;
            let body = serde_json::json!({
                "header": B64.encode(header.to_bytes().as_bytes()),
                "base": B64.encode(base),
                "target": "password",
                "auth": B64.encode(auth.as_slice()),
            })
            .to_string();
            match self.blobs.http.json("PUT", "/api/header", &body) {
                Ok(_) => {
                    self.header = header;
                    let _ = self.append_log_entries(&[LogEntry {
                        time: now_ms(),
                        event: LogEvent::RecoveryRotated,
                        device_id: [0; 16],
                        detail: 0,
                    }]);
                    return Ok(recovery);
                }
                Err(e) if attempt == 0 && matches!(e.downcast_ref::<Status>(), Some(Status(409, _))) => {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    /// Enrolls a device on the running server (requires the vault password
    /// to authorize replacing `vault.header`).
    pub fn enroll_device(
        &mut self,
        password: &Password,
        public: DevicePublicKey,
        name: String,
        role: DeviceRole,
        can_unlock: bool,
    ) -> Result<DeviceRoster> {
        let params = self
            .header
            .public_params()
            .ok_or_else(|| err("the header has no password slot"))?;
        let pk = params.derive(password)?;
        let cur_hdr_bytes = self.blobs.http.request(
            "POST",
            "/api/header/current",
            pk.auth_key()?.as_slice(),
            Some("application/octet-stream"),
            &[],
        )?;
        let mut header = VaultHeader::parse(&cur_hdr_bytes)?;
        let mut roster = if let Some(digest) = header.roster_digest() {
            let v = self.blobs.http.json("GET", "/api/devices/roster", "")?;
            let raw = B64.decode(
                v["roster"]
                    .as_str()
                    .ok_or_else(|| err("the server returned no device roster"))?,
            )?;
            let mut r = self.blobs.keys.open_roster(&raw, &digest)?;
            r.version = r
                .version
                .checked_add(1)
                .ok_or_else(|| err("roster version overflow"))?;
            r
        } else {
            DeviceRoster::new(1)?
        };
        let device_id = public.device_id;
        roster.upsert(DeviceRosterEntry {
            public: public.clone(),
            role,
            can_unlock,
            created: now_ms(),
            name,
        })?;
        let mut rng = kerosene_client::os_rng();
        let (sealed_roster, digest) = self.blobs.keys.seal_roster(&mut rng, &roster)?;
        if can_unlock {
            header.put_device_slot(&mut rng, &self.blobs.keys, &public)?;
        } else {
            header.remove_device_slot(&self.blobs.keys, &device_id)?;
        }
        header.set_roster_digest(&self.blobs.keys, digest)?;
        self.push_devices(
            &header,
            sealed_roster.as_bytes(),
            &roster,
            pk.auth_key()?.as_slice(),
        )?;
        self.header = header;
        self.roster = Some(roster.clone());
        if let Some(s) = &self.seen {
            s.raise_all(self.tree.seq(), None, digest.version, None)?;
        }
        let _ = self.append_log_entries(&[LogEntry {
            time: now_ms(),
            event: LogEvent::DeviceEnrolled,
            device_id: *device_id.as_bytes(),
            detail: role as u64,
        }]);
        Ok(roster)
    }

    /// Revokes a device on the running server (requires the vault password).
    pub fn revoke_device(
        &mut self,
        password: &Password,
        device_id: &DeviceId,
    ) -> Result<(bool, DeviceRoster)> {
        let params = self
            .header
            .public_params()
            .ok_or_else(|| err("the header has no password slot"))?;
        let pk = params.derive(password)?;
        let cur_hdr_bytes = self.blobs.http.request(
            "POST",
            "/api/header/current",
            pk.auth_key()?.as_slice(),
            Some("application/octet-stream"),
            &[],
        )?;
        let mut header = VaultHeader::parse(&cur_hdr_bytes)?;
        let Some(old_digest) = header.roster_digest() else {
            return Ok((false, DeviceRoster::new(1)?));
        };
        let v = self.blobs.http.json("GET", "/api/devices/roster", "")?;
        let raw = B64.decode(
            v["roster"]
                .as_str()
                .ok_or_else(|| err("the server returned no device roster"))?,
        )?;
        let mut roster = self.blobs.keys.open_roster(&raw, &old_digest)?;
        if !roster.remove(device_id) {
            return Ok((false, roster));
        }
        roster.version = roster
            .version
            .checked_add(1)
            .ok_or_else(|| err("roster version overflow"))?;
        let mut rng = kerosene_client::os_rng();
        let (sealed_roster, digest) = self.blobs.keys.seal_roster(&mut rng, &roster)?;
        header.remove_device_slot(&self.blobs.keys, device_id)?;
        header.set_roster_digest(&self.blobs.keys, digest)?;
        self.push_devices(
            &header,
            sealed_roster.as_bytes(),
            &roster,
            pk.auth_key()?.as_slice(),
        )?;
        self.header = header;
        self.roster = Some(roster.clone());
        if let Some(s) = &self.seen {
            s.raise_all(self.tree.seq(), None, digest.version, None)?;
        }
        let _ = self.append_log_entries(&[LogEntry {
            time: now_ms(),
            event: LogEvent::DeviceRevoked,
            device_id: *device_id.as_bytes(),
            detail: 0,
        }]);
        Ok((true, roster))
    }

    fn push_devices(
        &mut self,
        header: &VaultHeader,
        sealed_roster: &[u8],
        roster: &DeviceRoster,
        auth_proof: &[u8],
    ) -> Result<()> {
        let auth: Vec<serde_json::Value> = DeviceAuthEntry::from_roster(roster)
            .into_iter()
            .map(|e| {
                serde_json::json!({
                    "device_id": e.device_id.to_string(),
                    "role": e.role as u8,
                    "pk_ed": B64.encode(e.pk_ed),
                    "pk_mldsa": B64.encode(&e.pk_mldsa[..]),
                })
            })
            .collect();
        let body = serde_json::json!({
            "header": B64.encode(header.to_bytes().as_bytes()),
            "roster": B64.encode(sealed_roster),
            "auth": auth,
            "target": "password",
            "auth_proof": B64.encode(auth_proof),
        })
        .to_string();
        self.blobs.http.json("PUT", "/api/devices/roster", &body)?;
        Ok(())
    }

    pub fn tree(&self) -> &Tree {
        &self.tree
    }

    /// Resolves a 16-byte device ID to its enrolled name from the verified roster.
    pub fn device_name(&self, id: &[u8; 16]) -> Option<&str> {
        let dev_id = DeviceId::from_bytes(*id);
        self.roster
            .as_ref()
            .and_then(|r| r.get(&dev_id))
            .map(|e| e.name.as_str())
    }

    /// Appends activity log entries directly into the sealed log pages.
    pub fn append_log_entries(&mut self, entries: &[LogEntry]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        self.change(&mut |e| e.append_log_entries(entries))
    }

    fn check_remote_drop_blob(&mut self, blob: &BlobId, exact_size: u64) -> bool {
        let Ok(v) = self
            .blobs
            .http
            .json("GET", &format!("/api/drop/blobs/{blob}/head"), "")
        else {
            return false;
        };
        let Some(len) = v["length"].as_u64() else {
            return false;
        };
        let Some(hdr_b64) = v["header"].as_str() else {
            return false;
        };
        let Ok(hdr_vec) = B64.decode(hdr_b64) else {
            return false;
        };
        let Ok(hdr): std::result::Result<[u8; BLOB_HEADER_LEN], _> = hdr_vec.try_into() else {
            return false;
        };
        verify_drop_blob_head(blob, exact_size, &hdr, len)
    }

    /// Fetches all pending drop items from the server, ingests kind-2 locked
    /// background photo uploads (one write per item, adopting blobs from
    /// `drop/blobs/`), appends decoded server events and upload activity
    /// entries to the sealed log pages, and deletes consumed/rejected items.
    pub fn ingest_drop(&mut self) -> Result<DropIngest> {
        let listed = self.blobs.http.json("GET", "/api/drop", "")?;
        let Some(arr) = listed["items"].as_array() else {
            return Ok(DropIngest::default());
        };
        if arr.is_empty() {
            return Ok(DropIngest::default());
        }
        let mut raw = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(id_str) = item["id"].as_str() else {
                continue;
            };
            let Ok(id) = BlobId::from_hex(id_str) else {
                continue;
            };
            match self
                .blobs
                .http
                .request("GET", &format!("/api/drop/{id_str}"), &[], None, &[])
            {
                Ok(bytes) => raw.push((id, bytes)),
                Err(e) if matches!(e.downcast_ref::<Status>(), Some(Status(404, _))) => continue,
                Err(e) => return Err(e),
            }
        }
        if raw.is_empty() {
            return Ok(DropIngest::default());
        }
        let mut full = open_drop_items_with_roster(&self.blobs.keys, self.roster.as_ref(), &raw, now_ms());
        let mut extra_entries = Vec::new();
        let mut ingested_by: std::collections::HashMap<[u8; 16], u64> = std::collections::HashMap::new();
        for item in full.uploads {
            let up = &item.upload;
            if tree_has_blob(&self.tree, &up.blob) {
                full.delete_ids.push(item.item_id);
                continue;
            }
            let main_ok = self.check_remote_drop_blob(&up.blob, up.size);
            let thumb_ok = match &up.thumb {
                Some((tb, _, tsize)) => self.check_remote_drop_blob(tb, *tsize),
                None => true,
            };
            if !main_ok || !thumb_ok {
                extra_entries.push(LogEntry {
                    time: now_ms(),
                    event: LogEvent::DropUploadRejected,
                    device_id: *up.device_id.as_bytes(),
                    detail: kerosene_crypto::drop_reject_reason::BAD_BLOB,
                });
                full.delete_ids.push(item.item_id);
                full.delete_blobs.extend(up.blob_ids());
                continue;
            }
            let photos_root = self.tree.photos_root();
            let keys = Arc::clone(&self.blobs.keys);
            let res = self.change(&mut |e| {
                apply_drop_upload_to_edit(&keys, &mut kerosene_client::os_rng(), e, &photos_root, up)
                    .map(|_| ())
            });
            match res {
                Ok(()) => {
                    let _ = self.blobs.http.json(
                        "POST",
                        "/api/drop/delete",
                        &serde_json::json!({ "ids": [item.item_id.to_string()] }).to_string(),
                    );
                    *ingested_by.entry(*up.device_id.as_bytes()).or_insert(0) += 1;
                }
                Err(_) => {
                    extra_entries.push(LogEntry {
                        time: now_ms(),
                        event: LogEvent::DropUploadRejected,
                        device_id: *up.device_id.as_bytes(),
                        detail: kerosene_crypto::drop_reject_reason::BAD_BLOB,
                    });
                    full.delete_ids.push(item.item_id);
                    full.delete_blobs.extend(up.blob_ids());
                }
            }
        }
        for (dev, count) in ingested_by {
            extra_entries.push(LogEntry {
                time: now_ms(),
                event: LogEvent::DropUploadIngested,
                device_id: dev,
                detail: count,
            });
        }
        full.entries.extend(extra_entries);
        if !full.entries.is_empty() {
            self.append_log_entries(&full.entries)?;
        }
        if !full.delete_ids.is_empty() || !full.delete_blobs.is_empty() {
            let ids: Vec<String> = full.delete_ids.iter().map(ToString::to_string).collect();
            let blobs: Vec<String> = full.delete_blobs.iter().map(ToString::to_string).collect();
            self.blobs.http.json(
                "POST",
                "/api/drop/delete",
                &serde_json::json!({ "ids": ids, "blobs": blobs }).to_string(),
            )?;
        }
        Ok(DropIngest {
            entries: full.entries,
            delete_ids: full.delete_ids,
            failed_unlocks: full.failed_unlocks,
            skipped: full.skipped,
        })
    }

    /// A handle for reading and uploading blobs from another thread.
    pub fn blobs(&self) -> Blobs {
        self.blobs.clone()
    }

    /// Takes in what changed on the server since the tree's change number.
    pub fn refresh(&mut self) -> Result<()> {
        let path = format!("/api/records.bin?since={}", self.tree.seq());
        let delta = self.blobs.http.request("GET", &path, &[], None, &[])?;
        self.tree.apply_delta(&self.blobs.keys, feed::decode(&delta)?)?;
        Ok(())
    }

    /// Makes a change and sends it; on a conflict, catches up and makes it
    /// again from the new state.
    pub fn change(&mut self, f: &mut dyn FnMut(&mut Edit<'_>) -> kerosene_client::Result<()>) -> Result<()> {
        for _ in 0..8 {
            let prepared: Prepared = {
                let mut edit = self.tree.edit(now_ms());
                f(&mut edit)?;
                if edit.is_empty() {
                    return Ok(());
                }
                edit.finish(&self.blobs.keys, &mut kerosene_client::os_rng())?
            };
            match self
                .blobs
                .http
                .json("POST", "/api/write", &prepared.write.to_json())
            {
                Ok(v) => {
                    let seq = v["seq"]
                        .as_u64()
                        .ok_or_else(|| err("the write answer has no seq"))?;
                    self.tree.commit(prepared, seq)?;
                    if let Some(s) = &self.seen {
                        s.raise_all(seq, None, 0, Some(*self.tree.state_digest()))?;
                    }
                    return Ok(());
                }
                Err(e) if e.downcast_ref::<Status>().is_some_and(|s| s.0 == 409) => self.refresh()?,
                Err(e) => return Err(e),
            }
        }
        Err(err("the vault kept changing; try again"))
    }
}

impl Blobs {
    /// A reader for a file's blob of `size` plaintext bytes.
    pub fn reader(&mut self, blob: &BlobRef, size: u64) -> Result<BlobRead> {
        let fk = self.keys.unwrap_file_key(&blob.key, &blob.id)?;
        let header = self.range(&blob.id, 0, BLOB_HEADER_LEN as u64)?;
        let dec = BlobDecryptor::with_exact_len(&fk, &blob.id, &header, blob.len, size)?;
        Ok(BlobRead {
            blob: blob.id,
            dec,
            chunk: SecretBuf::new(CHUNK_SIZE)?,
            cached: None,
        })
    }

    fn range(&mut self, blob: &BlobId, start: u64, end: u64) -> Result<Vec<u8>> {
        let range = format!("bytes={start}-{}", end - 1);
        let b = self.http.request(
            "GET",
            &format!("/api/blobs/{blob}"),
            &[],
            None,
            &[("Range", &range)],
        )?;
        if b.len() as u64 != end - start {
            return Err(err("short blob read"));
        }
        Ok(b)
    }

    /// Seals `data` as a new padded blob and uploads it in one part.
    /// Returns the blob and its file key, for a node to take.
    pub fn upload(&mut self, data: &[u8]) -> Result<(BlobId, FileKey)> {
        let mut rng = kerosene_client::os_rng();
        let blob = BlobId::generate(&mut rng);
        let key = FileKey::generate(&mut rng)?;
        let mut ct = Ciphertext::new();
        let mut enc = BlobEncryptor::new_padded(&key, &blob, data.len() as u64, &mut ct)?;
        enc.update(data, &mut ct)?;
        enc.finish(&mut ct)?;
        debug_assert_eq!(ct.len() as u64, blob_file_len(data.len() as u64, true));
        let v = self.http.json(
            "POST",
            "/api/uploads",
            &serde_json::json!({ "blob": blob.to_string(), "length": ct.len() }).to_string(),
        )?;
        let id = v["id"].as_str().ok_or_else(|| err("no upload ID"))?.to_owned();
        self.http.request(
            "PATCH",
            &format!("/api/uploads/{id}"),
            ct.as_bytes(),
            Some("application/octet-stream"),
            &[("Upload-Offset", "0")],
        )?;
        Ok((blob, key))
    }

    /// Wraps a new blob's file key for a record.
    pub fn wrap(&self, key: &FileKey, blob: &BlobId) -> WrappedFileKey {
        self.keys.wrap_file_key(&mut kerosene_client::os_rng(), key, blob)
    }
}

/// Plaintext reads from one blob, a group of chunks per request.
pub struct BlobRead {
    blob: BlobId,
    dec: BlobDecryptor,
    chunk: SecretBuf,
    /// The last group read: its first plaintext offset and bytes.
    cached: Option<(u64, Vec<u8>)>,
}

/// Chunks fetched per request: 1 MiB of plaintext.
const GROUP: u64 = 16;

impl BlobRead {
    /// Exact plaintext size.
    pub fn size(&self) -> u64 {
        self.dec.exact_len()
    }

    /// Fills `buf` from plaintext `offset`; short only at the end.
    pub fn read_at(&mut self, remote: &mut Blobs, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let mut done = 0;
        while done < buf.len() {
            let at = offset + done as u64;
            if at >= self.size() {
                break;
            }
            let hit = self
                .cached
                .as_ref()
                .filter(|(start, b)| at >= *start && at < start + b.len() as u64);
            if hit.is_none() {
                self.fill(remote, at)?;
            }
            let (start, bytes) = self.cached.as_ref().expect("just filled");
            let from = (at - start) as usize;
            let n = (bytes.len() - from).min(buf.len() - done);
            buf[done..done + n].copy_from_slice(&bytes[from..from + n]);
            done += n;
        }
        Ok(done)
    }

    fn fill(&mut self, remote: &mut Blobs, at: u64) -> Result<()> {
        let l = self.dec.layout();
        let first = l.chunk_for_offset(at);
        let last = (first + GROUP - 1).min(l.chunk_count().saturating_sub(1));
        let (start, _) = l.chunk_range(first);
        let (off, len) = l.chunk_range(last);
        let sealed = remote.range(&self.blob, start, off + len as u64)?;
        if let Some((_, old)) = self.cached.as_mut() {
            old.fill(0);
        }
        let mut out = Vec::with_capacity(((last - first + 1) * CHUNK_SIZE as u64) as usize);
        let mut pos = 0usize;
        for i in first..=last {
            let (_, n) = l.chunk_range(i);
            self.dec.open_chunk(i, &sealed[pos..pos + n], &mut self.chunk)?;
            out.extend_from_slice(self.chunk.as_slice());
            pos += n;
        }
        self.chunk.clear();
        // Padding past the exact size is not plaintext.
        let base = first * CHUNK_SIZE as u64;
        out.truncate((self.size() - base).min(out.len() as u64) as usize);
        self.cached = Some((base, out));
        Ok(())
    }
}

impl Drop for BlobRead {
    fn drop(&mut self) {
        if let Some((_, b)) = self.cached.as_mut() {
            b.fill(0);
        }
    }
}

fn check_tree_blobs_match(tree: &Tree, manifest: &BackupManifest) -> Result<()> {
    let mut blobs = Vec::new();
    for (_, e) in tree.iter() {
        if let Some(b) = &e.blob {
            blobs.push((b.id, b.len));
        }
        for d in &e.derivatives {
            blobs.push((d.blob.id, d.blob.len));
        }
    }
    let (count, sha) = hash_blob_list(&blobs)?;
    if count != manifest.blob_count || sha != manifest.blobs_sha256 {
        return Err(err("pending backup blob list does not match verified records"));
    }
    Ok(())
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

fn parse_hex16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}
