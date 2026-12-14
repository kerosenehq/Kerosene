//! Canary helper for locked camera-roll drop uploads (`FORMAT.md` section 16.5).
//!
//! Opens an enrolled `role = 3` uploader keyfile, authenticates a locked drop
//! session against `kerosene serve`, uploads a padded STREAM photo and
//! thumbnail whose filename, EXIF camera and plaintext contents carry the
//! canary marker, seals and submits the kind-2 drop item, and prints the two
//! random 32-byte `FileKey`s in hex (and never the marker) so `tools/canary.sh`
//! can scan the locked server's memory for them.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::fd::FromRawFd;
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use kerosene_crypto::secret::{LockPolicy, set_lock_policy};
use kerosene_crypto::{
    BlobEncryptor, BlobId, Ciphertext, DeviceKeyPair, DropUpload, FileKey, MediaKind, Password, VaultHeader,
    seal_drop_upload,
};
use rand_core::{TryCryptoRng, TryRng};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

/// Canary-only RNG wrapper that forwards to `os_rng()` while recording the
/// generated 32-byte `FileKey` bytes so `tools/canary.sh` can scan locked
/// server memory for them without exposing raw key access in `kerosene-crypto`.
struct RecordingRng {
    captured: Vec<u8>,
}

impl RecordingRng {
    fn new() -> Self {
        Self { captured: Vec::new() }
    }
}

impl TryRng for RecordingRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let mut rng = kerosene_client::os_rng();
        rand_core::Rng::fill_bytes(&mut rng, dst);
        self.captured.extend_from_slice(dst);
        Ok(())
    }
}

impl TryCryptoRng for RecordingRng {}

fn parse_pem_certs(pem: &[u8]) -> Vec<CertificateDer<'static>> {
    let text = String::from_utf8_lossy(pem);
    let mut out = Vec::new();
    let mut in_block = false;
    let mut b64 = String::new();
    for line in text.lines() {
        let t = line.trim();
        if t == "-----BEGIN CERTIFICATE-----" {
            in_block = true;
            b64.clear();
        } else if t == "-----END CERTIFICATE-----" && in_block {
            in_block = false;
            let der = B64.decode(&b64).expect("decode CA cert PEM");
            out.push(CertificateDer::from(der));
        } else if in_block {
            b64.push_str(t);
        }
    }
    assert!(!out.is_empty(), "no certificates found in CA PEM");
    out
}

fn tls_client(ca_pem: &[u8]) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for cert in parse_pem_certs(ca_pem) {
        roots.add(cert).expect("add CA cert");
    }
    Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

fn http_request(
    cfg: &Arc<ClientConfig>,
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, Vec<u8>) {
    let tcp = TcpStream::connect((host, port)).expect("connect to server");
    let server_name = ServerName::try_from(host.to_owned()).expect("server name");
    let conn = ClientConnection::new(Arc::clone(cfg), server_name).expect("tls client");
    let mut tls = StreamOwned::new(conn, tcp);

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nX-Kerosene: 1\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    tls.write_all(req.as_bytes()).expect("write request head");
    if !body.is_empty() {
        tls.write_all(body).expect("write request body");
    }
    tls.flush().expect("flush request");

    let mut resp = Vec::new();
    let _ = tls.read_to_end(&mut resp);
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header boundary");
    let head = std::str::from_utf8(&resp[..split]).expect("HTTP response utf-8");
    let status: u16 = head
        .lines()
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("parse status code");
    let raw_body = &resp[split + 4..];
    let is_chunked = head.lines().any(|l| {
        l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked")
    });
    let body_out = if is_chunked {
        decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };
    (status, body_out)
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let len_str = std::str::from_utf8(&data[..pos]).expect("chunk size").trim();
        let len =
            usize::from_str_radix(len_str.split(';').next().unwrap_or("0"), 16).expect("parse chunk hex");
        data = &data[pos + 2..];
        if len == 0 {
            break;
        }
        out.extend_from_slice(&data[..len]);
        data = &data[len + 2..];
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn upload_blob(
    cfg: &Arc<ClientConfig>,
    host: &str,
    port: u16,
    token: &str,
    plain: &[u8],
) -> (BlobId, FileKey, String) {
    let mut rng = kerosene_client::os_rng();
    let blob = BlobId::generate(&mut rng);
    let mut rec = RecordingRng::new();
    let fk = FileKey::generate(&mut rec).expect("generate file key");
    assert_eq!(rec.captured.len(), 32, "expected 32-byte file key");
    let fk_hex = hex(&rec.captured);
    let mut ct = Ciphertext::new();
    let mut enc = BlobEncryptor::new_padded(&fk, &blob, plain.len() as u64, &mut ct).expect("enc init");
    enc.update(plain, &mut ct).expect("enc update");
    enc.finish(&mut ct).expect("enc finish");

    let create_body = serde_json::json!({
        "blob": blob.to_string(),
        "length": ct.len() as u64,
    })
    .to_string();
    let (st, resp) = http_request(
        cfg,
        host,
        port,
        "POST",
        "/api/drop/uploads",
        &[("Content-Type", "application/json"), ("X-Drop-Token", token)],
        create_body.as_bytes(),
    );
    assert!(
        st == 200 || st == 201,
        "POST /api/drop/uploads failed ({st}): {}",
        String::from_utf8_lossy(&resp)
    );
    let v: serde_json::Value = serde_json::from_slice(&resp).expect("parse upload JSON");
    let up_id = v["id"].as_str().expect("upload id");

    let (st, resp) = http_request(
        cfg,
        host,
        port,
        "PATCH",
        &format!("/api/drop/uploads/{up_id}"),
        &[
            ("Content-Type", "application/octet-stream"),
            ("Upload-Offset", "0"),
            ("X-Drop-Token", token),
        ],
        ct.as_bytes(),
    );
    assert!(
        st == 200 || st == 204,
        "PATCH /api/drop/uploads failed ({st}): {}",
        String::from_utf8_lossy(&resp)
    );
    (blob, fk, fk_hex)
}

fn main() {
    set_lock_policy(LockPolicy::BestEffort);
    let args: Vec<String> = std::env::args().collect();
    let get = |flag: &str| -> String {
        let idx = args
            .iter()
            .position(|a| a == flag)
            .unwrap_or_else(|| panic!("missing {flag}"));
        args.get(idx + 1)
            .unwrap_or_else(|| panic!("missing value for {flag}"))
            .clone()
    };

    let url = get("--url");
    let ca_path = PathBuf::from(get("--ca"));
    let hdr_path = PathBuf::from(get("--header"));
    let keyfile_path = PathBuf::from(get("--keyfile"));
    let pass_fd: i32 = get("--passphrase-fd").parse().expect("passphrase fd");
    let marker = get("--marker");

    let stripped = url
        .strip_prefix("https://")
        .expect("url must start with https://");
    let (host, port_str) = stripped.split_once(':').expect("url must include :port");
    let port: u16 = port_str.trim_end_matches('/').parse().expect("port");

    // Read device keyfile passphrase from the given file descriptor.
    let mut pass_line = String::new();
    {
        // SAFETY: fd was provided by the caller shell (`3< <(...)`).
        let f = unsafe { fs::File::from_raw_fd(pass_fd) };
        let mut br = BufReader::new(f);
        br.read_line(&mut pass_line).expect("read passphrase");
    }
    let pass = Password::new(pass_line.trim_end_matches(['\r', '\n'])).expect("password");

    let keyfile_bytes = fs::read(&keyfile_path).expect("read keyfile");
    let kp = DeviceKeyPair::open_keyfile(&keyfile_bytes, &pass).expect("open uploader keyfile");
    let hdr_bytes = fs::read(&hdr_path).expect("read vault.header");
    let hdr = VaultHeader::parse(&hdr_bytes).expect("parse vault.header");
    let vault_id = hdr.vault_id();
    let drop_pk = hdr.drop_key().expect("vault.header must have slot 7");

    let ca_pem = fs::read(&ca_path).expect("read CA PEM");
    let cfg = tls_client(&ca_pem);

    // 1. Challenge + signed drop session while the server is locked.
    let chal_req = serde_json::json!({ "device_id": kp.device_id().to_string() }).to_string();
    let (st, resp) = http_request(
        &cfg,
        host,
        port,
        "POST",
        "/api/drop/challenge",
        &[("Content-Type", "application/json")],
        chal_req.as_bytes(),
    );
    assert_eq!(
        st,
        200,
        "POST /api/drop/challenge failed ({st}): {}",
        String::from_utf8_lossy(&resp)
    );
    let chal_v: serde_json::Value = serde_json::from_slice(&resp).expect("challenge JSON");
    let chal_bytes: [u8; 32] = B64
        .decode(chal_v["challenge"].as_str().expect("challenge b64"))
        .expect("decode challenge")
        .try_into()
        .expect("32-byte challenge");
    let sig = kp.sign_drop_auth(&vault_id, &chal_bytes).expect("sign drop-auth");

    let sess_req = serde_json::json!({
        "device_id": kp.device_id().to_string(),
        "challenge": B64.encode(chal_bytes),
        "signature": B64.encode(sig.to_bytes()),
    })
    .to_string();
    let (st, resp) = http_request(
        &cfg,
        host,
        port,
        "POST",
        "/api/drop/session",
        &[("Content-Type", "application/json")],
        sess_req.as_bytes(),
    );
    assert_eq!(
        st,
        200,
        "POST /api/drop/session failed ({st}): {}",
        String::from_utf8_lossy(&resp)
    );
    let sess_v: serde_json::Value = serde_json::from_slice(&resp).expect("session JSON");
    let token = sess_v["token"].as_str().expect("drop token");

    // 2. Upload photo + thumbnail containing the canary marker into drop/blobs/.
    let mut photo_plain = Vec::with_capacity(131_072);
    while photo_plain.len() < 131_072 {
        photo_plain.extend_from_slice(marker.as_bytes());
        photo_plain.push(b'\n');
    }
    let mut thumb_plain = Vec::with_capacity(2048);
    thumb_plain.extend_from_slice(b"RIFF\x00\x00\x00\x00WEBP");
    while thumb_plain.len() < 2048 {
        thumb_plain.extend_from_slice(marker.as_bytes());
    }

    let (main_blob, main_fk, main_fk_hex) = upload_blob(&cfg, host, port, token, &photo_plain);
    let (thumb_blob, thumb_fk, thumb_fk_hex) = upload_blob(&cfg, host, port, token, &thumb_plain);

    // 3. Seal and submit kind-2 drop item carrying marker in name and camera EXIF.
    let upload = DropUpload {
        device_id: kp.device_id(),
        blob: main_blob,
        file_key: main_fk,
        thumb: Some((thumb_blob, thumb_fk, thumb_plain.len() as u64)),
        name: format!("drop-{marker}.jpg"),
        size: photo_plain.len() as u64,
        modified: 1_700_000_000_000,
        media: MediaKind::Photo,
        taken: Some(1_700_000_000_000),
        width: Some(4000),
        height: Some(3000),
        duration: None,
        camera: Some(format!("cam-{marker}")),
        position: None,
        thumbhash: None,
        mime: Some("image/jpeg".into()),
    };
    let mut rng = kerosene_client::os_rng();
    let sealed = seal_drop_upload(&mut rng, &vault_id, &drop_pk, &kp, &upload).expect("seal drop upload");
    let (st, resp) = http_request(
        &cfg,
        host,
        port,
        "POST",
        "/api/drop",
        &[
            ("Content-Type", "application/octet-stream"),
            ("X-Drop-Token", token),
        ],
        sealed.as_bytes(),
    );
    assert!(
        st == 200 || st == 201,
        "POST /api/drop failed ({st}): {}",
        String::from_utf8_lossy(&resp)
    );

    // Print only the two random FileKey hex strings so canary.sh can scan locked
    // server memory for them (never print the plaintext marker).
    println!("{main_fk_hex} {thumb_fk_hex}");
}
