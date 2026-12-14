//! CA-pinned HTTPS/1.1 client over `rustls` (TLS 1.3 with `X25519MLKEM768`
//! post-quantum key exchange via `aws_lc_rs`).
//!
//! No OS root CAs are ever trusted: every request after pairing trusts ONLY
//! the paired server's local CA certificate fetched once and verified against
//! the out-of-band SHA-256 fingerprint carried by the QR code.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::{MobileError, Result};
use crate::pairing::parse_hex32;

type Conn = BufReader<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>;

/// HTTPS client pinned to one server and one local CA.
pub(crate) struct HttpClient {
    url: String,
    host: String,
    port: u16,
    name: ServerName<'static>,
    config: Arc<rustls::ClientConfig>,
    cookie: Option<String>,
    drop_token: Option<String>,
    conn: Option<Box<Conn>>,
}

impl Clone for HttpClient {
    fn clone(&self) -> Self {
        HttpClient {
            url: self.url.clone(),
            host: self.host.clone(),
            port: self.port,
            name: self.name.clone(),
            config: Arc::clone(&self.config),
            cookie: self.cookie.clone(),
            drop_token: self.drop_token.clone(),
            conn: None,
        }
    }
}

fn parse_url(url: &str) -> Result<(String, u16, ServerName<'static>)> {
    let rest = url
        .trim()
        .strip_prefix("https://")
        .ok_or_else(|| MobileError::InvalidInput {
            detail: "server URL must start with https://".into(),
        })?
        .trim_end_matches('/');
    if rest.contains('/') {
        return Err(MobileError::InvalidInput {
            detail: "server URL must not contain a path".into(),
        });
    }
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => (
            h.to_owned(),
            p.parse::<u16>().map_err(|_| MobileError::InvalidInput {
                detail: "invalid port in server URL".into(),
            })?,
        ),
        _ => (rest.to_owned(), 443),
    };
    let bare = host.trim_start_matches('[').trim_end_matches(']').to_owned();
    let name = ServerName::try_from(bare).map_err(|_| MobileError::InvalidInput {
        detail: "invalid host in server URL".into(),
    })?;
    Ok((host, port, name))
}

fn build_pinned_config(ca_pem: &[u8]) -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    let mut count = 0usize;
    for cert in CertificateDer::pem_slice_iter(ca_pem) {
        let cert = cert.map_err(|e| MobileError::UntrustedCertificate {
            detail: format!("invalid CA PEM: {e}"),
        })?;
        roots.add(cert).map_err(|e| MobileError::UntrustedCertificate {
            detail: format!("invalid CA certificate: {e}"),
        })?;
        count += 1;
    }
    if count == 0 {
        return Err(MobileError::UntrustedCertificate {
            detail: "no certificate found in CA PEM".into(),
        });
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| MobileError::Internal {
            detail: e.to_string(),
        })?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// One-shot verifier used ONLY while downloading `/ca.crt` before pinning.
/// The downloaded certificate's SHA-256 is immediately checked against the
/// out-of-band QR fingerprint, and a second strict pinned TLS connection
/// verifies the server actually chains to that CA before pairing succeeds.
#[derive(Debug)]
struct BootstrapVerifier(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for BootstrapVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Result of trying to fetch and verify a server's CA during pairing.
pub(crate) enum PairingFetchError {
    /// DNS resolution or TCP connect failed before any TLS bytes were exchanged.
    Connect(String),
    /// Any TLS, certificate, fingerprint or HTTP failure; caller must abort
    /// without trying fallback addresses.
    Fatal(MobileError),
}

/// Downloads `/ca.crt`, verifies `SHA-256(DER) == expected_fp_hex` in constant
/// time, then verifies a strict TLS 1.3 connection to `/api/status` succeeds
/// using ONLY that pinned CA. Returns the verified CA PEM text.
pub(crate) fn fetch_and_verify_ca(
    url: &str,
    expected_fp_hex: &str,
) -> std::result::Result<String, PairingFetchError> {
    let clean_fp: String = expected_fp_hex
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let expected = parse_hex32(&clean_fp).ok_or_else(|| {
        PairingFetchError::Fatal(MobileError::InvalidInput {
            detail: "CA fingerprint must be 64 hex characters".into(),
        })
    })?;
    let (host, port, name) = parse_url(url).map_err(PairingFetchError::Fatal)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut boot_cfg = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| {
            PairingFetchError::Fatal(MobileError::Internal {
                detail: e.to_string(),
            })
        })?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(BootstrapVerifier(provider)))
        .with_no_client_auth();
    boot_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    let mut boot = HttpClient {
        url: url.trim_end_matches('/').to_owned(),
        host,
        port,
        name,
        config: Arc::new(boot_cfg),
        cookie: None,
        drop_token: None,
        conn: None,
    };
    // Perform TCP connect before TLS so we can distinguish resolve/connect
    // failures (eligible for fallback) from TLS/cert/HTTP failures (fatal).
    let tcp = boot.connect_tcp().map_err(PairingFetchError::Connect)?;
    let conn = boot.handshake_tls(tcp).map_err(PairingFetchError::Fatal)?;
    boot.conn = Some(conn);

    let pem_bytes = boot
        .request("GET", "/ca.crt", &[], None, &[])
        .map_err(PairingFetchError::Fatal)?;
    let pem = String::from_utf8(pem_bytes).map_err(|_| {
        PairingFetchError::Fatal(MobileError::UntrustedCertificate {
            detail: "/ca.crt is not valid UTF-8 PEM".into(),
        })
    })?;
    let mut ders = Vec::new();
    for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        ders.push(cert.map_err(|e| {
            PairingFetchError::Fatal(MobileError::UntrustedCertificate {
                detail: format!("invalid /ca.crt PEM: {e}"),
            })
        })?);
    }
    if ders.len() != 1 {
        return Err(PairingFetchError::Fatal(MobileError::UntrustedCertificate {
            detail: "/ca.crt must contain exactly one CA certificate".into(),
        }));
    }
    let actual: [u8; 32] = Sha256::digest(ders[0].as_ref()).into();
    if !bool::from(actual.ct_eq(&expected)) {
        return Err(PairingFetchError::Fatal(MobileError::UntrustedCertificate {
            detail: "downloaded CA certificate does NOT match the scanned QR fingerprint".into(),
        }));
    }

    // Reconnect with strict pinning to prove the server certificate chains to this CA.
    let mut pinned = HttpClient::new(url, pem.as_bytes()).map_err(PairingFetchError::Fatal)?;
    let _ = pinned
        .json("GET", "/api/status", "")
        .map_err(PairingFetchError::Fatal)?;
    Ok(pem)
}

impl HttpClient {
    pub(crate) fn new(url: &str, ca_pem: &[u8]) -> Result<Self> {
        let (host, port, name) = parse_url(url)?;
        let config = build_pinned_config(ca_pem)?;
        Ok(HttpClient {
            url: url.trim_end_matches('/').to_owned(),
            host,
            port,
            name,
            config,
            cookie: None,
            drop_token: None,
            conn: None,
        })
    }

    pub(crate) fn set_drop_token(&mut self, token: String) {
        self.drop_token = Some(token);
    }

    pub(crate) fn clear_session(&mut self) {
        self.cookie = None;
        self.drop_token = None;
        self.conn = None;
    }

    fn connect_tcp(&self) -> std::result::Result<TcpStream, String> {
        let bare = self.host.trim_start_matches('[').trim_end_matches(']');
        let addrs: Vec<_> = std::net::ToSocketAddrs::to_socket_addrs(&(bare, self.port))
            .map_err(|e| format!("resolve failed ({e})"))?
            .collect();
        if addrs.is_empty() {
            return Err("resolve failed (no address)".into());
        }
        // A `.local` name can resolve to several addresses (an IPv6 link-local
        // one is often listed first) while the server listens on only one of
        // them, so try each in turn, as browsers do.
        let mut last_err = None;
        let mut connected = None;
        for addr in &addrs {
            match TcpStream::connect_timeout(addr, Duration::from_secs(10)) {
                Ok(s) => {
                    connected = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let tcp = connected.ok_or_else(|| {
            format!(
                "connect failed ({})",
                last_err.map_or_else(|| "no address".to_string(), |e| e.to_string())
            )
        })?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(120)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(120)));
        let _ = tcp.set_nodelay(true);
        Ok(tcp)
    }

    fn handshake_tls(&self, mut tcp: TcpStream) -> Result<Box<Conn>> {
        let mut conn =
            rustls::ClientConnection::new(Arc::clone(&self.config), self.name.clone()).map_err(|e| {
                MobileError::UntrustedCertificate {
                    detail: format!("TLS setup failed: {e}"),
                }
            })?;
        while conn.is_handshaking() {
            if let Err(e) = conn.complete_io(&mut tcp) {
                return Err(MobileError::UntrustedCertificate {
                    detail: format!("TLS handshake failed: {e}"),
                });
            }
        }
        Ok(Box::new(BufReader::with_capacity(
            256 * 1024,
            rustls::StreamOwned::new(conn, tcp),
        )))
    }

    fn connect(&self) -> Result<Box<Conn>> {
        let tcp = self
            .connect_tcp()
            .map_err(|detail| MobileError::Network { detail })?;
        self.handshake_tls(tcp)
    }

    pub(crate) fn request(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
        content_type: Option<&str>,
        extra: &[(&str, &str)],
    ) -> Result<Vec<u8>> {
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
            return Err(map_status(status, msg));
        }
        Ok(out)
    }

    pub(crate) fn json(&mut self, method: &str, path: &str, body: &str) -> Result<serde_json::Value> {
        let ct = if body.is_empty() {
            None
        } else {
            Some("application/json")
        };
        let out = self.request(method, path, body.as_bytes(), ct, &[])?;
        serde_json::from_slice(&out).map_err(|e| MobileError::Network {
            detail: format!("bad JSON from server: {e}"),
        })
    }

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
        if let Some(t) = &self.drop_token {
            head.push_str(&format!("X-Drop-Token: {t}\r\n"));
        }
        for (k, v) in extra {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        let tls = conn.get_mut();
        if tls
            .write_all(head.as_bytes())
            .and_then(|()| tls.write_all(body))
            .and_then(|()| tls.flush())
            .is_err()
        {
            return Err(Retry::Stale);
        }
        let mut line = String::new();
        match conn.read_line(&mut line) {
            Ok(0) | Err(_) if line.is_empty() => return Err(Retry::Stale),
            Ok(_) => {}
            Err(e) => {
                return Err(Retry::Fatal(MobileError::Network {
                    detail: e.to_string(),
                }));
            }
        }
        let status: u16 = line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                Retry::Fatal(MobileError::Network {
                    detail: "bad HTTP status line".into(),
                })
            })?;
        let (mut length, mut chunked, mut keep) = (None, false, true);
        loop {
            line.clear();
            let n = conn.read_line(&mut line).map_err(|e| {
                Retry::Fatal(MobileError::Network {
                    detail: e.to_string(),
                })
            })?;
            if n == 0 {
                return Err(Retry::Fatal(MobileError::Network {
                    detail: "connection closed in headers".into(),
                }));
            }
            let l = line.trim_end();
            if l.is_empty() {
                break;
            }
            let Some((k, v)) = l.split_once(':') else {
                continue;
            };
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            match k.as_str() {
                "content-length" => {
                    length = Some(v.parse::<usize>().map_err(|_| {
                        Retry::Fatal(MobileError::Network {
                            detail: "bad Content-Length".into(),
                        })
                    })?);
                }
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
                conn.read_line(&mut line).map_err(|e| {
                    Retry::Fatal(MobileError::Network {
                        detail: e.to_string(),
                    })
                })?;
                let n =
                    usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16).map_err(|_| {
                        Retry::Fatal(MobileError::Network {
                            detail: "bad chunk size".into(),
                        })
                    })?;
                if n == 0 {
                    break;
                }
                let at = out.len();
                out.resize(at + n, 0);
                conn.read_exact(&mut out[at..]).map_err(|e| {
                    Retry::Fatal(MobileError::Network {
                        detail: e.to_string(),
                    })
                })?;
                line.clear();
                conn.read_line(&mut line).map_err(|e| {
                    Retry::Fatal(MobileError::Network {
                        detail: e.to_string(),
                    })
                })?;
            }
        } else if let Some(n) = length {
            out.resize(n, 0);
            conn.read_exact(&mut out).map_err(|e| {
                Retry::Fatal(MobileError::Network {
                    detail: e.to_string(),
                })
            })?;
        } else {
            conn.read_to_end(&mut out).map_err(|e| {
                Retry::Fatal(MobileError::Network {
                    detail: e.to_string(),
                })
            })?;
            keep = false;
        }
        Ok((status, out, keep))
    }
}

enum Retry {
    Stale,
    Fatal(MobileError),
}

impl Retry {
    fn into_error(self) -> MobileError {
        match self {
            Retry::Stale => MobileError::Network {
                detail: "connection closed by server".into(),
            },
            Retry::Fatal(e) => e,
        }
    }
}

fn map_status(status: u16, msg: String) -> MobileError {
    match status {
        401 | 403 => {
            if msg == "locked" {
                MobileError::Locked
            } else {
                MobileError::BadCredentials
            }
        }
        404 => MobileError::NotFound,
        409 => MobileError::Conflict { detail: msg },
        429 => MobileError::RateLimited,
        400 | 415 => MobileError::InvalidInput { detail: msg },
        _ => MobileError::Network {
            detail: format!("server returned {status}: {msg}"),
        },
    }
}
