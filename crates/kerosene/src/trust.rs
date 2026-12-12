//! `kerosene trust`: fetch a Kerosene server's local CA certificate over HTTPS,
//! verify its SHA-256 fingerprint, and install (or remove) it in Linux browser
//! NSS stores (`~/.pki/nssdb` and Firefox profiles) or the system trust store.
//!
//! Shells out to `certutil` (NSS) and `update-ca-certificates` /
//! `update-ca-trust` (OS store); adds no NSS crate dependency.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};

use crate::secrets::anyhow_lite::Result;

const CERTUTIL_MISSING_MSG: &str = "certutil not found on PATH. Install the NSS tools package first \
(Debian/Ubuntu: `sudo apt install libnss3-tools`; Fedora/RHEL: `sudo dnf install nss-tools`; \
Arch: `sudo pacman -S nss`).";

const NICK_PREFIX: &str = "kerosene-ca-";

/// Arguments for [`run`].
pub struct TrustOptions {
    pub url: Option<String>,
    pub fingerprint: Option<String>,
    pub system: bool,
    pub remove: bool,
}

/// Runs `kerosene trust` (add or `--remove`, user NSS stores or `--system`).
pub fn run(opts: &TrustOptions) -> Result<()> {
    if opts.remove {
        let fp_hex = match &opts.fingerprint {
            Some(fp) => Some(normalize_fingerprint(fp)?),
            None => None,
        };
        if opts.system {
            remove_system(fp_hex.as_deref())
        } else {
            remove_nss(fp_hex.as_deref())
        }
    } else {
        let url = opts
            .url
            .as_deref()
            .ok_or("--url https://HOST:PORT is required when adding trust")?;
        let fp_raw = opts
            .fingerprint
            .as_deref()
            .ok_or("--fingerprint FP is required when adding trust")?;
        let expected_fp = normalize_fingerprint(fp_raw)?;

        if opts.system {
            require_root()?;
        } else {
            ensure_certutil()?;
        }

        let pem = fetch_ca_pem(url)?;
        verify_ca_pem_fingerprint(&pem, &expected_fp)?;
        let nick = nickname_for(&expected_fp);

        if opts.system {
            install_system(&pem, &nick)
        } else {
            install_nss(&pem, &nick)
        }
    }
}

/// Normalizes a SHA-256 fingerprint (with or without `:`/spaces) to 64
/// lowercase hex characters, refusing any other length or non-hex input.
pub(crate) fn normalize_fingerprint(raw: &str) -> Result<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if cleaned.len() != 64
        || !cleaned
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(
            "invalid --fingerprint: expected a full 64-hex-character SHA-256 fingerprint (from `kerosene tls show`)"
                .into(),
        );
    }
    Ok(cleaned)
}

fn hex_to_bytes32(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("validated 64-char hex");
    }
    out
}

fn format_colon_fp(bytes: &[u8; 32]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub(crate) fn nickname_for(fp_hex: &str) -> String {
    format!("{NICK_PREFIX}{}", &fp_hex[..8])
}

/// Parses `pem` as a single X.509 certificate and verifies its SHA-256
/// fingerprint matches `expected_hex` (64 lowercase hex chars).
pub(crate) fn verify_ca_pem_fingerprint(pem: &[u8], expected_hex: &str) -> Result<[u8; 32]> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid CA certificate PEM: {e}"))?;
    if certs.len() != 1 {
        return Err(format!(
            "expected exactly 1 CA certificate in /ca.crt, got {}",
            certs.len()
        )
        .into());
    }
    let actual: [u8; 32] = Sha256::digest(certs[0].as_ref()).into();
    let expected = hex_to_bytes32(expected_hex);
    let diff = actual
        .iter()
        .zip(expected.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    if diff != 0 {
        return Err(format!(
            "CA fingerprint mismatch! Refusing to trust.\n  expected: {}\n  received: {}",
            format_colon_fp(&expected),
            format_colon_fp(&actual)
        )
        .into());
    }
    Ok(actual)
}

/// Bootstrap-only TLS verifier used SOLELY to download `/ca.crt` before the CA
/// is trusted. The downloaded certificate is immediately pinned against the
/// user-supplied SHA-256 `--fingerprint` before any trust store is touched.
#[derive(Debug)]
struct BootstrapCaFetchVerifier {
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for BootstrapCaFetchVerifier {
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
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

fn parse_https_host_port(url: &str) -> Result<(String, u16)> {
    let rest = url
        .strip_prefix("https://")
        .ok_or("URL must start with https://")?
        .trim_end_matches('/');
    let host_port = rest.split('/').next().unwrap_or(rest);
    if let Some(after_open) = host_port.strip_prefix('[') {
        let (h, tail) = after_open.split_once(']').ok_or("malformed IPv6 host in URL")?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| "bad port in URL")?,
            None if tail.is_empty() => 443,
            None => return Err("malformed URL".into()),
        };
        Ok((h.to_owned(), port))
    } else if let Some((h, p)) = host_port.rsplit_once(':') {
        Ok((h.to_owned(), p.parse::<u16>().map_err(|_| "bad port in URL")?))
    } else {
        Ok((host_port.to_owned(), 443))
    }
}

fn fetch_ca_pem(url: &str) -> Result<Vec<u8>> {
    let (host, port) = parse_https_host_port(url)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let algs = provider.signature_verification_algorithms;
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(BootstrapCaFetchVerifier { algs }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    let sni = ServerName::try_from(host.clone()).map_err(|_| "invalid server name in URL")?;
    let addr = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("could not resolve {host}:{port}: {e}"))?
        .next()
        .ok_or("could not resolve server address")?;
    let timeout = Duration::from_secs(10);
    let tcp = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("could not connect to {addr}: {e}"))?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;

    let conn = rustls::ClientConnection::new(Arc::new(cfg), sni)?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let host_header = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let req = format!("GET /ca.crt HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes())?;

    // Limit to 64 KiB; a PEM CA cert is ~700 bytes.
    let mut raw = Vec::new();
    let mut limited = tls.take(64 * 1024);
    let _ = limited.read_to_end(&mut raw);

    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("incomplete HTTP response from /ca.crt")?;
    let head = std::str::from_utf8(&raw[..sep]).map_err(|_| "invalid HTTP headers")?;
    let status = head.lines().next().unwrap_or("");
    if !status.contains(" 200 ") {
        return Err(format!("GET /ca.crt failed: {status}").into());
    }
    let body = &raw[sep + 4..];
    if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        decode_chunked_bytes(body)
    } else {
        Ok(body.to_vec())
    }
}

fn decode_chunked_bytes(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let len_str = std::str::from_utf8(&input[..pos])
            .map_err(|_| "invalid chunk header")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let len = usize::from_str_radix(len_str, 16).map_err(|_| "invalid chunk length")?;
        if len == 0 {
            break;
        }
        let rest = &input[pos + 2..];
        if rest.len() < len {
            return Err("truncated chunked body".into());
        }
        out.extend_from_slice(&rest[..len]);
        input = rest[len..].strip_prefix(b"\r\n").unwrap_or(&rest[len..]);
    }
    Ok(out)
}

fn require_root() -> Result<()> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Err("--system requires root privileges (re-run with sudo)".into());
    }
    Ok(())
}

fn command_exists(name: &str) -> bool {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let p = dir.join(name);
            if p.is_file() {
                return true;
            }
        }
    }
    false
}

fn ensure_certutil() -> Result<()> {
    if !command_exists("certutil") {
        return Err(CERTUTIL_MISSING_MSG.into());
    }
    Ok(())
}

fn user_home() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "HOME environment variable is not set".into())
}

/// Discovers Firefox profile directories (standard, Flatpak, and Snap) that
/// contain an NSS `cert9.db` store under `home`.
pub(crate) fn discover_firefox_profiles(home: &Path) -> Vec<PathBuf> {
    let bases = [
        home.join(".mozilla/firefox"),
        home.join(".var/app/org.mozilla.firefox/.mozilla/firefox"),
        home.join("snap/firefox/common/.mozilla/firefox"),
    ];
    let mut profiles = Vec::new();
    for base in bases {
        let Ok(entries) = fs::read_dir(&base) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() && p.join("cert9.db").is_file() {
                profiles.push(p);
            }
        }
    }
    profiles.sort();
    profiles
}

fn write_temp_cert(pem: &[u8]) -> Result<PathBuf> {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| format!("random: {e}"))?;
    let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let path = std::env::temp_dir().join(format!("kerosene-trust-{hex}.crt"));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    f.write_all(pem)?;
    f.sync_all()?;
    Ok(path)
}

fn certutil_init_if_missing(db_dir: &Path) -> Result<()> {
    if db_dir.join("cert9.db").is_file() {
        return Ok(());
    }
    fs::create_dir_all(db_dir)?;
    let _ = fs::set_permissions(db_dir, fs::Permissions::from_mode(0o700));
    let db_arg = format!("sql:{}", db_dir.display());
    let out = Command::new("certutil")
        .args(["-d", &db_arg, "-N", "--empty-password"])
        .output()
        .map_err(|e| format!("failed to run certutil: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("certutil -N failed for {}: {}", db_dir.display(), stderr.trim()).into());
    }
    Ok(())
}

pub(crate) fn certutil_add(db_dir: &Path, nick: &str, cert_file: &Path) -> Result<()> {
    let db_arg = format!("sql:{}", db_dir.display());
    // Delete any existing entry with the same nickname so re-running is idempotent.
    let _ = Command::new("certutil")
        .args(["-d", &db_arg, "-D", "-n", nick])
        .output();
    let out = Command::new("certutil")
        .args([
            "-d",
            &db_arg,
            "-A",
            "-t",
            "C,,",
            "-n",
            nick,
            "-i",
            &cert_file.to_string_lossy(),
        ])
        .output()
        .map_err(|e| format!("failed to run certutil: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("certutil -A failed for {}: {}", db_dir.display(), stderr.trim()).into());
    }
    Ok(())
}

pub(crate) fn certutil_list_kerosene_nicks(db_dir: &Path) -> Result<Vec<String>> {
    let db_arg = format!("sql:{}", db_dir.display());
    let out = Command::new("certutil")
        .args(["-d", &db_arg, "-L"])
        .output()
        .map_err(|e| format!("failed to run certutil: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("certutil -L failed for {}: {}", db_dir.display(), stderr.trim()).into());
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    Ok(parse_certutil_list_kerosene(&stdout))
}

fn parse_certutil_list_kerosene(output: &str) -> Vec<String> {
    let mut nicks = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Certificate Nickname")
            || trimmed.starts_with("SSL,S/MIME")
        {
            continue;
        }
        // Columns are separated by 2+ spaces; the trust flags sit at the end.
        let nick = trimmed.rsplit_once("  ").map_or(trimmed, |(left, _)| left).trim();
        if nick == "kerosene" || nick.starts_with(NICK_PREFIX) {
            nicks.push(nick.to_owned());
        }
    }
    nicks
}

pub(crate) fn certutil_delete(db_dir: &Path, nick: &str) -> Result<bool> {
    let db_arg = format!("sql:{}", db_dir.display());
    let out = Command::new("certutil")
        .args(["-d", &db_arg, "-D", "-n", nick])
        .output()
        .map_err(|e| format!("failed to run certutil: {e}"))?;
    Ok(out.status.success())
}

fn install_nss(pem: &[u8], nick: &str) -> Result<()> {
    let home = user_home()?;
    let nssdb = home.join(".pki/nssdb");
    let cert_file = write_temp_cert(pem)?;
    let res = (|| -> Result<()> {
        certutil_init_if_missing(&nssdb)?;
        certutil_add(&nssdb, nick, &cert_file)?;
        println!("trusted in {} (Chrome/Chromium) as '{nick}'", nssdb.display());

        let ff_profiles = discover_firefox_profiles(&home);
        for prof in &ff_profiles {
            certutil_add(prof, nick, &cert_file)?;
            println!("trusted in {} (Firefox) as '{nick}'", prof.display());
        }
        if ff_profiles.is_empty() {
            println!("note: no Firefox profile cert9.db found under {}", home.display());
        }
        println!("restart your browser(s) for the change to take effect.");
        Ok(())
    })();
    let _ = fs::remove_file(&cert_file);
    res
}

fn remove_nss(fp_hex: Option<&str>) -> Result<()> {
    ensure_certutil()?;
    let home = user_home()?;
    let mut stores = Vec::new();
    let nssdb = home.join(".pki/nssdb");
    if nssdb.join("cert9.db").is_file() {
        stores.push(nssdb);
    }
    stores.extend(discover_firefox_profiles(&home));

    let mut removed_any = false;
    for store in stores {
        let targets = match fp_hex {
            Some(fp) => vec![nickname_for(fp)],
            None => certutil_list_kerosene_nicks(&store)?,
        };
        for nick in targets {
            if certutil_delete(&store, &nick)? {
                println!("removed '{nick}' from {}", store.display());
                removed_any = true;
            }
        }
    }
    if !removed_any {
        println!("no matching Kerosene CA found in ~/.pki/nssdb or Firefox profiles.");
    } else {
        println!("restart your browser(s) for the change to take effect.");
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SystemTrustTool {
    UpdateCaCertificates { dir: PathBuf },
    UpdateCaTrust { dir: PathBuf },
}

fn detect_system_trust_tool() -> Result<SystemTrustTool> {
    if command_exists("update-ca-certificates") || Path::new("/usr/sbin/update-ca-certificates").is_file() {
        return Ok(SystemTrustTool::UpdateCaCertificates {
            dir: PathBuf::from("/usr/local/share/ca-certificates"),
        });
    }
    if command_exists("update-ca-trust") || Path::new("/usr/bin/update-ca-trust").is_file() {
        let fedora = PathBuf::from("/etc/pki/ca-trust/source/anchors");
        let arch = PathBuf::from("/etc/ca-certificates/trust-source/anchors");
        let dir = if fedora.is_dir() {
            fedora
        } else if arch.is_dir() {
            arch
        } else {
            fedora
        };
        return Ok(SystemTrustTool::UpdateCaTrust { dir });
    }
    Err(
        "neither update-ca-certificates (Debian/Ubuntu) nor update-ca-trust (Fedora/RHEL/Arch) was found"
            .into(),
    )
}

fn run_system_trust_update(tool: &SystemTrustTool, fresh: bool) -> Result<()> {
    let (bin, args): (&str, Vec<&str>) = match tool {
        SystemTrustTool::UpdateCaCertificates { .. } => {
            let bin = if command_exists("update-ca-certificates") {
                "update-ca-certificates"
            } else {
                "/usr/sbin/update-ca-certificates"
            };
            if fresh {
                (bin, vec!["--fresh"])
            } else {
                (bin, vec![])
            }
        }
        SystemTrustTool::UpdateCaTrust { .. } => {
            let bin = if command_exists("update-ca-trust") {
                "update-ca-trust"
            } else {
                "/usr/bin/update-ca-trust"
            };
            (bin, vec!["extract"])
        }
    };
    let out = Command::new(bin)
        .args(&args)
        .output()
        .map_err(|e| format!("failed to run {bin}: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("{bin} failed: {}", stderr.trim()).into());
    }
    Ok(())
}

fn install_system(pem: &[u8], nick: &str) -> Result<()> {
    require_root()?;
    let tool = detect_system_trust_tool()?;
    let dir = match &tool {
        SystemTrustTool::UpdateCaCertificates { dir } | SystemTrustTool::UpdateCaTrust { dir } => dir,
    };
    fs::create_dir_all(dir)?;
    let dest = dir.join(format!("{nick}.crt"));
    fs::write(&dest, pem)?;
    // Explicitly make the public CA world-readable despite harden_process()'s umask(077).
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o644))?;
    run_system_trust_update(&tool, false)?;
    println!("installed {} and updated the system trust store.", dest.display());
    Ok(())
}

fn remove_system(fp_hex: Option<&str>) -> Result<()> {
    require_root()?;
    let tool = detect_system_trust_tool()?;
    let dir = match &tool {
        SystemTrustTool::UpdateCaCertificates { dir } | SystemTrustTool::UpdateCaTrust { dir } => dir,
    };
    let mut removed = Vec::new();
    match fp_hex {
        Some(fp) => {
            let path = dir.join(format!("{}.crt", nickname_for(fp)));
            if path.is_file() {
                fs::remove_file(&path)?;
                removed.push(path);
            }
        }
        None => {
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if let Some(name) = p.file_name().and_then(|n| n.to_str())
                        && name.starts_with(NICK_PREFIX)
                        && name.ends_with(".crt")
                        && p.is_file()
                    {
                        fs::remove_file(&p)?;
                        removed.push(p);
                    }
                }
            }
        }
    }
    if removed.is_empty() {
        println!("no matching Kerosene CA found in {}.", dir.display());
        return Ok(());
    }
    run_system_trust_update(&tool, true)?;
    for p in removed {
        println!("removed {}", p.display());
    }
    println!("updated the system trust store.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("kerosene-trust-test-{label}-{hex}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn fingerprint_normalization_and_validation() {
        let fp = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:\
                  AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
        let norm = normalize_fingerprint(fp).unwrap();
        assert_eq!(norm.len(), 64);
        assert_eq!(nickname_for(&norm), "kerosene-ca-aabbccdd");

        assert!(normalize_fingerprint("aabbccdd").is_err());
        assert!(normalize_fingerprint(&"g".repeat(64)).is_err());
        assert!(normalize_fingerprint("").is_err());
    }

    #[test]
    fn verify_ca_pem_checks_fingerprint_and_rejects_mismatch_or_extra_certs() {
        let dir = temp_dir("verify");
        let fp = kerosene_server::tls::generate(&dir, &["localhost".into(), "127.0.0.1".into()]).unwrap();
        let ca_pem = fs::read(dir.join("tls/ca.crt")).unwrap();
        let norm = normalize_fingerprint(&fp).unwrap();

        verify_ca_pem_fingerprint(&ca_pem, &norm).unwrap();

        // Wrong fingerprint rejected.
        let mut bad = norm.clone();
        bad.replace_range(0..2, if &norm[0..2] == "00" { "ff" } else { "00" });
        assert!(verify_ca_pem_fingerprint(&ca_pem, &bad).is_err());

        // Concatenated second certificate rejected.
        let doubled = [ca_pem.as_slice(), ca_pem.as_slice()].concat();
        assert!(verify_ca_pem_fingerprint(&doubled, &norm).is_err());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn discover_firefox_profiles_finds_standard_flatpak_and_snap() {
        let home = temp_dir("ff");
        let p1 = home.join(".mozilla/firefox/abc.default-release");
        let p2 = home.join(".var/app/org.mozilla.firefox/.mozilla/firefox/def.default");
        let p3 = home.join("snap/firefox/common/.mozilla/firefox/ghi.default");
        let empty = home.join(".mozilla/firefox/no-cert-db");
        for d in [&p1, &p2, &p3, &empty] {
            fs::create_dir_all(d).unwrap();
        }
        for d in [&p1, &p2, &p3] {
            fs::write(d.join("cert9.db"), b"dummy").unwrap();
        }

        let found = discover_firefox_profiles(&home);
        assert_eq!(found, vec![p1, p2, p3]);
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn parse_certutil_list_extracts_only_kerosene_nicknames() {
        let sample = "\nCertificate Nickname                                         Trust Attributes\n\
                      SSL,S/MIME,JAR/XPI\n\n\
                      kerosene-ca-aabbccdd                                         C,,  \n\
                      Other Internal CA                                            C,,  \n\
                      kerosene                                                     C,,  \n";
        assert_eq!(
            parse_certutil_list_kerosene(sample),
            vec!["kerosene-ca-aabbccdd", "kerosene"]
        );
    }

    #[test]
    fn certutil_nss_add_list_remove_round_trip() {
        if !command_exists("certutil") {
            return;
        }
        let dir = temp_dir("nss");
        let fp = kerosene_server::tls::generate(&dir, &["localhost".into(), "127.0.0.1".into()]).unwrap();
        let norm = normalize_fingerprint(&fp).unwrap();
        let nick = nickname_for(&norm);
        let db = dir.join("nssdb");
        let ca_path = dir.join("tls/ca.crt");

        certutil_init_if_missing(&db).unwrap();
        assert!(db.join("cert9.db").is_file());

        // Add twice (idempotent) and verify it appears.
        certutil_add(&db, &nick, &ca_path).unwrap();
        certutil_add(&db, &nick, &ca_path).unwrap();
        assert_eq!(certutil_list_kerosene_nicks(&db).unwrap(), vec![nick.clone()]);

        // Remove and verify it is gone.
        assert!(certutil_delete(&db, &nick).unwrap());
        assert!(certutil_list_kerosene_nicks(&db).unwrap().is_empty());

        fs::remove_dir_all(&dir).unwrap();
    }
}
