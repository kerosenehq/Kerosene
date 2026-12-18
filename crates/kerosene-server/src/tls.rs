//! The local certificate authority and server certificate in `tls/`.
//!
//! `kerosene init` (and `kerosene tls renew`) creates a CA, signs one server
//! certificate for this machine's names and LAN addresses, and discards the
//! CA's private key: the CA can never sign anything else, so installing it
//! on a phone or laptop trusts this server and nothing more. Renewing makes
//! a new CA, which each device installs again.
//!
//! The server key is the one secret Kerosene stores unwrapped: the unlock
//! page needs TLS before any vault key exists. It protects no stored data,
//! and TLS 1.3 forward secrecy keeps recorded sessions safe if it leaks.

use std::collections::BTreeSet;
use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use kerosene_vault::fsutil::{VaultOwner, mkdir_private_owned, write_atomic_file_owned};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyPair, KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs::{self as provider, kx_group};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

/// Paths of the files in `tls/`.
pub struct TlsPaths {
    /// CA certificate, for installing on devices.
    pub ca_cert: PathBuf,
    /// Server certificate chain.
    pub server_cert: PathBuf,
    /// Server private key (mode 0600).
    pub server_key: PathBuf,
    /// The names and addresses in the certificate, one per line.
    pub names: PathBuf,
}

impl TlsPaths {
    /// The files under `<data>/tls/`.
    pub fn new(data_dir: &Path) -> Self {
        let dir = data_dir.join("tls");
        TlsPaths {
            ca_cert: dir.join("ca.crt"),
            server_cert: dir.join("server.crt"),
            server_key: dir.join("server.key"),
            names: dir.join("names.txt"),
        }
    }
}

/// Errors from certificate handling.
#[derive(Debug)]
pub struct TlsError(pub String);

impl std::fmt::Display for TlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TLS: {}", self.0)
    }
}

impl std::error::Error for TlsError {}

fn err(e: impl std::fmt::Display) -> TlsError {
    TlsError(e.to_string())
}

/// The kernel host name, via gethostname(2) rather than
/// `/proc/sys/kernel/hostname`: kerosene.service runs with `ProcSubset=pid`,
/// which hides `/proc/sys`, and a certificate created there (browser setup,
/// packages) would otherwise lack `<hostname>.local`.
fn kernel_hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: buf is writable for buf.len() bytes; gethostname writes at most that many.
    if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } != 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0)?;
    String::from_utf8(buf[..end].to_vec()).ok()
}

/// This machine's `.local` mDNS hostname (e.g. `nas.local`), or `None` if
/// unavailable or `localhost`.
pub fn host_local_name() -> Option<String> {
    normalize_local_name(&kernel_hostname()?)
}

/// Normalizes a hostname into `<host>.local`, returning `None` for empty or
/// `localhost`.
pub fn normalize_local_name(raw: &str) -> Option<String> {
    let host = raw.trim().trim_end_matches('.');
    if host.is_empty() || host.eq_ignore_ascii_case("localhost") {
        return None;
    }
    if host.len() > 6 && host[host.len() - 6..].eq_ignore_ascii_case(".local") {
        let base = &host[..host.len() - 6];
        if base.is_empty() || base.eq_ignore_ascii_case("localhost") {
            return None;
        }
        Some(host.to_owned())
    } else {
        Some(format!("{host}.local"))
    }
}

/// All `.local` hostnames listed in `tls/names.txt` (excluding `localhost.local`).
pub fn cert_local_names(data_dir: &Path) -> Result<Vec<String>, TlsError> {
    Ok(names(data_dir)?
        .into_iter()
        .filter(|n| {
            let low = n.to_ascii_lowercase();
            low.ends_with(".local") && low != "localhost.local" && low.len() > ".local".len()
        })
        .collect())
}

/// The `.local` hostname covered by this server's TLS certificate (`tls/names.txt`).
/// Prefers the current host's `<hostname>.local` if readable and present in the
/// certificate; otherwise returns the first `.local` name in `tls/names.txt`.
/// Works inside the server Landlock sandbox (which allows reading `data_dir`).
pub fn cert_local_name(data_dir: &Path) -> Option<String> {
    let locals = cert_local_names(data_dir).ok()?;
    if locals.is_empty() {
        return None;
    }
    if let Some(current) = host_local_name()
        && let Some(found) = locals.iter().find(|n| n.eq_ignore_ascii_case(&current))
    {
        return Some(found.clone());
    }
    locals.into_iter().next()
}

/// This machine's names and private addresses: `localhost`, the host name,
/// `<hostname>.local`, loopback, and every private interface address.
pub fn default_names() -> Vec<String> {
    let mut names = BTreeSet::new();
    names.insert("localhost".to_owned());
    names.insert("127.0.0.1".to_owned());
    names.insert("::1".to_owned());
    if let Some(host) = kernel_hostname() {
        let host = host.trim();
        if !host.is_empty() && host != "localhost" {
            names.insert(host.to_owned());
            if let Some(local) = normalize_local_name(host) {
                names.insert(local);
            }
        }
    }
    for ip in interface_addresses() {
        if crate::net::is_private(ip) && !ip.is_loopback() {
            names.insert(ip.to_string());
        }
    }
    names.into_iter().collect()
}

/// All IP addresses currently assigned to local network interfaces.
pub fn interface_addresses() -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills a linked list we free below.
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
        return out;
    }
    let mut cur = ifap;
    while !cur.is_null() {
        // SAFETY: a node of the list returned by getifaddrs.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null() {
            // SAFETY: ifa_addr points to a sockaddr of the family it declares.
            match unsafe { (*ifa.ifa_addr).sa_family } as i32 {
                libc::AF_INET => {
                    // SAFETY: family checked.
                    let sa = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                    out.push(IpAddr::from(u32::from_be(sa.sin_addr.s_addr).to_be_bytes()));
                }
                libc::AF_INET6 => {
                    // SAFETY: family checked.
                    let sa = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                    out.push(IpAddr::from(sa.sin6_addr.s6_addr));
                }
                _ => {}
            }
        }
        cur = ifa.ifa_next;
    }
    // SAFETY: freeing the list from getifaddrs.
    unsafe { libc::freeifaddrs(ifap) };
    out
}

fn write_file(
    dir: &Path,
    name: &str,
    data: &[u8],
    mode: u32,
    owner: Option<VaultOwner>,
) -> Result<(), TlsError> {
    write_atomic_file_owned(dir, name, data, mode, owner).map_err(err)
}

/// Creates a new CA and server certificate for `names`, replacing any in
/// `tls/`. Returns the CA certificate's SHA-256 fingerprint.
pub fn generate(data_dir: &Path, names: &[String]) -> Result<String, TlsError> {
    let paths = TlsPaths::new(data_dir);
    let dir = paths.ca_cert.parent().expect("tls dir");
    if !data_dir.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(data_dir)
            .map_err(err)?;
    }
    let owner = VaultOwner::from_vault_dir(data_dir).map_err(err)?;
    mkdir_private_owned(dir, owner).map_err(err)?;
    let now = OffsetDateTime::now_utc();

    let mut tag = [0u8; 4];
    getrandom_fill(&mut tag);
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(err)?;
    let mut ca = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("Kerosene local CA {}", hex(&tag)));
    dn.push(DnType::OrganizationName, "Kerosene");
    ca.distinguished_name = dn;
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca.not_before = now - Duration::days(1);
    ca.not_after = now + Duration::days(3650);
    let ca_cert = ca.self_signed(&ca_key).map_err(err)?;

    let server_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(err)?;
    let mut leaf = CertificateParams::new(names.to_vec()).map_err(err)?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Kerosene");
    leaf.distinguished_name = dn;
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    // Strict verifiers (Python 3.13+, OpenSSL X509_STRICT) require the AKI.
    leaf.use_authority_key_identifier_extension = true;
    leaf.not_before = now - Duration::days(1);
    // Apple platforms reject TLS server certificates valid for more than 825 days.
    leaf.not_after = now + Duration::days(800);
    let issuer = Issuer::from_params(&ca, &ca_key);
    let leaf_cert = leaf.signed_by(&server_key, &issuer).map_err(err)?;
    drop(issuer);
    drop(ca_key); // the CA signs nothing else, ever

    write_file(
        dir,
        "server.key",
        server_key.serialize_pem().as_bytes(),
        0o600,
        owner,
    )?;
    write_file(dir, "server.crt", leaf_cert.pem().as_bytes(), 0o644, owner)?;
    write_file(dir, "ca.crt", ca_cert.pem().as_bytes(), 0o644, owner)?;
    write_file(
        dir,
        "names.txt",
        (names.join("\n") + "\n").as_bytes(),
        0o644,
        owner,
    )?;
    Ok(fingerprint(ca_cert.der()))
}

fn getrandom_fill(buf: &mut [u8]) {
    rand_core::Rng::fill_bytes(&mut kerosene_vault::os_rng(), buf);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `AA:BB:...` SHA-256 fingerprint of a DER certificate.
pub fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// The CA certificate's fingerprint, read from `tls/ca.crt`.
pub fn ca_fingerprint(data_dir: &Path) -> Result<String, TlsError> {
    let pem = fs::read(TlsPaths::new(data_dir).ca_cert).map_err(err)?;
    let der = CertificateDer::from_pem_slice(&pem).map_err(err)?;
    Ok(fingerprint(&der))
}

/// The names the certificate covers.
pub fn names(data_dir: &Path) -> Result<Vec<String>, TlsError> {
    let text = fs::read_to_string(TlsPaths::new(data_dir).names).map_err(err)?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect())
}

/// Certificate validity window parsed from X.509 DER.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertValidity {
    /// `notBefore` as Unix timestamp in seconds.
    pub not_before_unix: i64,
    /// `notAfter` as Unix timestamp in seconds.
    pub not_after_unix: i64,
    /// `notAfter` formatted as `YYYY-MM-DD` (UTC).
    pub not_after_date: String,
}

/// Reads a PEM certificate file and returns its UTC validity window from the
/// X.509 `TBSCertificate.validity` sequence.
pub fn cert_validity(path: &Path) -> Result<CertValidity, TlsError> {
    let pem = fs::read(path).map_err(err)?;
    let der = CertificateDer::from_pem_slice(&pem).map_err(err)?;
    let (nb, na) = parse_cert_validity(&der)?;
    let d = na.date();
    let not_after_date = format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day());
    Ok(CertValidity {
        not_before_unix: nb.unix_timestamp(),
        not_after_unix: na.unix_timestamp(),
        not_after_date,
    })
}

fn parse_cert_validity(der: &[u8]) -> Result<(OffsetDateTime, OffsetDateTime), TlsError> {
    let (cert_body, rest) = read_der_tlv(der, 0x30)?;
    if !rest.is_empty() {
        return Err(TlsError("trailing bytes after X.509 certificate".into()));
    }
    let (mut tbs, _) = read_der_tlv(cert_body, 0x30)?;
    // Optional explicit [0] version tag.
    if tbs.first() == Some(&0xa0) {
        let (_, after) = read_der_tlv(tbs, 0xa0)?;
        tbs = after;
    }
    // serialNumber (INTEGER)
    let (_, tbs) = read_der_tlv(tbs, 0x02)?;
    // signature (AlgorithmIdentifier SEQUENCE)
    let (_, tbs) = read_der_tlv(tbs, 0x30)?;
    // issuer (Name SEQUENCE)
    let (_, tbs) = read_der_tlv(tbs, 0x30)?;
    // validity (SEQUENCE { notBefore Time, notAfter Time })
    let (validity, _) = read_der_tlv(tbs, 0x30)?;
    let (not_before, rest) = read_der_time(validity)?;
    let (not_after, rest) = read_der_time(rest)?;
    if !rest.is_empty() {
        return Err(TlsError("trailing bytes in X.509 validity".into()));
    }
    Ok((not_before, not_after))
}

fn read_der_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), TlsError> {
    let Some((&tag, rest)) = input.split_first() else {
        return Err(TlsError("truncated X.509 DER".into()));
    };
    if tag != expected_tag {
        return Err(TlsError(format!(
            "unexpected X.509 DER tag 0x{tag:02x} (expected 0x{expected_tag:02x})"
        )));
    }
    let Some((&first_len, rest)) = rest.split_first() else {
        return Err(TlsError("truncated X.509 DER length".into()));
    };
    let (len, rest) = if first_len & 0x80 == 0 {
        (first_len as usize, rest)
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return Err(TlsError("invalid X.509 DER length".into()));
        }
        let mut len = 0usize;
        for &b in &rest[..n] {
            len = (len << 8) | (b as usize);
        }
        (len, &rest[n..])
    };
    if rest.len() < len {
        return Err(TlsError("truncated X.509 DER value".into()));
    }
    Ok((&rest[..len], &rest[len..]))
}

fn read_der_time(input: &[u8]) -> Result<(OffsetDateTime, &[u8]), TlsError> {
    let Some(&tag) = input.first() else {
        return Err(TlsError("truncated X.509 time".into()));
    };
    let (raw, rest) = read_der_tlv(input, tag)?;
    let s = std::str::from_utf8(raw).map_err(|_| TlsError("non-UTF-8 X.509 time".into()))?;
    let digits = s
        .strip_suffix('Z')
        .ok_or_else(|| TlsError("X.509 time missing Z suffix".into()))?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TlsError("X.509 time contains non-ASCII-digit bytes".into()));
    }
    let (year, tail) = match tag {
        // UTCTime: YYMMDDHHMMSSZ (RFC 5280: 50..99 -> 1950..1999, 00..49 -> 2000..2049)
        0x17 if digits.len() == 12 => {
            let yy: i32 = digits[0..2].parse().map_err(err)?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &digits[2..])
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 if digits.len() == 14 => {
            let year: i32 = digits[0..4].parse().map_err(err)?;
            (year, &digits[4..])
        }
        _ => return Err(TlsError(format!("unsupported X.509 time tag 0x{tag:02x}"))),
    };
    let month_u8: u8 = tail[0..2].parse().map_err(err)?;
    let month = time::Month::try_from(month_u8).map_err(err)?;
    let day: u8 = tail[2..4].parse().map_err(err)?;
    let hour: u8 = tail[4..6].parse().map_err(err)?;
    let min: u8 = tail[6..8].parse().map_err(err)?;
    let sec: u8 = tail[8..10].parse().map_err(err)?;
    let date = time::Date::from_calendar_date(year, month, day).map_err(err)?;
    let t = time::Time::from_hms(hour, min, sec).map_err(err)?;
    Ok((date.with_time(t).assume_utc(), rest))
}

/// TLS 1.3 only, X25519MLKEM768 preferred, ALPN h2 then http/1.1.
pub fn server_config(data_dir: &Path) -> Result<Arc<ServerConfig>, TlsError> {
    let paths = TlsPaths::new(data_dir);
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&paths.server_cert)
        .map_err(|e| TlsError(format!("{e} (run `kerosene tls renew`)")))?
        .collect::<Result<_, _>>()
        .map_err(err)?;
    let key = PrivateKeyDer::from_pem_file(&paths.server_key).map_err(err)?;
    let mut crypto = provider::default_provider();
    crypto.kx_groups = vec![kx_group::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1];
    let mut config = ServerConfig::builder_with_provider(Arc::new(crypto))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(err)?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(err)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_hostname_matches_proc() {
        let Ok(proc) = fs::read_to_string("/proc/sys/kernel/hostname") else {
            return;
        };
        assert_eq!(kernel_hostname().as_deref(), Some(proc.trim()));
    }

    #[test]
    fn cert_validity_parses_generated_ca_and_leaf() {
        let mut rnd = [0u8; 8];
        getrandom_fill(&mut rnd);
        let dir = std::env::temp_dir().join(format!("kerosene-tls-test-{}", hex(&rnd)));
        generate(&dir, &["localhost".into(), "127.0.0.1".into()]).unwrap();
        let paths = TlsPaths::new(&dir);
        let now = OffsetDateTime::now_utc().unix_timestamp();

        let leaf = cert_validity(&paths.server_cert).unwrap();
        assert!(leaf.not_before_unix < now);
        let leaf_days = (leaf.not_after_unix - now) / 86_400;
        assert!((798..=801).contains(&leaf_days), "leaf days={leaf_days}");
        assert_eq!(leaf.not_after_date.len(), 10);

        let ca = cert_validity(&paths.ca_cert).unwrap();
        assert!(ca.not_before_unix < now);
        let ca_days = (ca.not_after_unix - now) / 86_400;
        assert!((3648..=3651).contains(&ca_days), "ca days={ca_days}");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn read_der_time_rejects_malformed_inputs() {
        let make_tlv = |tag: u8, payload: &[u8]| -> Vec<u8> {
            let mut v = vec![tag, payload.len() as u8];
            v.extend_from_slice(payload);
            v
        };
        // 12 bytes of multi-byte UTF-8 ("é" * 6) + 'Z': would panic if sliced without ASCII check.
        let utf8_12 = "ééééééZ".as_bytes();
        assert_eq!(utf8_12.len(), 13);
        assert!(read_der_time(&make_tlv(0x17, utf8_12)).is_err());

        // 14 bytes of multi-byte UTF-8 ("é" * 7) + 'Z' for GeneralizedTime.
        let utf8_14 = "éééééééZ".as_bytes();
        assert_eq!(utf8_14.len(), 15);
        assert!(read_der_time(&make_tlv(0x18, utf8_14)).is_err());

        // Non-digit ASCII, missing Z, wrong length, invalid date, wrong tag.
        assert!(read_der_time(&make_tlv(0x17, b"26010100000aZ")).is_err());
        assert!(read_der_time(&make_tlv(0x17, b"260101000000")).is_err());
        assert!(read_der_time(&make_tlv(0x17, b"2601010000Z")).is_err());
        assert!(read_der_time(&make_tlv(0x17, b"261301000000Z")).is_err());
        assert!(read_der_time(&make_tlv(0x04, b"260101000000Z")).is_err());
    }
}
