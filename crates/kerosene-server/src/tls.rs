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
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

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

/// This machine's names and private addresses: `localhost`, the host name,
/// `<hostname>.local`, loopback, and every private interface address.
pub fn default_names() -> Vec<String> {
    let mut names = BTreeSet::new();
    names.insert("localhost".to_owned());
    names.insert("127.0.0.1".to_owned());
    names.insert("::1".to_owned());
    if let Ok(host) = fs::read_to_string("/proc/sys/kernel/hostname") {
        let host = host.trim();
        if !host.is_empty() && host != "localhost" {
            names.insert(host.to_owned());
            names.insert(format!("{host}.local"));
        }
    }
    for ip in interface_addresses() {
        if crate::net::is_private(ip) && !ip.is_loopback() {
            names.insert(ip.to_string());
        }
    }
    names.into_iter().collect()
}

fn interface_addresses() -> Vec<IpAddr> {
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

fn write_file(path: &Path, data: &[u8], mode: u32) -> Result<(), TlsError> {
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(err)?;
    f.write_all(data).map_err(err)?;
    f.sync_all().map_err(err)?;
    fs::rename(&tmp, path).map_err(err)
}

/// Creates a new CA and server certificate for `names`, replacing any in
/// `tls/`. Returns the CA certificate's SHA-256 fingerprint.
pub fn generate(data_dir: &Path, names: &[String]) -> Result<String, TlsError> {
    let paths = TlsPaths::new(data_dir);
    let dir = paths.ca_cert.parent().expect("tls dir");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(err)?;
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

    write_file(&paths.server_key, server_key.serialize_pem().as_bytes(), 0o600)?;
    write_file(&paths.server_cert, leaf_cert.pem().as_bytes(), 0o644)?;
    write_file(&paths.ca_cert, ca_cert.pem().as_bytes(), 0o644)?;
    write_file(&paths.names, (names.join("\n") + "\n").as_bytes(), 0o644)?;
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
