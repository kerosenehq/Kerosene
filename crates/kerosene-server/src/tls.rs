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
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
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

/// Persistent system TLS directory for systemd installs (survives vault purge).
pub const SYSTEM_TLS_DIR: &str = "/etc/kerosene/tls";

/// Default vault data directory for the systemd service.
pub const DEFAULT_SYSTEM_DATA_DIR: &str = "/var/lib/kerosene";

/// Required files in a Kerosene TLS directory. `ca.crt` comes last: the
/// migration writes them in this order.
const TLS_FILE_NAMES: [&str; 4] = ["server.key", "server.crt", "names.txt", "ca.crt"];

/// Largest file migrated from `DATA/tls`; certificates and keys take a few KiB.
const MAX_TLS_FILE: u64 = 1 << 20;

/// Paths of the files in a TLS directory (`/etc/kerosene/tls/` or `<data>/tls/`).
pub struct TlsPaths {
    /// CA certificate, for installing on devices.
    pub ca_cert: PathBuf,
    /// Server certificate chain.
    pub server_cert: PathBuf,
    /// Server private key (mode 0640 in `/etc/kerosene/tls`, 0600 in `DATA/tls`).
    pub server_key: PathBuf,
    /// The names and addresses in the certificate, one per line.
    pub names: PathBuf,
}

impl TlsPaths {
    /// The files under the resolved TLS directory for `data_dir`
    /// (`/etc/kerosene/tls` when present, falling back to `<data>/tls`).
    pub fn new(data_dir: &Path) -> Self {
        Self::from_dir(&resolve_dir(data_dir))
    }

    /// The files directly inside `dir`.
    pub fn from_dir(dir: &Path) -> Self {
        TlsPaths {
            ca_cert: dir.join("ca.crt"),
            server_cert: dir.join("server.crt"),
            server_key: dir.join("server.key"),
            names: dir.join("names.txt"),
        }
    }

    /// The files under `<data>/tls/` (ignoring `/etc/kerosene/tls`).
    pub fn in_data_dir(data_dir: &Path) -> Self {
        Self::from_dir(&data_dir.join("tls"))
    }
}

fn has_all_files(dir: &Path) -> bool {
    TLS_FILE_NAMES.iter().all(|name| dir.join(name).is_file())
}

/// Resolves the TLS directory for `data_dir`: prefers `/etc/kerosene/tls` when
/// complete (unless `data_dir` is a non-system vault with its own `tls/ca.crt`),
/// falling back to `DATA/tls`.
pub fn resolve_dir(data_dir: &Path) -> PathBuf {
    resolve_dir_with(data_dir, Path::new(SYSTEM_TLS_DIR))
}

/// Testable version of [`resolve_dir`] with an explicit system TLS path.
pub fn resolve_dir_with(data_dir: &Path, system_tls_dir: &Path) -> PathBuf {
    let data_tls = data_dir.join("tls");
    // An interrupted migration leaves only some of the files there, and
    // DATA/tls still whole.
    let sys_has_cert = has_all_files(system_tls_dir);
    let data_has_cert = data_tls.join("ca.crt").exists();
    if sys_has_cert && (!data_has_cert || data_dir == Path::new(DEFAULT_SYSTEM_DATA_DIR)) {
        system_tls_dir.to_path_buf()
    } else {
        data_tls
    }
}

/// Default CA certificate path for CLI commands: looks in `/etc/kerosene/tls`
/// first and falls back to `DATA/tls`.
pub fn default_ca_path(data_dir: &Path) -> PathBuf {
    TlsPaths::new(data_dir).ca_cert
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
/// `DATA/tls/`. Returns the CA certificate's SHA-256 fingerprint.
pub fn generate(data_dir: &Path, names: &[String]) -> Result<String, TlsError> {
    let paths = TlsPaths::in_data_dir(data_dir);
    let dir = paths.ca_cert.parent().expect("tls dir");
    if !data_dir.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(data_dir)
            .map_err(err)?;
    }
    // The service can keep its vault in a folder that belongs to root, such as
    // a mount point. Its own `tls` folder then tells who must read the key.
    let owner = match VaultOwner::from_vault_dir(data_dir).map_err(err)? {
        Some(owner) => Some(owner),
        None => VaultOwner::from_vault_dir(dir).map_err(err)?,
    };
    mkdir_private_owned(dir, owner).map_err(err)?;
    generate_files(dir, names, owner, 0o600)
}

fn system_owner(group_gid: u32) -> Option<VaultOwner> {
    // SAFETY: geteuid has no preconditions and never fails.
    if unsafe { libc::geteuid() } == 0 {
        Some(VaultOwner::from_ids(0, group_gid))
    } else {
        None
    }
}

fn ensure_dir_mode_owned(dir: &Path, mode: u32, owner: Option<VaultOwner>) -> Result<(), TlsError> {
    match fs::DirBuilder::new().mode(mode).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(err(e)),
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .map_err(err)?;
    if let Some(o) = owner {
        o.apply_fd(f.as_raw_fd()).map_err(err)?;
    }
    f.set_permissions(fs::Permissions::from_mode(mode)).map_err(err)?;
    Ok(())
}

fn ensure_system_tls_dir(tls_dir: &Path, group_gid: u32) -> Result<Option<VaultOwner>, TlsError> {
    let owner = system_owner(group_gid);
    if let Some(parent) = tls_dir.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(parent)
            .map_err(err)?;
        let root_owner = system_owner(0);
        ensure_dir_mode_owned(parent, 0o755, root_owner)?;
    }
    ensure_dir_mode_owned(tls_dir, 0o750, owner)?;
    Ok(owner)
}

/// Creates a new CA and server certificate in `tls_dir` (e.g. `/etc/kerosene/tls`),
/// owned `root:<group_gid>`, directory mode `0750`, key mode `0640`.
pub fn generate_system(tls_dir: &Path, names: &[String], group_gid: u32) -> Result<String, TlsError> {
    let owner = ensure_system_tls_dir(tls_dir, group_gid)?;
    generate_files(tls_dir, names, owner, 0o640)
}

/// Enforces `0750` on `tls_dir`, `0640` on `server.key`, `0644` on the public
/// TLS files, and `root:<group_gid>` ownership (when running as root). Useful
/// on reinstall when the `kerosene` group was recreated with a new numeric GID.
pub fn ensure_system_perms(tls_dir: &Path, group_gid: u32) -> Result<(), TlsError> {
    let owner = ensure_system_tls_dir(tls_dir, group_gid)?;
    let dir_fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(tls_dir)
        .map_err(err)?;
    for name in TLS_FILE_NAMES {
        let mode = if name == "server.key" { 0o640 } else { 0o644 };
        let c = CString::new(name).map_err(err)?;
        // SAFETY: dir_fd is an open directory descriptor and c is NUL-terminated.
        let fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(err(io::Error::last_os_error()));
        }
        // SAFETY: fd was returned by openat and is owned here.
        let f = unsafe { File::from_raw_fd(fd) };
        let meta = f.metadata().map_err(err)?;
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(TlsError(format!("unexpected file type or hard link for {name}")));
        }
        if let Some(o) = owner {
            o.apply_fd(f.as_raw_fd()).map_err(err)?;
        }
        f.set_permissions(fs::Permissions::from_mode(mode)).map_err(err)?;
    }
    Ok(())
}

/// Migrates a 1.3.x `DATA/tls` directory into `system_tls_dir` once: copies all
/// four files without following symlinks, verifies the copied bytes and TLS
/// config, and only then removes the old files in `DATA/tls`. If it is
/// interrupted, `DATA/tls` stays in use until the copy is complete, and the
/// next call starts over or finishes the removal. Old files that cannot be
/// removed only cause a warning.
/// Returns `Ok(true)` if a migration happened, `Ok(false)` if not needed.
pub fn migrate_dir_to_system(
    data_dir: &Path,
    system_tls_dir: &Path,
    group_gid: u32,
) -> Result<bool, TlsError> {
    let old_dir = data_dir.join("tls");
    if has_all_files(system_tls_dir) {
        warn_not_removed(remove_migrated_leftovers(&old_dir, system_tls_dir), &old_dir);
        return Ok(false);
    }
    if !old_dir.join("ca.crt").exists() {
        return Ok(false);
    }
    let old_fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&old_dir)
        .map_err(err)?;

    let mut copies: Vec<(&str, Vec<u8>, u32)> = Vec::with_capacity(TLS_FILE_NAMES.len());
    for name in TLS_FILE_NAMES {
        let (_, bytes) = read_old_file(&old_fd, name)
            .map_err(|e| TlsError(format!("cannot read {}/{name}: {e}", old_dir.display())))?;
        let mode = if name == "server.key" { 0o640 } else { 0o644 };
        copies.push((name, bytes, mode));
    }

    // Each write is atomic and fsynced. Every copy is checked before the last
    // file, ca.crt, makes the new directory the one in use.
    let owner = ensure_system_tls_dir(system_tls_dir, group_gid)?;
    for (name, bytes, mode) in &copies {
        if *name == "ca.crt" {
            server_config_in_dir(system_tls_dir)?;
            CertificateDer::from_pem_slice(bytes).map_err(err)?;
        }
        write_file(system_tls_dir, name, bytes, *mode, owner)?;
        let read_back = fs::read(system_tls_dir.join(name)).map_err(err)?;
        if read_back != *bytes {
            return Err(TlsError(format!(
                "verification failed after copying {name} to {}",
                system_tls_dir.display()
            )));
        }
    }
    ca_fingerprint_in_dir(system_tls_dir)?;

    warn_not_removed(remove_old_files(old_fd, &old_dir), &old_dir);
    Ok(true)
}

/// The copy is complete, so files left in `DATA/tls` must not stop setup.
fn warn_not_removed(removal: Result<(), TlsError>, old_dir: &Path) {
    if let Err(e) = removal {
        eprintln!(
            "warning: cannot remove the old TLS files in {}: {e}",
            old_dir.display()
        );
    }
}

/// Reads one file of `DATA/tls`, which the service user controls, as root.
fn read_old_file(old_fd: &File, name: &str) -> io::Result<(fs::Metadata, Vec<u8>)> {
    let c = CString::new(name)?;
    // O_NONBLOCK: opening a named pipe put there would wait forever.
    // SAFETY: old_fd is an open directory descriptor and c is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            old_fd.as_raw_fd(),
            c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd was returned by openat and is owned here.
    let f = unsafe { File::from_raw_fd(fd) };
    let meta = f.metadata()?;
    // The service user could hard-link another file into the folder.
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(io::Error::other("not a regular file or has hard links"));
    }
    let mut bytes = Vec::new();
    f.take(MAX_TLS_FILE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_TLS_FILE {
        return Err(io::Error::other("file is too large"));
    }
    Ok((meta, bytes))
}

/// Removes the TLS files of `DATA/tls` through `old_fd` (no symlink races),
/// then the folder if it is empty. `ca.crt` goes first and for good: a custom
/// data folder uses `DATA/tls` for as long as it is there.
fn remove_old_files(old_fd: File, old_dir: &Path) -> Result<(), TlsError> {
    for name in TLS_FILE_NAMES.iter().rev() {
        let c = CString::new(*name).map_err(err)?;
        // SAFETY: old_fd is an open directory descriptor and c is NUL-terminated.
        if unsafe { libc::unlinkat(old_fd.as_raw_fd(), c.as_ptr(), 0) } != 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::NotFound {
                return Err(err(e));
            }
        }
        if *name == "ca.crt" {
            old_fd.sync_all().map_err(err)?;
        }
    }
    drop(old_fd);
    let _ = fs::remove_dir(old_dir);
    Ok(())
}

/// Finishes a removal that was interrupted after the copy was complete: only
/// when every file still in `DATA/tls` is the same as the copy. Anything else
/// can be the certificate of a custom vault and is kept.
fn remove_migrated_leftovers(old_dir: &Path, system_tls_dir: &Path) -> Result<(), TlsError> {
    let Ok(old_fd) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(old_dir)
    else {
        return Ok(());
    };
    // The same folder mounted at both places.
    let (old, sys) = (
        old_fd.metadata().map_err(err)?,
        fs::metadata(system_tls_dir).map_err(err)?,
    );
    if (old.dev(), old.ino()) == (sys.dev(), sys.ino()) {
        return Ok(());
    }
    let copied = |name: &str| {
        let path = system_tls_dir.join(name);
        // A link to the old file, or the old file mounted there, is no copy.
        let Ok(new) = fs::symlink_metadata(&path) else {
            return false;
        };
        match read_old_file(&old_fd, name) {
            _ if !new.is_file() => false,
            Ok((old, bytes)) => {
                (old.dev(), old.ino()) != (new.dev(), new.ino()) && fs::read(&path).is_ok_and(|b| b == bytes)
            }
            Err(e) => e.kind() == io::ErrorKind::NotFound,
        }
    };
    if TLS_FILE_NAMES.iter().all(|name| copied(name)) {
        remove_old_files(old_fd, old_dir)?;
    }
    Ok(())
}

/// Checks whether an existing TLS directory is valid at `now_unix` and covers
/// every name in `required_names` (case-insensitive). Returns the CA
/// fingerprint when reusable, or a human-readable reason why it must be
/// regenerated.
pub fn check_reusable(
    tls_dir: &Path,
    required_names: &[String],
    now_unix: i64,
) -> std::result::Result<String, String> {
    let paths = TlsPaths::from_dir(tls_dir);
    for (label, path) in [
        ("ca.crt", &paths.ca_cert),
        ("server.crt", &paths.server_cert),
        ("server.key", &paths.server_key),
        ("names.txt", &paths.names),
    ] {
        if !path.is_file() {
            return Err(format!("missing {label}"));
        }
    }
    server_config_in_dir(tls_dir).map_err(|e| format!("certificate/key unusable ({e})"))?;
    let fp = ca_fingerprint_in_dir(tls_dir).map_err(|e| format!("CA unreadable ({e})"))?;

    let leaf = cert_validity(&paths.server_cert).map_err(|e| format!("server cert unreadable ({e})"))?;
    if now_unix < leaf.not_before_unix || now_unix >= leaf.not_after_unix {
        return Err(format!(
            "server certificate is expired (notAfter {})",
            leaf.not_after_date
        ));
    }
    let ca = cert_validity(&paths.ca_cert).map_err(|e| format!("CA cert unreadable ({e})"))?;
    if now_unix < ca.not_before_unix || now_unix >= ca.not_after_unix {
        return Err(format!(
            "CA certificate is expired (notAfter {})",
            ca.not_after_date
        ));
    }

    let covered = names_in_dir(tls_dir).map_err(|e| format!("names.txt unreadable ({e})"))?;
    for req in required_names {
        if !covered.iter().any(|c| c.eq_ignore_ascii_case(req)) {
            return Err(format!("certificate does not cover {req}"));
        }
    }
    Ok(fp)
}

fn generate_files(
    dir: &Path,
    names: &[String],
    owner: Option<VaultOwner>,
    key_mode: u32,
) -> Result<String, TlsError> {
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
        key_mode,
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

/// The CA certificate's fingerprint, read from the resolved `ca.crt`.
pub fn ca_fingerprint(data_dir: &Path) -> Result<String, TlsError> {
    ca_fingerprint_in_dir(&resolve_dir(data_dir))
}

/// The CA certificate's fingerprint, read from `tls_dir/ca.crt`.
pub fn ca_fingerprint_in_dir(tls_dir: &Path) -> Result<String, TlsError> {
    let pem = fs::read(TlsPaths::from_dir(tls_dir).ca_cert).map_err(err)?;
    let der = CertificateDer::from_pem_slice(&pem).map_err(err)?;
    Ok(fingerprint(&der))
}

/// The names the certificate covers.
pub fn names(data_dir: &Path) -> Result<Vec<String>, TlsError> {
    names_in_dir(&resolve_dir(data_dir))
}

/// The names listed in `tls_dir/names.txt`.
pub fn names_in_dir(tls_dir: &Path) -> Result<Vec<String>, TlsError> {
    let text = fs::read_to_string(TlsPaths::from_dir(tls_dir).names).map_err(err)?;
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
    server_config_in_dir(&resolve_dir(data_dir))
}

/// Loads TLS 1.3 server config directly from `tls_dir`.
pub fn server_config_in_dir(tls_dir: &Path) -> Result<Arc<ServerConfig>, TlsError> {
    let paths = TlsPaths::from_dir(tls_dir);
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

    #[test]
    fn resolve_dir_prefers_system_tls_and_falls_back_to_data_tls() {
        let mut rnd = [0u8; 8];
        getrandom_fill(&mut rnd);
        let root = std::env::temp_dir().join(format!("kerosene-tls-res-{}", hex(&rnd)));
        let sys = root.join("etc-tls");
        let custom = root.join("custom-data");
        fs::create_dir_all(&custom).unwrap();

        // Neither exists -> falls back to DATA/tls.
        assert_eq!(resolve_dir_with(&custom, &sys), custom.join("tls"));

        // System TLS exists, DATA/tls does not -> uses system TLS.
        generate_system(&sys, &["localhost".into(), "nas.local".into()], 0).unwrap();
        assert_eq!(resolve_dir_with(&custom, &sys), sys);
        assert_eq!(resolve_dir_with(Path::new(DEFAULT_SYSTEM_DATA_DIR), &sys), sys);

        // Non-system DATA/tls exists alongside system TLS -> keeps DATA/tls isolated.
        generate(&custom, &["localhost".into()]).unwrap();
        assert_eq!(resolve_dir_with(&custom, &sys), custom.join("tls"));

        fs::remove_dir_all(&root).unwrap();
    }

    /// Stops the migration at each file in turn, as a crash or a full disk
    /// would: DATA/tls stays in use, and the next run finishes with the same CA.
    #[test]
    fn interrupted_migration_keeps_the_ca() {
        let mut rnd = [0u8; 8];
        getrandom_fill(&mut rnd);
        let root = std::env::temp_dir().join(format!("kerosene-tls-int-{}", hex(&rnd)));
        for blocked in TLS_FILE_NAMES {
            let data = root.join(blocked).join("data");
            let sys = root.join(blocked).join("etc/kerosene/tls");
            fs::create_dir_all(&data).unwrap();
            let fp = generate(&data, &["localhost".into(), "nas.local".into()]).unwrap();

            // A rename onto a directory that is not empty fails.
            fs::create_dir_all(sys.join(blocked).join("x")).unwrap();
            migrate_dir_to_system(&data, &sys, 0).unwrap_err();
            fs::remove_dir_all(sys.join(blocked)).unwrap();

            assert_eq!(resolve_dir_with(&data, &sys), data.join("tls"), "{blocked}");
            server_config_in_dir(&data.join("tls")).unwrap();
            assert!(migrate_dir_to_system(&data, &sys, 0).unwrap(), "{blocked}");
            assert_eq!(resolve_dir_with(&data, &sys), sys);
            let now = OffsetDateTime::now_utc().unix_timestamp();
            assert_eq!(check_reusable(&sys, &["nas.local".into()], now).unwrap(), fp);
            assert!(!data.join("tls").exists());
        }
        fs::remove_dir_all(&root).unwrap();
    }

    /// Stops the removal of the old files at every point: the new directory is
    /// in use as soon as any of them is gone, and the next run cleans up.
    #[test]
    fn interrupted_removal_keeps_the_ca() {
        let mut rnd = [0u8; 8];
        getrandom_fill(&mut rnd);
        let root = std::env::temp_dir().join(format!("kerosene-tls-rem-{}", hex(&rnd)));
        for removed in 0..=TLS_FILE_NAMES.len() {
            let data = root.join(removed.to_string()).join("vault");
            let sys = root.join(removed.to_string()).join("etc/kerosene/tls");
            fs::create_dir_all(&data).unwrap();
            let fp = generate(&data, &["localhost".into()]).unwrap();
            let old = data.join("tls");
            let files: Vec<_> = TLS_FILE_NAMES
                .iter()
                .rev()
                .map(|n| (n, fs::read(old.join(n)).unwrap()))
                .collect();
            assert!(migrate_dir_to_system(&data, &sys, 0).unwrap());
            fs::create_dir(&old).unwrap();
            for (name, bytes) in files.iter().skip(removed) {
                fs::write(old.join(name), bytes).unwrap();
            }

            let used = resolve_dir_with(&data, &sys);
            assert_eq!(used, if removed == 0 { old.clone() } else { sys.clone() });
            assert!(has_all_files(&used), "{removed}");
            assert!(!migrate_dir_to_system(&data, &sys, 0).unwrap());
            assert!(!old.exists(), "{removed}");
            assert_eq!(resolve_dir_with(&data, &sys), sys);
            assert_eq!(ca_fingerprint_in_dir(&sys).unwrap(), fp);
        }

        // Another vault's own certificate is not a leftover.
        let own = root.join("own");
        fs::create_dir_all(&own).unwrap();
        generate(&own, &["localhost".into()]).unwrap();
        let sys = root.join("0/etc/kerosene/tls");
        assert!(!migrate_dir_to_system(&own, &sys, 0).unwrap());
        assert!(has_all_files(&own.join("tls")));

        // Nor is a certificate without a CA next to it.
        fs::remove_file(own.join("tls/ca.crt")).unwrap();
        assert!(!migrate_dir_to_system(&own, &sys, 0).unwrap());
        assert!(own.join("tls/server.key").exists());

        // Nor are files that the new directory only links to.
        let links = root.join("links");
        fs::create_dir_all(&links).unwrap();
        fs::remove_dir_all(own.join("tls")).unwrap();
        generate(&own, &["localhost".into()]).unwrap();
        for name in TLS_FILE_NAMES {
            std::os::unix::fs::symlink(own.join("tls").join(name), links.join(name)).unwrap();
        }
        assert!(!migrate_dir_to_system(&own, &links, 0).unwrap());
        assert!(has_all_files(&links));

        // Nor is the new directory itself, reached through a link.
        let linked = root.join("linked");
        std::os::unix::fs::symlink(sys.parent().unwrap(), &linked).unwrap();
        assert!(!migrate_dir_to_system(&linked, &sys, 0).unwrap());
        assert!(has_all_files(&sys));
        fs::remove_dir_all(&root).unwrap();
    }

    /// `ca.crt` is the first file to go: the removal stops here at a folder
    /// in place of `names.txt`, with the key still there.
    #[test]
    fn the_old_ca_is_removed_first() {
        let mut rnd = [0u8; 8];
        getrandom_fill(&mut rnd);
        let root = std::env::temp_dir().join(format!("kerosene-tls-ord-{}", hex(&rnd)));
        fs::create_dir_all(&root).unwrap();
        generate(&root, &["localhost".into()]).unwrap();
        let old = root.join("tls");
        fs::remove_file(old.join("names.txt")).unwrap();
        fs::create_dir(old.join("names.txt")).unwrap();
        remove_old_files(File::open(&old).unwrap(), &old).unwrap_err();
        assert!(!old.join("ca.crt").exists());
        assert!(old.join("server.key").exists());
        fs::remove_dir_all(&root).unwrap();
    }

    /// Old files that cannot be removed do not stop setup, neither right
    /// after the copy nor on the next run. (Root can remove them.)
    #[test]
    fn old_files_that_stay_do_not_stop_setup() {
        let mut rnd = [0u8; 8];
        getrandom_fill(&mut rnd);
        let root = std::env::temp_dir().join(format!("kerosene-tls-ro-{}", hex(&rnd)));
        let data = root.join("vault");
        let sys = root.join("etc/kerosene/tls");
        fs::create_dir_all(&data).unwrap();
        let fp = generate(&data, &["localhost".into()]).unwrap();
        let old = data.join("tls");
        fs::set_permissions(&old, fs::Permissions::from_mode(0o500)).unwrap();
        assert!(migrate_dir_to_system(&data, &sys, 0).unwrap());
        assert!(!migrate_dir_to_system(&data, &sys, 0).unwrap());
        let used = resolve_dir_with(&data, &sys);
        assert!(has_all_files(&used));
        assert_eq!(ca_fingerprint_in_dir(&used).unwrap(), fp);
        assert_eq!(ca_fingerprint_in_dir(&sys).unwrap(), fp);

        if old.exists() {
            fs::set_permissions(&old, fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert!(!migrate_dir_to_system(&data, &sys, 0).unwrap());
        assert!(!old.exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn generate_system_migrate_and_reusable_checks() {
        let mut rnd = [0u8; 8];
        getrandom_fill(&mut rnd);
        let root = std::env::temp_dir().join(format!("kerosene-tls-mig-{}", hex(&rnd)));
        let data = root.join("data");
        let sys = root.join("etc/kerosene/tls");
        fs::create_dir_all(&data).unwrap();

        let fp = generate(
            &data,
            &["localhost".into(), "box.local".into(), "192.168.1.20".into()],
        )
        .unwrap();
        let old_ca = fs::read(data.join("tls/ca.crt")).unwrap();
        let old_key = fs::read(data.join("tls/server.key")).unwrap();

        // A hard-linked file is refused before anything is copied or removed.
        let link = root.join("link");
        fs::hard_link(data.join("tls/server.key"), &link).unwrap();
        let err_link = migrate_dir_to_system(&data, &sys, 0).unwrap_err().to_string();
        assert!(err_link.contains("hard links"), "{err_link}");
        assert!(!sys.exists());
        assert_eq!(fs::read(data.join("tls/server.key")).unwrap(), old_key);
        fs::remove_file(&link).unwrap();

        // A named pipe or a huge file is refused, not waited for or read.
        let names = data.join("tls/names.txt");
        let old_names = fs::read(&names).unwrap();
        fs::remove_file(&names).unwrap();
        let c = CString::new(names.to_str().unwrap()).unwrap();
        // SAFETY: c is a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let (d, s) = (data.clone(), sys.clone());
        std::thread::spawn(move || tx.send(migrate_dir_to_system(&d, &s, 0).unwrap_err().to_string()));
        let err_pipe = rx.recv_timeout(std::time::Duration::from_secs(20)).unwrap();
        assert!(err_pipe.contains("not a regular file"), "{err_pipe}");
        fs::remove_file(&names).unwrap();
        File::create(&names).unwrap().set_len(1 << 30).unwrap();
        let err_big = migrate_dir_to_system(&data, &sys, 0).unwrap_err().to_string();
        assert!(err_big.contains("too large"), "{err_big}");
        assert!(!sys.exists());
        fs::write(&names, old_names).unwrap();

        // Migrate DATA/tls -> sys once.
        assert!(migrate_dir_to_system(&data, &sys, 0).unwrap());
        assert!(!data.join("tls").exists(), "old DATA/tls should be removed");
        assert_eq!(fs::read(sys.join("ca.crt")).unwrap(), old_ca);
        assert_eq!(fs::read(sys.join("server.key")).unwrap(), old_key);
        assert_eq!(fs::metadata(&sys).unwrap().permissions().mode() & 0o777, 0o750);
        assert_eq!(
            fs::metadata(sys.join("server.key")).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(
            fs::metadata(sys.join("ca.crt")).unwrap().permissions().mode() & 0o777,
            0o644
        );
        // Second call is a no-op.
        assert!(!migrate_dir_to_system(&data, &sys, 0).unwrap());

        let now = OffsetDateTime::now_utc().unix_timestamp();
        // Valid and names this host -> reusable with same fingerprint.
        assert_eq!(check_reusable(&sys, &["box.local".into()], now).unwrap(), fp);
        // Hostname changed -> rejected with reason.
        let err_host = check_reusable(&sys, &["other.local".into()], now).unwrap_err();
        assert!(err_host.contains("other.local"), "{err_host}");
        // Expired -> rejected with reason.
        let err_exp = check_reusable(&sys, &["box.local".into()], now + 900 * 86_400).unwrap_err();
        assert!(err_exp.contains("expired"), "{err_exp}");

        // ensure_system_perms fixes overly loose/tight modes.
        fs::set_permissions(sys.join("server.key"), fs::Permissions::from_mode(0o600)).unwrap();
        ensure_system_perms(&sys, 0).unwrap();
        assert_eq!(
            fs::metadata(sys.join("server.key")).unwrap().permissions().mode() & 0o777,
            0o640
        );

        fs::remove_dir_all(&root).unwrap();
    }
}
