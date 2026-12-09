//! On-disk device roster ciphertext (`vault.roster`) and the server's public
//! unlock-auth mirror (`devices.auth`) stored beside `vault.header`
//! (FORMAT.md section 13.5).
//!
//! Both files are readable while the server is locked (before `K_server`
//! opens `index.db`):
//! - `vault.roster` is pure XChaCha20-Poly1305 ciphertext under `K_meta`,
//!   authenticated by slot type `0x05` (`SHA-256(vault.roster)`) inside
//!   `vault.header`.
//! - `devices.auth` holds only the public signing keys (`device_id`,
//!   `pk_ed`, `pk_mldsa`) of unlock-capable devices so a locked server can
//!   verify challenge-response unlock signatures. No device names, roles or
//!   timestamps appear in it, and clients never trust it for sync.
//! - `devices.blocked` lists device IDs blocked by a panic lock. The locked
//!   server cannot change the roster, so it refuses these devices' unlock
//!   and panic attempts until a key holder revokes or keeps them.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use kerosene_crypto::{Ciphertext, DeviceId, DeviceRole, DeviceRoster, ED25519_PK_LEN, ML_DSA_65_PK_LEN};

use crate::error::IoContext;
use crate::fsutil::write_atomic;
use crate::{Error, Result};

/// Sealed device roster ciphertext file in the vault directory.
pub(crate) const ROSTER: &str = "vault.roster";
/// Public challenge-response verifying keys for locked-server device unlock.
pub(crate) const DEVICES_AUTH: &str = "devices.auth";
/// Device IDs blocked by a panic lock, cleared by a revoke or a keep.
pub(crate) const DEVICES_BLOCKED: &str = "devices.blocked";

const BLOCKED_MAGIC: &[u8; 4] = b"KRDB";
const BLOCKED_VERSION: u8 = 1;
/// The roster holds at most 16 devices; a few more leave room for IDs
/// blocked just before a revoke.
const MAX_BLOCKED: usize = 32;

const AUTH_MAGIC: &[u8; 4] = b"KRDA";
const AUTH_VERSION_V1: u8 = 1;
const AUTH_VERSION: u8 = 2;
const MAX_AUTH_ENTRIES: usize = 16;
const AUTH_ENTRY_LEN_V1: usize = 16 + ED25519_PK_LEN + ML_DSA_65_PK_LEN; // 2000
const AUTH_ENTRY_LEN: usize = 16 + 1 + ED25519_PK_LEN + ML_DSA_65_PK_LEN; // 2001

/// One enrolled device's public signing keys and role, read by a locked server
/// to verify challenge-response unlock (`role = 1/2`) or locked drop-upload
/// (`role = 3`) proofs.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceAuthEntry {
    /// Device ID (matches a type-4 slot in `vault.header` unless `role == Uploader`).
    pub device_id: DeviceId,
    /// Device role (`Client = 1`, `Sync = 2`, `Uploader = 3`).
    pub role: DeviceRole,
    /// Ed25519 public key (32 bytes).
    pub pk_ed: [u8; ED25519_PK_LEN],
    /// ML-DSA-65 public key (1952 bytes).
    pub pk_mldsa: Box<[u8; ML_DSA_65_PK_LEN]>,
}

impl DeviceAuthEntry {
    /// Builds the server's clear auth mirror from a decrypted [`DeviceRoster`]:
    /// includes unlock-capable devices (`can_unlock == true`) and locked
    /// background uploaders (`role == DeviceRole::Uploader`).
    pub fn from_roster(roster: &DeviceRoster) -> Vec<Self> {
        roster
            .entries
            .iter()
            .filter(|e| e.can_unlock || e.role == DeviceRole::Uploader)
            .map(|e| DeviceAuthEntry {
                device_id: e.public.device_id,
                role: e.role,
                pk_ed: e.public.pk_ed,
                pk_mldsa: e.public.pk_mldsa.clone(),
            })
            .collect()
    }
}

/// Encodes `devices.auth` (deterministic binary: `KRDA || 0x02 || count || entries`).
pub fn encode_auth_table(entries: &[DeviceAuthEntry]) -> Result<Vec<u8>> {
    if entries.len() > MAX_AUTH_ENTRIES {
        return Err(Error::Refused("too many device auth entries"));
    }
    let mut sorted = entries.to_vec();
    sorted.sort_by_key(|e| e.device_id);
    for w in sorted.windows(2) {
        if w[0].device_id == w[1].device_id {
            return Err(Error::Refused("duplicate device ID in auth table"));
        }
    }
    let mut out = Vec::with_capacity(6 + sorted.len() * AUTH_ENTRY_LEN);
    out.extend_from_slice(AUTH_MAGIC);
    out.push(AUTH_VERSION);
    out.push(sorted.len() as u8);
    for e in &sorted {
        out.extend_from_slice(e.device_id.as_bytes());
        out.push(e.role as u8);
        out.extend_from_slice(&e.pk_ed);
        out.extend_from_slice(&e.pk_mldsa[..]);
    }
    Ok(out)
}

/// Decodes `devices.auth` (supports both v1 without role byte and v2 with role byte).
pub fn decode_auth_table(bytes: &[u8]) -> Result<Vec<DeviceAuthEntry>> {
    if bytes.len() < 6 || &bytes[0..4] != AUTH_MAGIC {
        return Err(Error::Corrupt("malformed devices.auth header"));
    }
    let version = bytes[4];
    let entry_len = match version {
        AUTH_VERSION_V1 => AUTH_ENTRY_LEN_V1,
        AUTH_VERSION => AUTH_ENTRY_LEN,
        _ => return Err(Error::Corrupt("unsupported devices.auth version")),
    };
    let count = bytes[5] as usize;
    if count > MAX_AUTH_ENTRIES || bytes.len() != 6 + count * entry_len {
        return Err(Error::Corrupt("malformed devices.auth length"));
    }
    let mut out = Vec::with_capacity(count);
    let mut pos = 6;
    let mut prev: Option<DeviceId> = None;
    for _ in 0..count {
        let device_id = DeviceId::from_bytes(bytes[pos..pos + 16].try_into().expect("16"));
        pos += 16;
        if let Some(p) = prev
            && device_id <= p
        {
            return Err(Error::Corrupt("devices.auth not sorted"));
        }
        prev = Some(device_id);
        let role = if version == AUTH_VERSION {
            let r =
                DeviceRole::from_u8(bytes[pos]).map_err(|_| Error::Corrupt("bad role in devices.auth"))?;
            pos += 1;
            r
        } else {
            DeviceRole::Client
        };
        let pk_ed: [u8; ED25519_PK_LEN] = bytes[pos..pos + ED25519_PK_LEN].try_into().expect("32");
        pos += ED25519_PK_LEN;
        let pk_mldsa: Box<[u8; ML_DSA_65_PK_LEN]> =
            Box::new(bytes[pos..pos + ML_DSA_65_PK_LEN].try_into().expect("1952"));
        pos += ML_DSA_65_PK_LEN;
        out.push(DeviceAuthEntry {
            device_id,
            role,
            pk_ed,
            pk_mldsa,
        });
    }
    Ok(out)
}

/// Reads the sealed device roster bytes (`vault.roster`), or `None` if no
/// device roster has been created yet.
pub fn read_roster(dir: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(dir.join(ROSTER)) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::Io {
            context: "read device roster",
            source: e,
        }),
    }
}

/// Reads the public device auth table (`devices.auth`), or empty if absent.
pub fn read_auth_table(dir: &Path) -> Result<Vec<DeviceAuthEntry>> {
    match fs::read(dir.join(DEVICES_AUTH)) {
        Ok(b) => decode_auth_table(&b),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(Error::Io {
            context: "read device auth table",
            source: e,
        }),
    }
}

/// Atomically writes `vault.roster` and `devices.auth` (before writing
/// `vault.header` so a crash never points a header at a missing roster).
pub(crate) fn write_roster_and_auth(
    dir: &Path,
    sealed_roster: &Ciphertext,
    auth_entries: &[DeviceAuthEntry],
) -> Result<()> {
    write_atomic(dir, ROSTER, sealed_roster)?;
    let auth_bytes = encode_auth_table(auth_entries)?;
    write_auth_raw(dir, &auth_bytes)
}

pub(crate) fn write_auth_raw(dir: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = dir.join(format!("{DEVICES_AUTH}.tmp"));
    let _ = fs::remove_file(&tmp);
    let mut f = crate::fsutil::create_private(&tmp).ctx("create temporary devices.auth")?;
    std::io::Write::write_all(&mut f, bytes).ctx("write devices.auth")?;
    f.sync_all().ctx("fsync devices.auth")?;
    drop(f);
    fs::rename(&tmp, dir.join(DEVICES_AUTH)).ctx("replace devices.auth")?;
    crate::fsutil::fsync_dir(dir)?;
    Ok(())
}

fn encode_blocked(ids: &[DeviceId]) -> Result<Vec<u8>> {
    if ids.len() > MAX_BLOCKED {
        return Err(Error::Refused("too many blocked devices"));
    }
    let mut sorted = ids.to_vec();
    sorted.sort();
    sorted.dedup();
    let mut out = Vec::with_capacity(6 + sorted.len() * 16);
    out.extend_from_slice(BLOCKED_MAGIC);
    out.push(BLOCKED_VERSION);
    out.push(sorted.len() as u8);
    for id in &sorted {
        out.extend_from_slice(id.as_bytes());
    }
    Ok(out)
}

fn decode_blocked(bytes: &[u8]) -> Result<Vec<DeviceId>> {
    if bytes.len() < 6 || &bytes[0..4] != BLOCKED_MAGIC || bytes[4] != BLOCKED_VERSION {
        return Err(Error::Corrupt("malformed devices.blocked"));
    }
    let count = bytes[5] as usize;
    if count > MAX_BLOCKED || bytes.len() != 6 + count * 16 {
        return Err(Error::Corrupt("malformed devices.blocked length"));
    }
    Ok(bytes[6..]
        .as_chunks::<16>()
        .0
        .iter()
        .map(|c| DeviceId::from_bytes(*c))
        .collect())
}

/// Reads the device IDs a panic blocked (empty if none). A damaged file
/// is an error, never an empty list: a server must not unblock by accident.
pub fn read_blocked(dir: &Path) -> Result<Vec<DeviceId>> {
    match fs::read(dir.join(DEVICES_BLOCKED)) {
        Ok(b) => decode_blocked(&b),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(Error::Io {
            context: "read blocked devices",
            source: e,
        }),
    }
}

fn write_blocked(dir: &Path, ids: &[DeviceId]) -> Result<()> {
    if ids.is_empty() {
        match fs::remove_file(dir.join(DEVICES_BLOCKED)) {
            Ok(()) => return crate::fsutil::fsync_dir(dir),
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(Error::Io {
                    context: "remove devices.blocked",
                    source: e,
                });
            }
        }
    }
    let bytes = encode_blocked(ids)?;
    let tmp = dir.join(format!("{DEVICES_BLOCKED}.tmp"));
    let _ = fs::remove_file(&tmp);
    let mut f = crate::fsutil::create_private(&tmp).ctx("create temporary devices.blocked")?;
    std::io::Write::write_all(&mut f, &bytes).ctx("write devices.blocked")?;
    f.sync_all().ctx("fsync devices.blocked")?;
    drop(f);
    fs::rename(&tmp, dir.join(DEVICES_BLOCKED)).ctx("replace devices.blocked")?;
    crate::fsutil::fsync_dir(dir)
}

/// Adds `id` to the blocked list (atomic write). Returns false if it was
/// already there.
pub fn add_blocked(dir: &Path, id: DeviceId) -> Result<bool> {
    let mut ids = read_blocked(dir)?;
    if ids.contains(&id) {
        return Ok(false);
    }
    ids.push(id);
    write_blocked(dir, &ids)?;
    Ok(true)
}

/// Removes every ID in `ids` from the blocked list. Returns the ones that
/// were blocked.
pub fn remove_blocked(dir: &Path, ids: &[DeviceId]) -> Result<Vec<DeviceId>> {
    let current = read_blocked(dir)?;
    let (gone, kept): (Vec<_>, Vec<_>) = current.into_iter().partition(|id| ids.contains(id));
    if !gone.is_empty() {
        write_blocked(dir, &kept)?;
    }
    Ok(gone)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_list_adds_removes_and_refuses_damage() {
        let dir = std::env::temp_dir().join(format!("kerosene-blocked-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let dir = Dir(dir);
        let a = DeviceId::from_bytes([1; 16]);
        let b = DeviceId::from_bytes([2; 16]);
        assert!(read_blocked(dir.path()).unwrap().is_empty());
        assert!(add_blocked(dir.path(), b).unwrap());
        assert!(add_blocked(dir.path(), a).unwrap());
        assert!(!add_blocked(dir.path(), a).unwrap());
        assert_eq!(read_blocked(dir.path()).unwrap(), vec![a, b]);
        assert_eq!(
            remove_blocked(dir.path(), &[a, DeviceId::from_bytes([3; 16])]).unwrap(),
            vec![a]
        );
        assert_eq!(read_blocked(dir.path()).unwrap(), vec![b]);
        assert_eq!(remove_blocked(dir.path(), &[b]).unwrap(), vec![b]);
        assert!(!dir.path().join(DEVICES_BLOCKED).exists());

        fs::write(dir.path().join(DEVICES_BLOCKED), b"KRDB\x01\x02short").unwrap();
        assert!(read_blocked(dir.path()).is_err());
        assert!(add_blocked(dir.path(), a).is_err());
    }

    struct Dir(std::path::PathBuf);
    impl Dir {
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}
