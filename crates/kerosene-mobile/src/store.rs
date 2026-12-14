//! Local app-private state: paired server info, pinned CA PEM, rollback/KDF
//! `seen` state per vault, and camera-roll backup deduplication hashes.
//!
//! Stores ONLY public values (URL, CA PEM, counters, KDF floors, opaque hashes).
//! Vault keys and plaintext NEVER touch this module.

use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use kerosene_crypto::KdfParams;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::error::{MobileError, Result};
use crate::pairing::{AnchorInfo, hex, parse_hex32};

/// Stored paired server summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct PairedServer {
    /// Server base URL (`https://host:port`).
    pub url: String,
    /// Verified 64-hex SHA-256 fingerprint of the pinned CA certificate.
    pub ca_fingerprint: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SeenState {
    pub counter: u64,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub roster_version: u64,
    pub digest: Option<[u8; 32]>,
}

fn io_err(ctx: &str, e: std::io::Error) -> MobileError {
    MobileError::Internal {
        detail: format!("{ctx}: {e}"),
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| io_err("create state dir", e))?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes).map_err(|e| io_err("write temp state file", e))?;
    fs::rename(&tmp, path).map_err(|e| io_err("rename state file", e))?;
    Ok(())
}

pub(crate) fn save_paired(state_dir: &Path, server: &PairedServer, ca_pem: &str) -> Result<()> {
    fs::create_dir_all(state_dir).map_err(|e| io_err("create state dir", e))?;
    write_atomic(&state_dir.join("ca.crt"), ca_pem.as_bytes())?;
    let json = serde_json::to_vec_pretty(server).map_err(|e| MobileError::Internal {
        detail: e.to_string(),
    })?;
    write_atomic(&state_dir.join("server.json"), &json)?;
    Ok(())
}

pub(crate) fn load_paired(state_dir: &Path) -> Result<Option<(PairedServer, Vec<u8>)>> {
    let srv_path = state_dir.join("server.json");
    let ca_path = state_dir.join("ca.crt");
    let srv_bytes = match fs::read(&srv_path) {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err("read server.json", e)),
    };
    let ca_bytes = match fs::read(&ca_path) {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err("read ca.crt", e)),
    };
    let server: PairedServer = serde_json::from_slice(&srv_bytes).map_err(|e| MobileError::Internal {
        detail: format!("corrupt server.json: {e}"),
    })?;
    Ok(Some((server, ca_bytes)))
}

pub(crate) fn clear_paired(state_dir: &Path) -> Result<()> {
    for name in ["server.json", "ca.crt", "drop_target.json"] {
        let p = state_dir.join(name);
        if let Err(e) = fs::remove_file(&p)
            && e.kind() != ErrorKind::NotFound
        {
            return Err(io_err("remove paired file", e));
        }
    }
    Ok(())
}

/// Pinned public drop-box target saved while the vault was unlocked so a
/// locked background uploader never trusts an unverified drop public key from
/// a locked server (`FORMAT.md` sections 16.2 and 16.5). Public material only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PinnedDropTarget {
    pub vault_id_hex: String,
    pub drop_key_b64: String,
}

pub(crate) fn save_drop_target(state_dir: &Path, target: &PinnedDropTarget) -> Result<()> {
    let json = serde_json::to_vec_pretty(target).map_err(|e| MobileError::Internal {
        detail: e.to_string(),
    })?;
    write_atomic(&state_dir.join("drop_target.json"), &json)
}

pub(crate) fn load_drop_target(state_dir: &Path) -> Result<Option<PinnedDropTarget>> {
    match fs::read(state_dir.join("drop_target.json")) {
        Ok(b) => {
            let t: PinnedDropTarget = serde_json::from_slice(&b).map_err(|e| MobileError::Internal {
                detail: format!("corrupt drop_target.json: {e}"),
            })?;
            Ok(Some(t))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_err("read drop_target.json", e)),
    }
}

pub(crate) fn clear_drop_target(state_dir: &Path) -> Result<()> {
    match fs::remove_file(state_dir.join("drop_target.json")) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err("remove drop_target.json", e)),
    }
}

pub(crate) struct SeenFile(PathBuf);

impl SeenFile {
    pub(crate) fn new(state_dir: &Path, vault_id: &[u8; 16]) -> Self {
        SeenFile(state_dir.join("seen").join(hex(vault_id)))
    }

    pub(crate) fn load(&self) -> Result<Option<SeenState>> {
        let text = match fs::read_to_string(&self.0) {
            Ok(t) => t,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_err("read seen state", e)),
        };
        let mut parts = text.split_whitespace();
        let (Some(c), Some(m), Some(t)) = (parts.next(), parts.next(), parts.next()) else {
            return Err(MobileError::Internal {
                detail: "corrupt seen state".into(),
            });
        };
        let (Ok(counter), Ok(m), Ok(t)) = (c.parse::<u64>(), m.parse::<u64>(), t.parse::<u64>()) else {
            return Err(MobileError::Internal {
                detail: "corrupt seen state".into(),
            });
        };
        let roster_version = match parts.next() {
            None => 0,
            Some(rv) => rv.parse::<u64>().map_err(|_| MobileError::Internal {
                detail: "corrupt seen state".into(),
            })?,
        };
        let digest = match parts.next() {
            None | Some("-") => None,
            Some(d) => Some(parse_hex32(d).ok_or_else(|| MobileError::Internal {
                detail: "corrupt seen state".into(),
            })?),
        };
        Ok(Some(SeenState {
            counter,
            m_cost_kib: m as u32,
            t_cost: t as u32,
            roster_version,
            digest,
        }))
    }

    pub(crate) fn kdf_floor(&self) -> Result<Option<KdfParams>> {
        Ok(self.load()?.and_then(|s| {
            if s.m_cost_kib == 0 && s.t_cost == 0 {
                None
            } else {
                KdfParams::read(s.m_cost_kib.max(8), s.t_cost.max(1), 1).ok()
            }
        }))
    }

    pub(crate) fn check_roster_version(&self, version: u64) -> Result<()> {
        if let Some(old) = self.load()?
            && version < old.roster_version
        {
            return Err(MobileError::Rollback {
                detail: "server showed an older device roster than previously seen".into(),
            });
        }
        Ok(())
    }

    pub(crate) fn check_same_counter_digest(&self, counter: u64, digest: &[u8; 32]) -> Result<()> {
        if let Some(old) = self.load()?
            && counter == old.counter
            && let Some(pinned) = old.digest
            && !bool::from(pinned.ct_eq(digest))
        {
            return Err(MobileError::Tampered {
                detail: "vault state at this counter does not match the anchored digest (possible fork)"
                    .into(),
            });
        }
        Ok(())
    }

    pub(crate) fn raise_all(
        &self,
        counter: u64,
        params: Option<KdfParams>,
        roster_version: u64,
        digest: Option<[u8; 32]>,
    ) -> Result<()> {
        let old = self.load()?;
        let old_counter = old.map_or(0, |o| o.counter);
        let new_counter = counter.max(old_counter);
        let new_digest = if counter > old_counter {
            digest
        } else if counter == old_counter {
            old.and_then(|o| o.digest).or(digest)
        } else {
            old.and_then(|o| o.digest)
        };
        let new = SeenState {
            counter: new_counter,
            m_cost_kib: params
                .map_or(0, |p| p.m_cost_kib())
                .max(old.map_or(0, |o| o.m_cost_kib)),
            t_cost: params.map_or(0, |p| p.t_cost()).max(old.map_or(0, |o| o.t_cost)),
            roster_version: roster_version.max(old.map_or(0, |o| o.roster_version)),
            digest: new_digest,
        };
        if old == Some(new) {
            return Ok(());
        }
        let d_str = new.digest.map_or_else(|| "-".to_owned(), |d| hex(&d));
        let content = format!(
            "{} {} {} {} {}\n",
            new.counter, new.m_cost_kib, new.t_cost, new.roster_version, d_str
        );
        write_atomic(&self.0, content.as_bytes())
    }
}

pub(crate) fn pin_anchor(state_dir: &Path, anchor: &AnchorInfo) -> Result<()> {
    let vault_id =
        crate::pairing::parse_hex16(&anchor.vault_id).ok_or_else(|| MobileError::InvalidInput {
            detail: "bad vault_id in anchor".into(),
        })?;
    let digest = parse_hex32(&anchor.digest).ok_or_else(|| MobileError::InvalidInput {
        detail: "bad digest in anchor".into(),
    })?;
    let kdf = KdfParams::read(anchor.m_cost_kib, anchor.t_cost, 1)?;
    let seen = SeenFile::new(state_dir, &vault_id);
    seen.raise_all(anchor.counter, Some(kdf), anchor.roster_version, Some(digest))
}

// --- Camera-roll backup deduplication (opaque hashes only) -----------------

fn dedup_path(state_dir: &Path) -> PathBuf {
    state_dir.join("camera_backup_hashes.txt")
}

pub(crate) fn load_dedup_hashes(state_dir: &Path) -> Result<HashSet<String>> {
    match fs::read_to_string(dedup_path(state_dir)) {
        Ok(s) => Ok(s
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(HashSet::new()),
        Err(e) => Err(io_err("read backup dedup hashes", e)),
    }
}

pub(crate) fn mark_dedup_hash(state_dir: &Path, hash_hex: &str) -> Result<()> {
    let clean = hash_hex.trim().to_ascii_lowercase();
    if clean.is_empty() || clean.len() > 128 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(MobileError::InvalidInput {
            detail: "hash must be hex".into(),
        });
    }
    let mut set = load_dedup_hashes(state_dir)?;
    if set.insert(clean) {
        let mut list: Vec<String> = set.into_iter().collect();
        list.sort();
        let body = list.join("\n") + "\n";
        write_atomic(&dedup_path(state_dir), body.as_bytes())?;
    }
    Ok(())
}
