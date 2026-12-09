//! What this client remembers about each vault it has opened: the highest
//! state counter (FORMAT.md 11.7), the highest Argon2id cost (11.4), the
//! highest device roster version (13.5), and the state digest at that
//! counter (for detecting same-counter forks on first contact).
//! All are public values; no key or name is stored.
//!
//! One small file per vault, `<state dir>/<vault id>`, holding
//! `counter m_cost t_cost [roster_version [digest_hex]]`. Older 3-field
//! files are still read cleanly. The CLI uses `$XDG_STATE_HOME/kerosene`
//! (by default `~/.local/state/kerosene`).

use std::fs;
use std::path::{Path, PathBuf};

use kerosene_crypto::KdfParams;
use subtle::ConstantTimeEq;

use crate::error::IoContext;
use crate::{Error, Result};

/// What a client has seen of one vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeenState {
    /// Highest state counter.
    pub counter: u64,
    /// Highest memory cost, KiB.
    pub m_cost_kib: u32,
    /// Highest time cost.
    pub t_cost: u32,
    /// Highest device roster version (0 if no device roster has been seen).
    pub roster_version: u64,
    /// The 32-byte XOR state digest observed at `counter`, if known.
    pub digest: Option<[u8; 32]>,
}

/// The file for one vault.
pub struct Seen {
    path: PathBuf,
}

/// The default directory: `$XDG_STATE_HOME/kerosene`, else
/// `~/.local/state/kerosene`.
pub fn default_dir() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("XDG_STATE_HOME").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(d).join("kerosene"));
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state/kerosene"))
}

fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn hex32(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Seen {
    /// The record for `vault_id` under `dir`.
    pub fn new(dir: &Path, vault_id: &[u8; 16]) -> Seen {
        let hex: String = vault_id.iter().map(|b| format!("{b:02x}")).collect();
        Seen { path: dir.join(hex) }
    }

    /// The path of the seen-state file (used when `--accept-older-state` resets it).
    pub fn path_for_reset(&self) -> &Path {
        &self.path
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// What was seen, if this client has opened or anchored the vault before.
    pub fn load(&self) -> Result<Option<SeenState>> {
        let text = match fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(Error::Io {
                    context: "read the seen-state file",
                    source: e,
                });
            }
        };
        let mut parts = text.split_whitespace();
        let (Some(c), Some(m), Some(t)) = (parts.next(), parts.next(), parts.next()) else {
            return Err(Error::Corrupt(
                "the seen-state file is not readable; delete it to start over",
            ));
        };
        let (Ok(counter), Ok(m), Ok(t)) = (c.parse::<u64>(), m.parse::<u64>(), t.parse::<u64>()) else {
            return Err(Error::Corrupt(
                "the seen-state file is not readable; delete it to start over",
            ));
        };
        let roster_version = match parts.next() {
            None => 0,
            Some(rv) => rv.parse::<u64>().map_err(|_| {
                Error::Corrupt("the seen-state file is not readable; delete it to start over")
            })?,
        };
        let digest = match parts.next() {
            None | Some("-") => None,
            Some(d) => Some(parse_hex32(d).ok_or(Error::Corrupt(
                "the seen-state file is not readable; delete it to start over",
            ))?),
        };
        Ok(Some(SeenState {
            counter,
            m_cost_kib: m as u32,
            t_cost: t as u32,
            roster_version,
            digest,
        }))
    }

    /// The KDF floor this client holds for the vault.
    pub fn kdf_floor(&self) -> Result<Option<KdfParams>> {
        Ok(self.load()?.and_then(|s| {
            if s.m_cost_kib == 0 && s.t_cost == 0 {
                None
            } else {
                KdfParams::read(s.m_cost_kib.max(8), s.t_cost.max(1), 1).ok()
            }
        }))
    }

    /// Checks that a vault header's `roster_version` (0 if no slot 5) is not
    /// older than the highest this client has seen (FORMAT.md 13.5).
    pub fn check_roster_version(&self, version: u64) -> Result<()> {
        if let Some(old) = self.load()?
            && version < old.roster_version
        {
            return Err(Error::Crypto(kerosene_crypto::Error::RosterRollback));
        }
        Ok(())
    }

    /// Checks that when `counter` equals the pinned `counter`, `digest` matches
    /// the pinned digest (catching a forked history at the exact same counter).
    pub fn check_same_counter_digest(&self, counter: u64, digest: &[u8; 32]) -> Result<()> {
        if let Some(old) = self.load()?
            && counter == old.counter
            && let Some(pinned) = old.digest
            && !bool::from(pinned.ct_eq(digest))
        {
            return Err(Error::Crypto(kerosene_crypto::Error::StateMismatch));
        }
        Ok(())
    }

    /// Raises what was seen to at least `counter` and `params`. Never lowers.
    pub fn raise(&self, counter: u64, params: Option<KdfParams>) -> Result<()> {
        self.raise_all(counter, params, 0, None)
    }

    /// Raises counter, KDF floor, roster version and (when `counter` advances
    /// or equals the highest seen) the observed state digest. Never lowers.
    pub fn raise_all(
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
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir).ctx("create the seen-state directory")?;
        }
        let tmp = self.path.with_extension("tmp");
        let digest_str = match new.digest {
            Some(d) => hex32(&d),
            None => "-".to_owned(),
        };
        fs::write(
            &tmp,
            format!(
                "{} {} {} {} {}\n",
                new.counter, new.m_cost_kib, new.t_cost, new.roster_version, digest_str
            ),
        )
        .ctx("write the seen-state file")?;
        fs::rename(&tmp, &self.path).ctx("replace the seen-state file")?;
        Ok(())
    }
}
