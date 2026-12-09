//! A vault opened by a local client (the CLI): the server-side [`Store`]
//! in-process, the full keys, and the checked [`Tree`].
//!
//! The CLI is a client like the browser: it derives every key from the
//! password, refuses a vault state older than one it has seen, and changes
//! the vault only through sealed writes that the store applies atomically.

use std::fs::{self, File, OpenOptions as FileOptions};
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use std::time::{SystemTime, UNIX_EPOCH};

use getrandom::SysRng;
use kerosene_crypto::{
    AuthTarget, DeviceId, DeviceKeyPair, DevicePublicKey, DeviceRole, DeviceRoster, DeviceRosterEntry,
    HwFactorParams, KdfParams, LogEntry, LogEvent, Password, RecoveryKey, VaultHeader, VaultKeys,
    create_vault,
};
use rand_core::UnwrapErr;

use crate::devices::{DeviceAuthEntry, read_roster, write_roster_and_auth};

use crate::error::IoContext;
use crate::fsutil::write_atomic;
use crate::seen::Seen;
use crate::store::Store;
use crate::{Error, Result};
use kerosene_client::{Edit, Tree};

pub(crate) const HEADER: &str = "vault.header";
pub(crate) const INDEX: &str = "index.db";
const LOCK: &str = "vault.lock";

/// The operating system's CSPRNG.
pub fn os_rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub(crate) fn take_lock(dir: &Path) -> Result<File> {
    let file = FileOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(dir.join(LOCK))
        .ctx("open lock file")?;
    // SAFETY: flock on a file descriptor we own.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(Error::Busy);
    }
    Ok(file)
}

/// Reads and parses `vault.header` without unlocking.
pub fn read_header(dir: &Path) -> Result<VaultHeader> {
    let bytes = fs::read(dir.join(HEADER)).map_err(|e| match e.kind() {
        ErrorKind::NotFound => Error::NotAVault,
        _ => Error::Io {
            context: "read vault header",
            source: e,
        },
    })?;
    Ok(VaultHeader::parse(&bytes)?)
}

/// How to unlock a vault.
pub enum Unlock<'a> {
    /// With the vault password.
    Password(&'a Password),
    /// With the vault password mixed with a 32-byte hardware second-factor
    /// secret (FORMAT.md 14).
    PasswordWithHw(&'a Password, &'a [u8; 32]),
    /// With the recovery key.
    Recovery(&'a RecoveryKey),
    /// With an enrolled device's post-quantum keypair (FORMAT.md 13.4).
    Device(&'a DeviceKeyPair),
}

/// Client settings for opening a vault.
#[derive(Debug, Clone)]
pub struct OpenOptions {
    /// Where this client remembers each vault's highest state counter and
    /// Argon2id cost (FORMAT.md 11.4, 11.7). `None` remembers nothing.
    pub seen_dir: Option<PathBuf>,
    /// Refuse Argon2id parameters below 256 MiB or one lane (11.4). Only
    /// tests turn this off.
    pub enforce_kdf_floor: bool,
    /// Accept a vault state older than the one remembered, for example after
    /// restoring a backup on purpose. The remembered counter is then lowered
    /// to the vault's.
    pub accept_older_state: bool,
}

impl Default for OpenOptions {
    fn default() -> Self {
        OpenOptions {
            seen_dir: crate::seen::default_dir(),
            enforce_kdf_floor: true,
            accept_older_state: false,
        }
    }
}

/// An open vault: store, keys and tree. Holds the directory lock.
pub struct Vault {
    // Field order matters: the index closes before the keys are wiped.
    store: Store,
    tree: Tree,
    keys: Arc<VaultKeys>,
    seen: Option<Seen>,
}

impl Vault {
    /// Creates a new E2EE vault in `dir`, which must be missing or empty:
    /// the header with its verifier slots, the index, the two roots and the
    /// first state. Returns the vault and its recovery key, to show once.
    pub fn init(
        dir: &Path,
        password: &Password,
        params: KdfParams,
        opts: &OpenOptions,
    ) -> Result<(Vault, RecoveryKey)> {
        let new = create_vault(&mut os_rng(), password, params)?;
        let mut header = new.header;
        let pk = header
            .public_params()
            .ok_or(Error::Corrupt("new header without a password slot"))?
            .derive(password)?;
        header.set_verifiers(&new.keys, &pk, Some(&new.recovery))?;
        header.set_drop_key(&new.keys, 1)?;
        header.set_vault_sign_key(&new.keys, 1)?;
        let store = Store::create(dir, &header, new.keys.server_key()?.as_slice())?;
        let seen = opts.seen_dir.as_ref().map(|d| Seen::new(d, &header.vault_id()));
        let mut vault = Vault {
            store,
            tree: Tree::empty(),
            keys: Arc::new(new.keys),
            seen,
        };
        vault.change(|e| e.create_roots().map(drop))?;
        if let Some(s) = &vault.seen {
            s.raise(vault.tree.seq(), Some(params))?;
        }
        Ok((vault, new.recovery))
    }

    /// Opens and unlocks the vault in `dir`, loads every record and checks
    /// them against the sealed state and what this client has seen.
    pub fn open(dir: &Path, unlock: Unlock<'_>, opts: &OpenOptions) -> Result<Vault> {
        let header = read_header(dir)?;
        let vault_id = header.vault_id();
        let seen = opts.seen_dir.as_ref().map(|d| Seen::new(d, &vault_id));
        let public = header
            .public_params()
            .ok_or(Error::Corrupt("the header has no password slot"))?;
        if opts.enforce_kdf_floor {
            let floor = match &seen {
                Some(s) => s.kdf_floor()?,
                None => None,
            };
            public.check_floor(floor)?;
        }
        let keys = match unlock {
            Unlock::Password(_) if header.has_hw_factor() => {
                return Err(Error::Refused(
                    "this vault requires its hardware second factor (pass --hw-secret-fd, use the browser, or recover with --recovery)",
                ));
            }
            Unlock::Password(p) => header.unlock_with_password(p)?,
            Unlock::PasswordWithHw(p, hw) => header.unlock_with_password_and_hw(p, hw)?,
            Unlock::Recovery(r) => header.unlock_with_recovery(r)?,
            Unlock::Device(d) => header.unlock_with_device(d)?,
        };
        if !header.has_verifier(AuthTarget::Password) {
            return Err(Error::Corrupt("the header is missing its password verifier"));
        }
        let roster_version = header.roster_digest().map_or(0, |d| d.version);
        if let Some(s) = &seen
            && !opts.accept_older_state
        {
            s.check_roster_version(roster_version)?;
        }
        if let Some(digest) = header.roster_digest() {
            let bytes = read_roster(dir)?.ok_or(Error::Crypto(kerosene_crypto::Error::RosterMismatch))?;
            let _ = keys.open_roster(&bytes, &digest)?;
        }
        let store = Store::open(dir, keys.server_key()?.as_slice())?;
        let highest = match (&seen, opts.accept_older_state) {
            (Some(s), false) => s.load()?.map(|s| s.counter),
            _ => None,
        };
        let tree = Tree::load(&keys, store.snapshot(0)?, highest)?;
        if let Some(s) = &seen
            && !opts.accept_older_state
        {
            s.check_same_counter_digest(tree.seq(), tree.state_digest())?;
        }
        if let Some(s) = &seen {
            if opts.accept_older_state {
                let _ = fs::remove_file(s.path());
            }
            s.raise_all(
                tree.seq(),
                Some(public.kdf()),
                roster_version,
                Some(*tree.state_digest()),
            )?;
        }
        Ok(Vault {
            store,
            tree,
            keys: Arc::new(keys),
            seen,
        })
    }

    /// The server side.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// The checked tree.
    pub fn tree(&self) -> &Tree {
        &self.tree
    }

    /// The unlocked keys.
    pub fn keys(&self) -> &VaultKeys {
        &self.keys
    }

    /// The same keys, shared with threads that outlive a borrow of the
    /// vault (import workers). Never a copy.
    pub fn keys_shared(&self) -> Arc<VaultKeys> {
        Arc::clone(&self.keys)
    }

    /// The header.
    pub fn header(&self) -> &VaultHeader {
        self.store.header()
    }

    /// The vault directory.
    pub fn dir(&self) -> &Path {
        self.store.dir()
    }

    /// Makes a change: `f` edits, then the changed records and the new
    /// state are sealed and applied as one write.
    pub fn change<T, E: Into<Error>>(
        &mut self,
        f: impl FnOnce(&mut Edit<'_>) -> core::result::Result<T, E>,
    ) -> Result<T> {
        let (prepared, out) = {
            let mut edit = self.tree.edit(now_ms());
            let out = f(&mut edit).map_err(Into::into)?;
            if edit.is_empty() {
                return Ok(out);
            }
            (edit.finish(&self.keys, &mut os_rng())?, out)
        };
        let seq = self.store.apply(&prepared.write)?;
        self.tree.commit(prepared, seq)?;
        if let Some(s) = &self.seen {
            s.raise_all(seq, None, 0, Some(*self.tree.state_digest()))?;
        }
        Ok(out)
    }

    /// Reads and verifies the sealed device roster, if any device has been
    /// enrolled (FORMAT.md 13.5).
    pub fn roster(&self) -> Result<Option<DeviceRoster>> {
        let Some(digest) = self.header().roster_digest() else {
            return Ok(None);
        };
        let bytes = read_roster(self.dir())?.ok_or(Error::Crypto(kerosene_crypto::Error::RosterMismatch))?;
        Ok(Some(self.keys.open_roster(&bytes, &digest)?))
    }

    /// Enrolls a post-quantum device into this vault (FORMAT.md 13.4–13.5).
    /// When `can_unlock` is true, also adds a type-4 unlock keyslot to
    /// `vault.header` and updates `devices.auth`.
    pub fn enroll_device(
        &mut self,
        public: DevicePublicKey,
        name: String,
        role: DeviceRole,
        can_unlock: bool,
    ) -> Result<DeviceRoster> {
        let mut roster = match self.roster()? {
            Some(mut r) => {
                r.version = r
                    .version
                    .checked_add(1)
                    .ok_or(Error::Refused("roster version overflow"))?;
                r
            }
            None => DeviceRoster::new(1)?,
        };
        let device_id = public.device_id;
        roster.upsert(DeviceRosterEntry {
            public: public.clone(),
            role,
            can_unlock,
            created: now_ms(),
            name,
        })?;
        let mut rng = os_rng();
        let (sealed_roster, digest) = self.keys.seal_roster(&mut rng, &roster)?;
        let mut header = self.header().clone();
        if can_unlock {
            header.put_device_slot(&mut rng, &self.keys, &public)?;
        } else {
            header.remove_device_slot(&self.keys, &device_id)?;
        }
        header.set_roster_digest(&self.keys, digest)?;
        let auth = DeviceAuthEntry::from_roster(&roster);
        write_roster_and_auth(self.dir(), &sealed_roster, &auth)?;
        self.write_header(header)?;
        if let Some(s) = &self.seen {
            s.raise_all(self.tree.seq(), None, digest.version, None)?;
        }
        self.append_log_entries(&[LogEntry {
            time: now_ms(),
            event: LogEvent::DeviceEnrolled,
            device_id: *device_id.as_bytes(),
            detail: role as u64,
        }])?;
        Ok(roster)
    }

    /// Revokes an enrolled device by ID: removes its type-4 unlock slot (if
    /// any), removes it from the sealed roster and `devices.auth`, and bumps
    /// `roster_version` so rolling back `vault.header` is refused.
    pub fn revoke_device(&mut self, device_id: &DeviceId) -> Result<(bool, DeviceRoster)> {
        let Some(mut roster) = self.roster()? else {
            return Ok((false, DeviceRoster::new(1)?));
        };
        if !roster.remove(device_id) {
            return Ok((false, roster));
        }
        roster.version = roster
            .version
            .checked_add(1)
            .ok_or(Error::Refused("roster version overflow"))?;
        let mut rng = os_rng();
        let (sealed_roster, digest) = self.keys.seal_roster(&mut rng, &roster)?;
        let mut header = self.header().clone();
        header.remove_device_slot(&self.keys, device_id)?;
        header.set_roster_digest(&self.keys, digest)?;
        let auth = DeviceAuthEntry::from_roster(&roster);
        write_roster_and_auth(self.dir(), &sealed_roster, &auth)?;
        self.write_header(header)?;
        // A revoked device no longer needs a panic block.
        crate::devices::remove_blocked(self.dir(), &[*device_id])?;
        if let Some(s) = &self.seen {
            s.raise_all(self.tree.seq(), None, digest.version, None)?;
        }
        self.append_log_entries(&[LogEntry {
            time: now_ms(),
            event: LogEvent::DeviceRevoked,
            device_id: *device_id.as_bytes(),
            detail: 0,
        }])?;
        Ok((true, roster))
    }

    /// Re-wraps the master key under a new password and replaces its
    /// verifier (FORMAT.md 4.3, 11.3). No file is re-encrypted. The cost
    /// never goes down: each parameter is the larger of `params` and the
    /// current one.
    pub fn change_password(&mut self, new_password: &Password, params: KdfParams) -> Result<()> {
        let current = self
            .header()
            .public_params()
            .ok_or(Error::Corrupt("the header has no password slot"))?
            .kdf();
        let params = KdfParams::read(
            params.m_cost_kib().max(current.m_cost_kib()),
            params.t_cost().max(current.t_cost()),
            params.p_cost(),
        )?;
        let had_hw = self.header().has_hw_factor();
        let mut header = self.header().clone();
        header.change_password(&mut os_rng(), &self.keys, new_password, params)?;
        self.write_header(header)?;
        if let Some(s) = &self.seen {
            s.raise(self.tree.seq(), Some(params))?;
        }
        let now = now_ms();
        let mut events = vec![LogEntry {
            time: now,
            event: LogEvent::PasswordChanged,
            device_id: [0; 16],
            detail: 0,
        }];
        if had_hw {
            events.push(LogEntry {
                time: now,
                event: LogEvent::Hw2faDisabled,
                device_id: [0; 16],
                detail: 0,
            });
        }
        self.append_log_entries(&events)?;
        Ok(())
    }

    /// Re-wraps the master key under `new_password` mixed with a 32-byte
    /// hardware second-factor secret and installs slot type 6 (FORMAT.md 14).
    pub fn change_password_with_hw(
        &mut self,
        new_password: &Password,
        params: KdfParams,
        hw: &HwFactorParams,
        hw_secret: &[u8; 32],
    ) -> Result<()> {
        let current = self
            .header()
            .public_params()
            .ok_or(Error::Corrupt("the header has no password slot"))?
            .kdf();
        let params = KdfParams::read(
            params.m_cost_kib().max(current.m_cost_kib()),
            params.t_cost().max(current.t_cost()),
            params.p_cost(),
        )?;
        let mut header = self.header().clone();
        header.change_password_with_hw(&mut os_rng(), &self.keys, new_password, params, hw, hw_secret)?;
        self.write_header(header)?;
        if let Some(s) = &self.seen {
            s.raise(self.tree.seq(), Some(params))?;
        }
        self.append_log_entries(&[LogEntry {
            time: now_ms(),
            event: LogEvent::Hw2faEnabled,
            device_id: [0; 16],
            detail: 0,
        }])?;
        Ok(())
    }

    /// Replaces the recovery key and its verifier. The old one stops
    /// working.
    pub fn rotate_recovery(&mut self) -> Result<RecoveryKey> {
        let mut header = self.header().clone();
        let recovery = header.rotate_recovery(&mut os_rng(), &self.keys)?;
        self.write_header(header)?;
        self.append_log_entries(&[LogEntry {
            time: now_ms(),
            event: LogEvent::RecoveryRotated,
            device_id: [0; 16],
            detail: 0,
        }])?;
        Ok(recovery)
    }

    /// Appends activity log entries directly into the sealed log pages.
    pub fn append_log_entries(&mut self, entries: &[LogEntry]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        self.change(|e| e.append_log_entries(entries))
    }

    /// Opens every pending drop item in `drop/`, ingests kind-2 locked
    /// background photo uploads (one write per item, adopting blobs from
    /// `drop/blobs/` into `blobs/`), appends decoded server events and any
    /// upload ingest/reject records into sealed log pages, and deletes the
    /// consumed/rejected drop items once the writes land.
    pub fn ingest_drop(&mut self) -> Result<kerosene_client::DropIngest> {
        let drop_store = crate::drop::DropStore::new(self.dir());
        let listed = drop_store.list()?;
        if listed.is_empty() {
            return Ok(kerosene_client::DropIngest::default());
        }
        let mut raw = Vec::with_capacity(listed.len());
        for meta in listed {
            if let Ok(bytes) = drop_store.read(&meta.id) {
                raw.push((meta.id, bytes));
            }
        }
        let roster = self.roster()?;
        let now = now_ms();
        let mut full = kerosene_client::open_drop_items_with_roster(&self.keys, roster.as_ref(), &raw, now);
        let mut extra_entries = Vec::new();
        let mut ingested_by: std::collections::HashMap<[u8; 16], u64> = std::collections::HashMap::new();
        for item in full.uploads {
            let up = &item.upload;
            if kerosene_client::tree_has_blob(&self.tree, &up.blob) {
                full.delete_ids.push(item.item_id);
                continue;
            }
            let main_ok = self
                .store
                .drop_blob_head(&up.blob)
                .is_ok_and(|(hdr, len)| kerosene_client::verify_drop_blob_head(&up.blob, up.size, &hdr, len));
            let thumb_ok = match &up.thumb {
                Some((tb, _, tsize)) => self
                    .store
                    .drop_blob_head(tb)
                    .is_ok_and(|(hdr, len)| kerosene_client::verify_drop_blob_head(tb, *tsize, &hdr, len)),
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
            let keys = Arc::clone(&self.keys);
            let res = self.change(|e| {
                kerosene_client::apply_drop_upload_to_edit(&keys, &mut os_rng(), e, &photos_root, up)
            });
            match res {
                Ok(_) => {
                    let _ = drop_store.delete(&[item.item_id]);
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
        if !full.delete_ids.is_empty() {
            drop_store.delete(&full.delete_ids)?;
        }
        if !full.delete_blobs.is_empty() {
            let _ = self.store.delete_drop_blobs(&full.delete_blobs);
        }
        Ok(kerosene_client::DropIngest {
            entries: full.entries,
            delete_ids: full.delete_ids,
            failed_unlocks: full.failed_unlocks,
            skipped: full.skipped,
        })
    }

    fn write_header(&mut self, header: VaultHeader) -> Result<()> {
        write_atomic(self.dir(), HEADER, &header.to_bytes())?;
        self.store.set_header(header);
        Ok(())
    }
}
