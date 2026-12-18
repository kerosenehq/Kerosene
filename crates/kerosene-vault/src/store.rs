//! The server side of an E2EE vault: everything that works with `K_server`
//! alone (FORMAT.md 11).
//!
//! It stores sealed records, name tags, blobs and the sealed state, puts
//! writes in order, and enforces only what needs no other key: a write is
//! based on the current change number or refused, name tags are unique,
//! a blob belongs to one node, and a node's blob changes only by a new
//! upload or by taking a blob another node gives up in the same write (a
//! file's old content moving to a version, a version restored). Every rule
//! about the folder tree is a client rule (see [`crate::tree`]).

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use kerosene_crypto::secret::SecretBuf;
use kerosene_crypto::{
    AuthTarget, BLOB_HEADER_LEN, BlobId, BlobLayout, DeviceId, DeviceRole, NodeId, SEAL_OVERHEAD, STATE_LEN,
    VaultHeader, WrappedFileKey, check_blob_header, check_sealed_roster,
};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub use kerosene_client::model::{BlobRef, DerivativeRef, NodeRow, NodeWrite, Snapshot, Write};

use crate::blobs::BlobStore;
use crate::error::IoContext;
use crate::fsutil::{
    VaultOwner, fsync_dir, is_empty_or_missing, mkdir_private, open_or_create_private,
    reject_symlink_or_non_dir, write_atomic_owned,
};
use crate::vault::{HEADER, INDEX, now_ms, take_lock};
use crate::{Error, Result, schema};

/// Uploads untouched this long are dropped at open.
const UPLOAD_EXPIRY_MS: i64 = 7 * 24 * 3600 * 1000;

/// An upload in progress: raw ciphertext arriving in parts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Upload {
    /// Upload ID.
    pub id: BlobId,
    /// The blob it will become.
    pub blob: BlobId,
    /// The blob file's final length.
    pub length: u64,
    /// Bytes durably received.
    pub received: u64,
}

/// What opening cleaned up (FORMAT.md, "Crash safety").
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Cleanup {
    /// Blob files no row references (an import or write that died first).
    pub orphan_blobs: usize,
    /// Staging files of no upload.
    pub staging_files: usize,
    /// Entries under `blobs/` that are not blob files. Left in place.
    pub unknown_files: usize,
}

/// The server side of an open vault: the index under `K_server`, the blob
/// store and the header. Holds the vault directory's lock.
pub struct Store {
    dir: PathBuf,
    header: VaultHeader,
    db: Connection,
    store: BlobStore,
    server_key: SecretBuf,
    key_hash: [u8; 32],
    cleanup: Cleanup,
    owner: Option<VaultOwner>,
    preexisting_db_sides: [bool; 3],
    _lock: File,
}

fn id16(v: Vec<u8>) -> rusqlite::Result<[u8; 16]> {
    v.try_into().map_err(|_| rusqlite::Error::InvalidQuery)
}

fn blob_ref(
    id: Option<Vec<u8>>,
    key: Option<Vec<u8>>,
    len: Option<i64>,
) -> rusqlite::Result<Option<BlobRef>> {
    Ok(match (id, key, len) {
        (Some(id), Some(key), Some(len)) => Some(BlobRef {
            id: BlobId::from_bytes(id16(id)?),
            key: WrappedFileKey::from_bytes(&key).map_err(|_| rusqlite::Error::InvalidQuery)?,
            len: len as u64,
        }),
        _ => None,
    })
}

fn upload_path(store: &BlobStore, id: &BlobId) -> PathBuf {
    store.staging_path(&format!("upload-{id}.part"))
}

fn dir_has_any_non_dir(dir: &Path) -> Result<bool> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(&cur).ctx("read setup artifact directory")? {
            let entry = entry.ctx("read setup artifact entry")?;
            let ft = entry.file_type().ctx("stat setup artifact entry")?;
            if ft.is_dir() {
                stack.push(entry.path());
            } else {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Checks a blob file's header and length before the index takes it in.
fn check_blob_file(path: &Path, blob: &BlobId) -> Result<u64> {
    let file = File::open(path).ctx("open new blob")?;
    let len = file.metadata().ctx("stat new blob")?.len();
    let mut header = [0u8; BLOB_HEADER_LEN];
    file.read_exact_at(&mut header, 0)
        .map_err(|_| Error::Refused("blob shorter than its header"))?;
    check_blob_header(&header, blob).map_err(|_| Error::Refused("blob header does not match its ID"))?;
    BlobLayout::from_file_len(len).map_err(|_| Error::Refused("blob length is not a valid STREAM length"))?;
    Ok(len)
}

impl Store {
    /// Creates an empty E2EE vault in `dir` (missing or empty): the header,
    /// the blob directories and an index of schema 6 under `server_key`. The
    /// first write (the roots and the first state) comes from a client.
    pub fn create(dir: &Path, header: &VaultHeader, server_key: &[u8]) -> Result<Store> {
        if !is_empty_or_missing(dir)? {
            return Err(Error::NotEmpty);
        }
        Self::create_unchecked(dir, header, server_key, true)
    }

    /// Creates a new E2EE vault in a setup-mode data directory (which may
    /// already hold `tls/`, `setup-code`, and `kerosene.pid`, and nothing else)
    /// and applies `first_write` before writing `vault.header` atomically.
    ///
    /// `vault.header` is the crash-safety commit point: if the process fails or
    /// loses power before `vault.header` is renamed into place, `vault.header`
    /// is absent while `setup-code` remains, and the next `serve` startup can
    /// safely roll back the interrupted setup artifacts and re-enter setup mode.
    /// On any error before commit, newly created artifacts are rolled back.
    pub fn create_setup_vault(
        dir: &Path,
        header: &VaultHeader,
        server_key: &[u8],
        first_write: &Write,
    ) -> Result<()> {
        const ALLOWED: &[&str] = &["tls", "setup-code", "kerosene.pid"];
        match fs::read_dir(dir) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry.ctx("read vault directory")?;
                    let name = entry.file_name();
                    let ok = name.to_str().is_some_and(|s| ALLOWED.contains(&s));
                    if !ok {
                        return Err(Error::NotEmpty);
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(Error::Io {
                    context: "read vault directory",
                    source: e,
                });
            }
        }
        // In setup mode `dir` already exists and the server is already inside
        // its Landlock sandbox, which forbids touching `dir`'s parent.
        let res = (|| -> Result<()> {
            let owner = VaultOwner::for_offline_vault(dir)?;
            let lock = take_lock(dir, owner)?;
            let blob_store = BlobStore::with_owner(dir, owner);
            blob_store.create_dirs()?;
            let index_path = dir.join(INDEX);
            let preexisting_db_sides = schema::pre_existing_side_files(&index_path, owner);
            let db = schema::open(&index_path, server_key, true, owner)?;
            let store = Store {
                dir: dir.to_path_buf(),
                header: header.clone(),
                db,
                store: blob_store,
                server_key: SecretBuf::from_slice(server_key)?,
                key_hash: Sha256::digest(server_key).into(),
                cleanup: Cleanup::default(),
                owner,
                preexisting_db_sides,
                _lock: lock,
            };
            store.apply(first_write)?;
            // Close the SQLCipher connection explicitly (checkpointing WAL)
            // while still holding `vault.lock`, then commit with atomic
            // `vault.header` and release the lock last.
            let Store { db, _lock: lock, .. } = store;
            db.close().map_err(|(_, e)| Error::from(e))?;
            write_atomic_owned(dir, HEADER, &header.to_bytes(), owner)?;
            fsync_dir(dir)?;
            drop(lock);
            Ok(())
        })();
        if res.is_err() {
            Self::rollback_setup_artifacts(dir);
        }
        res
    }

    /// Removes the vault artifacts created during an interrupted or failed
    /// browser setup, leaving `tls/`, `setup-code`, and `kerosene.pid`
    /// untouched so the server stays cleanly in setup mode.
    pub fn rollback_setup_artifacts(dir: &Path) {
        for name in [
            HEADER,
            "vault.header.tmp",
            INDEX,
            "index.db-wal",
            "index.db-shm",
            "vault.lock",
        ] {
            let _ = fs::remove_file(dir.join(name));
        }
        for sub in ["blobs", "staging"] {
            let _ = fs::remove_dir_all(dir.join(sub));
        }
        let _ = fsync_dir(dir);
    }

    /// Checks whether a directory with no `vault.header` and a present
    /// `setup-code` contains only clean interrupted-setup leftovers
    /// (`index.db`, `index.db-wal`, `index.db-shm`, `vault.lock`,
    /// `vault.header.tmp`, and `blobs/` + `staging/` containing no files).
    /// Returns `Ok(true)` if only those artifacts (plus `tls/`, `setup-code`,
    /// `kerosene.pid`) are present.
    pub fn has_only_interrupted_setup_artifacts(dir: &Path) -> Result<bool> {
        const ALLOWED_FILES: &[&str] = &[
            "setup-code",
            "kerosene.pid",
            INDEX,
            "index.db-wal",
            "index.db-shm",
            "vault.lock",
            "vault.header.tmp",
        ];
        if dir.join(HEADER).exists() || !dir.join("setup-code").exists() {
            return Ok(false);
        }
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => {
                return Err(Error::Io {
                    context: "read vault directory",
                    source: e,
                });
            }
        };
        for entry in entries {
            let entry = entry.ctx("read vault directory")?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                return Ok(false);
            };
            let ft = entry.file_type().ctx("stat vault directory entry")?;
            match name_str {
                "tls" if ft.is_dir() => {}
                "blobs" | "staging" if ft.is_dir() => {
                    if dir_has_any_non_dir(&entry.path())? {
                        return Ok(false);
                    }
                }
                s if ALLOWED_FILES.contains(&s) && ft.is_file() => {}
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    fn create_unchecked(
        dir: &Path,
        header: &VaultHeader,
        server_key: &[u8],
        create_root: bool,
    ) -> Result<Store> {
        if create_root {
            mkdir_private(dir)?;
            if let Some(parent) = dir.canonicalize().ctx("resolve vault directory")?.parent() {
                fsync_dir(parent)?;
            }
        }
        let owner = VaultOwner::for_offline_vault(dir)?;
        let lock = take_lock(dir, owner)?;
        let store = BlobStore::with_owner(dir, owner);
        store.create_dirs()?;
        write_atomic_owned(dir, HEADER, &header.to_bytes(), owner)?;
        let index_path = dir.join(INDEX);
        let preexisting_db_sides = schema::pre_existing_side_files(&index_path, owner);
        let db = schema::open(&index_path, server_key, true, owner)?;
        fsync_dir(dir)?;
        Ok(Store {
            dir: dir.to_path_buf(),
            header: header.clone(),
            db,
            store,
            server_key: SecretBuf::from_slice(server_key)?,
            key_hash: Sha256::digest(server_key).into(),
            cleanup: Cleanup::default(),
            owner,
            preexisting_db_sides,
            _lock: lock,
        })
    }

    /// Opens the vault in `dir` with `K_server`, then removes stale staging
    /// files and orphan blobs.
    pub fn open(dir: &Path, server_key: &[u8]) -> Result<Store> {
        let owner = VaultOwner::for_offline_vault(dir)?;
        Self::open_index(dir, INDEX, server_key, take_lock(dir, owner)?, true, owner)
    }

    pub(crate) fn open_index(
        dir: &Path,
        index: &str,
        server_key: &[u8],
        lock: File,
        clean: bool,
        owner: Option<VaultOwner>,
    ) -> Result<Store> {
        let header = crate::vault::read_header(dir)?;
        let store = BlobStore::with_owner(dir, owner);
        store.create_dirs()?;
        let path = dir.join(index);
        if !path.exists() {
            return Err(Error::Corrupt("index.db is missing; restore it from a backup"));
        }
        let preexisting_db_sides = schema::pre_existing_side_files(&path, owner);
        let db = schema::open(&path, server_key, false, owner)?;
        let mut s = Store {
            dir: dir.to_path_buf(),
            header,
            db,
            store,
            server_key: SecretBuf::from_slice(server_key)?,
            key_hash: Sha256::digest(server_key).into(),
            cleanup: Cleanup::default(),
            owner,
            preexisting_db_sides,
            _lock: lock,
        };
        if clean {
            s.cleanup = s.remove_orphans()?;
        }
        Ok(s)
    }

    fn ensure_db_side_files_owner(&self) -> Result<()> {
        schema::ensure_side_files_owner(&self.dir.join(INDEX), self.owner, self.preexisting_db_sides)
    }

    fn remove_orphans(&self) -> Result<Cleanup> {
        self.db.execute(
            "DELETE FROM uploads WHERE touched_at < ?1",
            [now_ms() - UPLOAD_EXPIRY_MS],
        )?;
        self.ensure_db_side_files_owner()?;
        let keep: std::collections::HashSet<PathBuf> = self
            .uploads()?
            .iter()
            .map(|u| upload_path(&self.store, &u.id))
            .collect();
        let staging_files = self.store.clear_staging(&keep)?;
        let referenced = self.referenced_blobs()?;
        let (present, unknown_files) = self.store.scan()?;
        let mut orphan_blobs = 0;
        for id in present.iter().filter(|id| !referenced.contains(id)) {
            self.store.remove(id)?;
            orphan_blobs += 1;
        }
        if orphan_blobs > 0 {
            fsync_dir(&self.dir.join("blobs"))?;
        }
        Ok(Cleanup {
            orphan_blobs,
            staging_files,
            unknown_files,
        })
    }

    /// What cleanup did at open.
    pub fn cleanup(&self) -> Cleanup {
        self.cleanup
    }

    /// The vault directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The header (public: it is read before unlock).
    pub fn header(&self) -> &VaultHeader {
        &self.header
    }

    /// The blob store.
    pub fn blobs(&self) -> &BlobStore {
        &self.store
    }

    pub(crate) fn owner(&self) -> Option<VaultOwner> {
        self.owner
    }

    pub(crate) fn set_header(&mut self, header: VaultHeader) {
        self.header = header;
    }

    /// The raw 32-byte `K_server` key this store was opened with (held in
    /// locked memory until the store is dropped on lock).
    pub(crate) fn server_key(&self) -> &SecretBuf {
        &self.server_key
    }

    /// Reads an unsigned backup generation's header and full records snapshot
    /// under this store's `K_server`, so a client can verify and sign a
    /// snapshot taken at an earlier state counter.
    pub fn read_generation_for_signing(&self, dest: &Path, counter: u64) -> Result<(Vec<u8>, Snapshot)> {
        crate::backup::read_generation_for_signing(dest, counter, self.server_key.as_slice())
    }

    /// True if `server_key` is the key this index was opened with, compared
    /// in constant time: a second device unlocking an open vault.
    pub fn key_matches(&self, server_key: &[u8]) -> bool {
        let h: [u8; 32] = Sha256::digest(server_key).into();
        bool::from(h.ct_eq(&self.key_hash))
    }

    /// The current change number (0 before the first write).
    pub fn seq(&self) -> Result<u64> {
        Ok(self
            .db
            .query_row("SELECT seq FROM state WHERE one = 1", [], |r| r.get::<_, i64>(0))
            .optional()?
            .unwrap_or(0) as u64)
    }

    /// Every blob a row references, live or trashed. Anything else in
    /// `blobs/` is an orphan.
    pub fn referenced_blobs(&self) -> Result<std::collections::HashSet<BlobId>> {
        let mut stmt = self.db.prepare(
            "SELECT blob_id FROM nodes WHERE blob_id IS NOT NULL UNION ALL SELECT blob_id FROM derivatives",
        )?;
        let rows = stmt.query_map([], |r| id16(r.get(0)?))?;
        let mut set = std::collections::HashSet::new();
        for id in rows {
            set.insert(BlobId::from_bytes(id?));
        }
        Ok(set)
    }

    /// Every blob referenced by any node or derivative, paired with its stored
    /// file length (FORMAT.md 17.3).
    pub fn referenced_blobs_with_len(&self) -> Result<Vec<(BlobId, u64)>> {
        referenced_blobs_with_len_from_db(&self.db)
    }

    /// The file length of `blob` if a row references it, else `None`. Only
    /// referenced blobs are served.
    pub fn referenced_blob_len(&self, blob: &BlobId) -> Result<Option<u64>> {
        let b = &blob.as_bytes()[..];
        Ok(self
            .db
            .prepare_cached(
                "SELECT blob_len FROM nodes WHERE blob_id = ?1 UNION ALL SELECT blob_len FROM derivatives WHERE blob_id = ?1",
            )?
            .query_row([b], |r| r.get::<_, i64>(0))
            .optional()?
            .map(|l| l as u64))
    }

    /// Nodes written after `since` (all of them for 0), deletions after it,
    /// and the current state.
    pub fn snapshot(&self, since: u64) -> Result<Snapshot> {
        snapshot_from_db(&self.db, since)
    }

    /// Applies a write in one transaction and returns the new change
    /// number, or refuses all of it: [`Error::Conflict`] if `base_seq` is not
    /// current, [`Error::Refused`] if it breaks a server rule.
    pub fn apply(&self, w: &Write) -> Result<u64> {
        check_shape(w)?;
        self.db.execute_batch("BEGIN IMMEDIATE")?;
        let mut shards = BTreeSet::new();
        let mut doomed = Vec::new();
        let result = self.apply_in_tx(w, &mut shards, &mut doomed);
        let result = result.and_then(|seq| {
            for dir in &shards {
                fsync_dir(dir)?;
            }
            self.db.execute_batch("COMMIT")?;
            Ok(seq)
        });
        match result {
            Ok(seq) => {
                self.ensure_db_side_files_owner()?;
                // The rows are gone and committed; the files are orphans now.
                // Startup cleanup catches any removal that fails here.
                for b in &doomed {
                    let _ = self.store.remove(b);
                }
                Ok(seq)
            }
            Err(e) => {
                let _ = self.db.execute_batch("ROLLBACK");
                // The failed write may still have created the WAL file.
                let _ = self.ensure_db_side_files_owner();
                Err(e)
            }
        }
    }

    fn apply_in_tx(
        &self,
        w: &Write,
        shards: &mut BTreeSet<PathBuf>,
        doomed: &mut Vec<BlobId>,
    ) -> Result<u64> {
        let db = &self.db;
        let current = self.seq()?;
        if w.base_seq != current {
            return Err(Error::Conflict(current));
        }
        let seq = (current + 1) as i64;
        // Blobs given up in this write (by a deleted node, or by a node whose
        // blob changes), with their file length: another node of the same
        // write may take one (FORMAT.md 15.4); the rest are deleted.
        let mut released: std::collections::HashMap<[u8; 16], i64> = std::collections::HashMap::new();
        for id in &w.deletes {
            let b = &id.as_bytes()[..];
            let blob: Option<(Option<Vec<u8>>, Option<i64>)> = db
                .query_row("SELECT blob_id, blob_len FROM nodes WHERE id = ?1", [b], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()?;
            let Some((blob, len)) = blob else {
                return Err(Error::Refused("deleting a node that does not exist"));
            };
            if let Some(blob) = blob {
                released.insert(id16(blob)?, len.unwrap_or(0));
            }
            let mut stmt = db.prepare_cached("SELECT blob_id FROM derivatives WHERE node_id = ?1")?;
            for d in stmt.query_map([b], |r| id16(r.get(0)?))? {
                doomed.push(BlobId::from_bytes(d?));
            }
            db.execute("DELETE FROM nodes WHERE id = ?1", [b])?;
            db.execute(
                "INSERT OR REPLACE INTO deleted (id, seq) VALUES (?1, ?2)",
                params![b, seq],
            )?;
        }
        // Name tags may move between nodes within one write (a swap): give
        // every rewritten node a placeholder tag first, unique per node and
        // never an HMAC output in practice.
        for n in &w.upserts {
            let mut temp = [0xffu8; 32];
            temp[16..].copy_from_slice(n.id.as_bytes());
            db.prepare_cached("UPDATE nodes SET name_tag = ?2 WHERE id = ?1")?
                .execute(params![&n.id.as_bytes()[..], &temp[..]])?;
        }
        // Existing nodes whose blob changes give it up first, so blobs can
        // move between nodes of this write without breaking uniqueness.
        let mut gave_up = std::collections::HashSet::new();
        for n in &w.upserts {
            let id = &n.id.as_bytes()[..];
            let old: Option<(Option<Vec<u8>>, Option<i64>)> = db
                .prepare_cached("SELECT blob_id, blob_len FROM nodes WHERE id = ?1")?
                .query_row([id], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            if let Some((Some(old), len)) = old
                && n.blob.as_ref().map(|(b, _)| &b.as_bytes()[..]) != Some(&old[..])
            {
                if n.blob.is_none() {
                    return Err(Error::Refused("a node's blob cannot be added or removed"));
                }
                released.insert(id16(old)?, len.unwrap_or(0));
                gave_up.insert(n.id);
                db.prepare_cached(
                    "UPDATE nodes SET blob_id = NULL, file_key = NULL, blob_len = NULL WHERE id = ?1",
                )?
                .execute([id])?;
            }
        }
        for n in &w.upserts {
            let id = &n.id.as_bytes()[..];
            let existing: Option<Option<Vec<u8>>> = db
                .prepare_cached("SELECT blob_id FROM nodes WHERE id = ?1")?
                .query_row([id], |r| r.get(0))
                .optional()?;
            match existing {
                Some(old_blob) => {
                    let new_blob = n.blob.as_ref().map(|(b, _)| b.as_bytes().to_vec());
                    if old_blob != new_blob {
                        // Given up above (blob_id now NULL): a node that had
                        // a blob takes a new upload or a released blob; a
                        // node never gains or loses one.
                        let (true, Some((b, k))) = (gave_up.contains(&n.id), &n.blob) else {
                            return Err(Error::Refused("a node's blob cannot be added or removed"));
                        };
                        let len = self.take_or_claim(b, &mut released, shards)?;
                        db.prepare_cached(
                            "UPDATE nodes SET blob_id = ?2, file_key = ?3, blob_len = ?4 WHERE id = ?1",
                        )?
                        .execute(params![
                            id,
                            &b.as_bytes()[..],
                            &k.as_bytes()[..],
                            len as i64
                        ])?;
                    }
                    db.prepare_cached(
                        "UPDATE nodes SET seq = ?2, name_tag = ?3, record = ?4, file_key = ?5, needs_media = ?6
                         WHERE id = ?1",
                    )?
                    .execute(params![
                        id,
                        seq,
                        &n.name_tag[..],
                        &n.record,
                        n.blob.as_ref().map(|(_, k)| k.as_bytes().to_vec()),
                        n.needs_media as i64
                    ])?;
                }
                None => {
                    let (blob, key, len) = match &n.blob {
                        Some((b, k)) => {
                            let len = self.take_or_claim(b, &mut released, shards)?;
                            (
                                Some(b.as_bytes().to_vec()),
                                Some(k.as_bytes().to_vec()),
                                Some(len as i64),
                            )
                        }
                        None => (None, None, None),
                    };
                    db.prepare_cached(
                        "INSERT INTO nodes (id, seq, name_tag, record, blob_id, file_key, blob_len, needs_media)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    )?
                    .execute(params![id, seq, &n.name_tag[..], &n.record, blob, key, len, n.needs_media as i64])?;
                    db.execute("DELETE FROM deleted WHERE id = ?1", [id])?;
                }
            }
            // Derivatives: the write carries the full set.
            let current: Vec<(i64, [u8; 16])> = db
                .prepare_cached("SELECT kind, blob_id FROM derivatives WHERE node_id = ?1")?
                .query_map([id], |r| Ok((r.get(0)?, id16(r.get(1)?)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (kind, blob) in &current {
                let keep = n
                    .derivatives
                    .iter()
                    .any(|(k, b, _)| *k as i64 == *kind && b.as_bytes() == blob);
                if !keep {
                    db.execute(
                        "DELETE FROM derivatives WHERE node_id = ?1 AND kind = ?2",
                        params![id, kind],
                    )?;
                    doomed.push(BlobId::from_bytes(*blob));
                }
            }
            for (kind, blob, key) in &n.derivatives {
                let existing = current
                    .iter()
                    .any(|(k, b)| *k == *kind as i64 && b == blob.as_bytes());
                if existing {
                    db.execute(
                        "UPDATE derivatives SET file_key = ?3 WHERE node_id = ?1 AND kind = ?2",
                        params![id, *kind as i64, &key.as_bytes()[..]],
                    )?;
                } else {
                    let len = self.claim(blob, shards)?;
                    db.execute(
                        "INSERT INTO derivatives (node_id, kind, blob_id, file_key, blob_len) VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![id, *kind as i64, &blob.as_bytes()[..], &key.as_bytes()[..], len as i64],
                    )?;
                }
            }
        }
        db.execute(
            "INSERT OR REPLACE INTO state (one, seq, record) VALUES (1, ?1, ?2)",
            params![seq, &w.state],
        )?;
        doomed.extend(released.into_keys().map(BlobId::from_bytes));
        Ok(seq as u64)
    }

    /// A blob given up earlier in this write (its length), or else a new
    /// upload to claim.
    fn take_or_claim(
        &self,
        blob: &BlobId,
        released: &mut std::collections::HashMap<[u8; 16], i64>,
        shards: &mut BTreeSet<PathBuf>,
    ) -> Result<u64> {
        match released.remove(blob.as_bytes()) {
            Some(len) => Ok(len as u64),
            None => self.claim(blob, shards),
        }
    }

    /// Moves a completed drop blob from `drop/blobs/` into `blobs/` after
    /// verifying its STREAM blob header and length (FORMAT.md 16.5).
    pub fn adopt_drop_blob(&self, blob: &BlobId) -> Result<u64> {
        let mut shards = BTreeSet::new();
        let len = self.adopt_drop_blob_into(blob, &mut shards)?;
        for s in &shards {
            fsync_dir(s)?;
        }
        Ok(len)
    }

    fn adopt_drop_blob_into(&self, blob: &BlobId, shards: &mut BTreeSet<PathBuf>) -> Result<u64> {
        if self.referenced_blob_len(blob)?.is_some() || self.store.path(blob).exists() {
            return Err(Error::Refused("blob already belongs to a node"));
        }
        let drop_blobs = crate::drop::DropBlobStore::new(&self.dir, crate::drop::DEFAULT_DROP_QUOTA);
        let src = drop_blobs.blob_path(blob);
        if !src.exists() {
            return Err(Error::NotFound);
        }
        let len = check_blob_file(&src, blob)?;
        let shard = self.store.commit(&src, blob)?;
        shards.insert(shard);
        if let Some(p) = src.parent() {
            shards.insert(p.to_path_buf());
        }
        Ok(len)
    }

    /// Takes a new blob into the index: a completed upload (moved from
    /// staging into `blobs/`), a completed locked drop blob (moved from
    /// `drop/blobs/` into `blobs/` via [`Self::adopt_drop_blob`]), or a blob
    /// file a local client already wrote there. Returns its file length; the
    /// caller fsyncs `shards` before committing.
    fn claim(&self, blob: &BlobId, shards: &mut BTreeSet<PathBuf>) -> Result<u64> {
        if self.referenced_blob_len(blob)?.is_some() {
            return Err(Error::Refused("blob already belongs to a node"));
        }
        let b = &blob.as_bytes()[..];
        let upload: Option<(Vec<u8>, i64, i64)> = self
            .db
            .query_row(
                "SELECT id, length, received FROM uploads WHERE blob_id = ?1",
                [b],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let in_place = self.store.path(blob);
        if let Some((up, length, received)) = upload {
            if received != length {
                return Err(Error::Refused("upload not complete"));
            }
            let up = BlobId::from_bytes(id16(up)?);
            let staged = upload_path(&self.store, &up);
            if staged.exists() {
                let len = check_blob_file(&staged, blob)?;
                if len != length as u64 {
                    return Err(Error::Refused("upload length does not match"));
                }
                shards.insert(self.store.commit(&staged, blob)?);
            } else if !in_place.exists() {
                return Err(Error::Refused("upload file is missing; upload again"));
            }
            self.db
                .execute("DELETE FROM uploads WHERE id = ?1", [&up.as_bytes()[..]])?;
        } else if !in_place.exists() {
            match self.adopt_drop_blob_into(blob, shards) {
                Ok(len) => return Ok(len),
                Err(Error::NotFound) => return Err(Error::Refused("blob not uploaded")),
                Err(e) => return Err(e),
            }
        }
        check_blob_file(&in_place, blob)
    }

    // -----------------------------------------------------------------------
    // Uploads: raw ciphertext, sealed by the client.

    /// Declares an upload of the blob `blob`, `length` bytes of ciphertext.
    pub fn create_upload(&self, blob: &BlobId, length: u64) -> Result<Upload> {
        BlobLayout::from_file_len(length).map_err(|_| Error::Refused("length is not a valid blob length"))?;
        if self.referenced_blob_len(blob)?.is_some() || self.store.path(blob).exists() {
            return Err(Error::Refused("blob already exists"));
        }
        let id = BlobId::generate(&mut crate::os_rng());
        let now = now_ms();
        self.db
            .execute(
                "INSERT INTO uploads (id, blob_id, length, created_at, touched_at) VALUES (?1, ?2, ?3, ?4, ?4)",
                params![&id.as_bytes()[..], &blob.as_bytes()[..], length as i64, now],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation => {
                    Error::Refused("an upload of this blob exists")
                }
                e => e.into(),
            })?;
        self.ensure_db_side_files_owner()?;
        Ok(Upload {
            id,
            blob: *blob,
            length,
            received: 0,
        })
    }

    /// An upload's state.
    pub fn upload(&self, id: &BlobId) -> Result<Upload> {
        self.db
            .query_row(
                "SELECT blob_id, length, received FROM uploads WHERE id = ?1",
                [&id.as_bytes()[..]],
                |r| Ok((id16(r.get(0)?)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)),
            )
            .optional()?
            .map(|(b, l, r)| Upload {
                id: *id,
                blob: BlobId::from_bytes(b),
                length: l as u64,
                received: r as u64,
            })
            .ok_or(Error::NotFound)
    }

    /// Every upload in progress.
    pub fn uploads(&self) -> Result<Vec<Upload>> {
        let mut stmt = self
            .db
            .prepare("SELECT id, blob_id, length, received FROM uploads ORDER BY created_at")?;
        let rows = stmt.query_map([], |r| {
            Ok(Upload {
                id: BlobId::from_bytes(id16(r.get(0)?)?),
                blob: BlobId::from_bytes(id16(r.get(1)?)?),
                length: r.get::<_, i64>(2)? as u64,
                received: r.get::<_, i64>(3)? as u64,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Opens the upload's staging file at its durable length, for appending.
    pub fn upload_writer(&self, id: &BlobId) -> Result<UploadWriter> {
        let up = self.upload(id)?;
        if self.owner.is_some() {
            reject_symlink_or_non_dir(&self.dir.join("staging"))?;
        }
        let path = upload_path(&self.store, id);
        let file = open_or_create_private(&path, true, true, self.owner).ctx("open upload staging file")?;
        let on_disk = file.metadata().ctx("stat upload staging file")?.len();
        let received = up.received.min(on_disk);
        file.set_len(received).ctx("truncate upload staging file")?;
        Ok(UploadWriter {
            file,
            upload: Upload { received, ..up },
        })
    }

    /// Makes what a writer received durable and records it. At the full
    /// length the header is checked: the upload is then complete.
    pub fn checkpoint_upload(&self, w: &mut UploadWriter) -> Result<()> {
        w.file.sync_data().ctx("fsync upload staging file")?;
        if w.upload.received == w.upload.length {
            let mut header = [0u8; BLOB_HEADER_LEN];
            w.file
                .read_exact_at(&mut header, 0)
                .map_err(|_| Error::Refused("blob shorter than its header"))?;
            if check_blob_header(&header, &w.upload.blob).is_err() {
                return Err(Error::Refused("blob header does not match its ID"));
            }
        }
        self.db.execute(
            "UPDATE uploads SET received = ?2, touched_at = ?3 WHERE id = ?1",
            params![&w.upload.id.as_bytes()[..], w.upload.received as i64, now_ms()],
        )?;
        self.ensure_db_side_files_owner()?;
        Ok(())
    }

    /// Abandons an upload and deletes its staging file.
    pub fn cancel_upload(&self, id: &BlobId) -> Result<()> {
        let n = self
            .db
            .execute("DELETE FROM uploads WHERE id = ?1", [&id.as_bytes()[..]])?;
        self.ensure_db_side_files_owner()?;
        let _ = fs::remove_file(upload_path(&self.store, id));
        if n == 0 { Err(Error::NotFound) } else { Ok(()) }
    }

    // -----------------------------------------------------------------------

    /// The header as stored, for a client that proves the current password
    /// (it builds a new header from it: a password change).
    pub fn current_header(&self, proof: &[u8]) -> Result<Vec<u8>> {
        if !self.header.check_auth(AuthTarget::Password, proof) {
            return Err(Error::Crypto(kerosene_crypto::Error::BadCredentials));
        }
        Ok(self.header.to_bytes().as_bytes().to_vec())
    }

    /// Replaces the header with one a client built (a password change, a
    /// hardware 2FA update, or a recovery-key rotation). The client proves the
    /// current credential and passes `base = SHA-256` of the header it started
    /// from; a mismatch is refused so concurrent device enrollments or
    /// revocations are never overwritten. The new header must also be for this
    /// vault, keep a password verifier, never lower the type-5 `roster_version`,
    /// and never drop a type-4 device slot (device revocation uses
    /// [`Self::replace_devices`]). The server cannot check its MAC: clients do,
    /// at unlock.
    pub fn replace_header(
        &mut self,
        new: &[u8],
        base: &[u8; 32],
        target: AuthTarget,
        proof: &[u8],
    ) -> Result<()> {
        if !self.header.check_auth(target, proof) {
            return Err(Error::Crypto(kerosene_crypto::Error::BadCredentials));
        }
        let current_hash: [u8; 32] = Sha256::digest(self.header.to_bytes().as_bytes()).into();
        if !bool::from(current_hash.ct_eq(base)) {
            return Err(Error::Refused("the vault changed, try again"));
        }
        let h = VaultHeader::parse(new)?;
        if h.vault_id() != self.header.vault_id() {
            return Err(Error::VaultMismatch);
        }
        if !h.has_verifier(AuthTarget::Password) || h.public_params().is_none() {
            return Err(Error::Refused("the new header has no password verifier"));
        }
        if let Some(old_digest) = self.header.roster_digest() {
            match h.roster_digest() {
                Some(new_digest) if new_digest.version >= old_digest.version => {}
                _ => {
                    return Err(Error::Refused("the new header lowers the device roster version"));
                }
            }
        }
        for id in self.header.device_ids() {
            if !h.has_device_slot(&id) {
                return Err(Error::Refused("the new header drops a device slot"));
            }
        }
        if let Some(old_dk) = self.header.drop_key() {
            match h.drop_key() {
                Some(new_dk) if new_dk.epoch >= old_dk.epoch => {}
                _ => {
                    return Err(Error::Refused("the new header drops or rolls back the drop key"));
                }
            }
        }
        if let Some(old_vk) = self.header.vault_sign_key() {
            match h.vault_sign_key() {
                Some(new_vk) if new_vk.epoch >= old_vk.epoch => {}
                _ => {
                    return Err(Error::Refused(
                        "the new header drops or rolls back the vault signing key",
                    ));
                }
            }
        }
        write_atomic_owned(&self.dir, HEADER, &h.to_bytes(), self.owner)?;
        self.header = h;
        Ok(())
    }

    /// Lists sealed drop items waiting in `drop/` (FORMAT.md section 16).
    pub fn list_drop(&self) -> Result<Vec<crate::drop::DropMeta>> {
        crate::drop::DropStore::new(&self.dir).list()
    }

    /// Reads one sealed drop item by ID.
    pub fn read_drop(&self, id: &BlobId) -> Result<Vec<u8>> {
        crate::drop::DropStore::new(&self.dir).read(id)
    }

    /// Deletes sealed drop items by ID after a client has ingested them.
    pub fn delete_drop(&self, ids: &[BlobId]) -> Result<usize> {
        crate::drop::DropStore::new(&self.dir).delete(ids)
    }

    /// Reads the 24-byte STREAM header and file length of a completed drop
    /// blob in `drop/blobs/` (FORMAT.md section 16.5).
    pub fn drop_blob_head(&self, blob: &BlobId) -> Result<([u8; BLOB_HEADER_LEN], u64)> {
        crate::drop::DropBlobStore::new(&self.dir, crate::drop::DEFAULT_DROP_QUOTA).blob_head(blob)
    }

    /// Deletes rejected drop blobs from `drop/blobs/` (FORMAT.md section 16.5).
    pub fn delete_drop_blobs(&self, blobs: &[BlobId]) -> Result<usize> {
        crate::drop::DropBlobStore::new(&self.dir, crate::drop::DEFAULT_DROP_QUOTA).delete_blobs(blobs)
    }

    /// Reads the sealed device roster bytes (`vault.roster`), if present.
    pub fn roster_bytes(&self) -> Result<Option<Vec<u8>>> {
        crate::devices::read_roster(&self.dir)
    }

    /// Atomically replaces the vault header, sealed device roster and public
    /// unlock-auth mirror (FORMAT.md 13.5). Requires proof of the current
    /// password or recovery key; returns the device IDs whose unlock slots
    /// were removed so the server can terminate their active sessions.
    pub fn replace_devices(
        &mut self,
        new_header: &[u8],
        sealed_roster: &[u8],
        auth_entries: &[crate::devices::DeviceAuthEntry],
        target: AuthTarget,
        proof: &[u8],
    ) -> Result<Vec<DeviceId>> {
        if !self.header.check_auth(target, proof) {
            return Err(Error::Crypto(kerosene_crypto::Error::BadCredentials));
        }
        let h = VaultHeader::parse(new_header)?;
        if h.vault_id() != self.header.vault_id() {
            return Err(Error::VaultMismatch);
        }
        if !h.has_verifier(AuthTarget::Password) || h.public_params().is_none() {
            return Err(Error::Refused("the new header has no password verifier"));
        }
        let Some(digest) = h.roster_digest() else {
            return Err(Error::Refused("the new header has no roster digest slot"));
        };
        if let Some(old_digest) = self.header.roster_digest()
            && digest.version <= old_digest.version
        {
            return Err(Error::Refused("roster version must increase"));
        }
        if let Some(old_dk) = self.header.drop_key() {
            match h.drop_key() {
                Some(new_dk) if new_dk.epoch >= old_dk.epoch => {}
                _ => {
                    return Err(Error::Refused("the new header drops or rolls back the drop key"));
                }
            }
        }
        if let Some(old_vk) = self.header.vault_sign_key() {
            match h.vault_sign_key() {
                Some(new_vk) if new_vk.epoch >= old_vk.epoch => {}
                _ => {
                    return Err(Error::Refused(
                        "the new header drops or rolls back the vault signing key",
                    ));
                }
            }
        }
        let roster_ct = check_sealed_roster(sealed_roster, &digest.hash)?;
        for entry in auth_entries {
            if entry.role == DeviceRole::Uploader {
                if h.has_device_slot(&entry.device_id) {
                    return Err(Error::Refused(
                        "uploader device must not have an unlock slot in the header",
                    ));
                }
            } else if !h.has_device_slot(&entry.device_id) {
                return Err(Error::Refused(
                    "auth table lists a device without an unlock slot in the header",
                ));
            }
        }
        let mut old_ids: std::collections::HashSet<DeviceId> = self.header.device_ids().into_iter().collect();
        if let Ok(old_auth) = crate::devices::read_auth_table(&self.dir) {
            for e in old_auth {
                old_ids.insert(e.device_id);
            }
        }
        let new_auth_ids: std::collections::HashSet<DeviceId> =
            auth_entries.iter().map(|e| e.device_id).collect();
        let removed: Vec<DeviceId> = old_ids
            .into_iter()
            .filter(|id| !h.has_device_slot(id) && !new_auth_ids.contains(id))
            .collect();
        // Write roster and auth mirror before the header so a crash never
        // leaves the header pointing at an unwritten roster.
        crate::devices::write_roster_and_auth(&self.dir, &roster_ct, auth_entries, self.owner)?;
        write_atomic_owned(&self.dir, HEADER, &h.to_bytes(), self.owner)?;
        self.header = h;
        // A revoked device no longer needs a panic block.
        crate::devices::remove_blocked(&self.dir, &removed)?;
        Ok(removed)
    }

    /// Ciphertext bytes stored (blobs and derivatives) and the number of
    /// files.
    pub fn usage(&self) -> Result<(u64, u64)> {
        let (bytes, files): (i64, i64) = self.db.query_row(
            "SELECT coalesce(sum(blob_len), 0), count(blob_id) FROM nodes",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let derived: i64 =
            self.db
                .query_row("SELECT coalesce(sum(blob_len), 0) FROM derivatives", [], |r| {
                    r.get(0)
                })?;
        Ok(((bytes + derived) as u64, files as u64))
    }

    /// Problems found by SQLCipher's page HMAC check and SQLite's integrity
    /// check.
    pub fn integrity_problems(&self) -> Result<usize> {
        schema::integrity_problems(&self.db)
    }

    /// A consistent copy of the index, still under `K_server`, at `dest`,
    /// taken with the SQLite online backup API.
    pub(crate) fn snapshot_index_to(&self, dest: &Path) -> Result<()> {
        schema::initialize()?;
        let mut out = Connection::open(dest)?;
        schema::apply_raw_key(
            &out,
            &kerosene_crypto::sqlcipher_key_of(
                self.server_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Refused("key length"))?,
            )?,
        )?;
        out.execute_batch("PRAGMA cipher_compatibility = 4; PRAGMA temp_store = MEMORY;")?;
        rusqlite::backup::Backup::new(&self.db, &mut out)?.run_to_completion(
            1024,
            std::time::Duration::ZERO,
            None,
        )?;
        // Switch the snapshot out of WAL mode so `index.db` is a single
        // self-contained file that opens cleanly read-only with no -wal/-shm.
        out.execute_batch("PRAGMA journal_mode = DELETE;")?;
        Ok(())
    }
}

pub(crate) fn referenced_blobs_with_len_from_db(db: &Connection) -> Result<Vec<(BlobId, u64)>> {
    let mut stmt = db.prepare(
        "SELECT blob_id, blob_len FROM nodes WHERE blob_id IS NOT NULL
         UNION ALL
         SELECT blob_id, blob_len FROM derivatives",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((BlobId::from_bytes(id16(r.get(0)?)?), r.get::<_, i64>(1)? as u64))
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub(crate) fn snapshot_from_db(db: &Connection, since: u64) -> Result<Snapshot> {
    let seq = db
        .query_row("SELECT seq FROM state WHERE one = 1", [], |r| r.get::<_, i64>(0))
        .optional()?
        .unwrap_or(0) as u64;
    let state: Option<Vec<u8>> = db
        .query_row("SELECT record FROM state WHERE one = 1", [], |r| r.get(0))
        .optional()?;
    let mut derivs: std::collections::HashMap<[u8; 16], Vec<DerivativeRef>> = Default::default();
    {
        let mut stmt = db.prepare(
            "SELECT d.node_id, d.kind, d.blob_id, d.file_key, d.blob_len FROM derivatives d
             JOIN nodes n ON n.id = d.node_id WHERE n.seq > ?1",
        )?;
        for row in stmt.query_map([since as i64], |r| {
            let node = id16(r.get(0)?)?;
            let kind: i64 = r.get(1)?;
            let blob = blob_ref(Some(r.get(2)?), Some(r.get(3)?), Some(r.get(4)?))?.expect("present");
            Ok((
                node,
                DerivativeRef {
                    kind: kind as u8,
                    blob,
                },
            ))
        })? {
            let (node, d) = row?;
            derivs.entry(node).or_default().push(d);
        }
    }
    let mut stmt = db.prepare(
        "SELECT id, seq, name_tag, record, blob_id, file_key, blob_len, needs_media FROM nodes WHERE seq > ?1",
    )?;
    let nodes = stmt
        .query_map([since as i64], |r| {
            let id = id16(r.get(0)?)?;
            let tag: Vec<u8> = r.get(2)?;
            Ok(NodeRow {
                id: NodeId::from_bytes(id),
                seq: r.get::<_, i64>(1)? as u64,
                name_tag: tag.try_into().map_err(|_| rusqlite::Error::InvalidQuery)?,
                record: r.get(3)?,
                blob: blob_ref(r.get(4)?, r.get(5)?, r.get(6)?)?,
                derivatives: Vec::new(),
                needs_media: r.get::<_, i64>(7)? != 0,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into_iter()
        .map(|mut n| {
            if let Some(mut d) = derivs.remove(n.id.as_bytes()) {
                d.sort_by_key(|d| d.kind);
                n.derivatives = d;
            }
            n
        })
        .collect();
    let deleted = if since == 0 {
        Vec::new()
    } else {
        db.prepare("SELECT id FROM deleted WHERE seq > ?1")?
            .query_map([since as i64], |r| Ok(NodeId::from_bytes(id16(r.get(0)?)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    Ok(Snapshot {
        seq,
        state,
        nodes,
        deleted,
    })
}

/// Writes a fresh single-file SQLCipher `index.db` snapshot from a full
/// [`Snapshot`] (used by remote `kerosene backup DEST --url URL`).
pub(crate) fn write_snapshot_index_from_feed(dest: &Path, server_key: &[u8], snap: &Snapshot) -> Result<()> {
    let db = schema::create_snapshot_db(dest, server_key)?;
    db.execute_batch("BEGIN IMMEDIATE")?;
    let res: Result<()> = (|| {
        for n in &snap.nodes {
            let (bid, key, len) = match &n.blob {
                Some(b) => (
                    Some(&b.id.as_bytes()[..]),
                    Some(b.key.as_bytes().as_slice()),
                    Some(b.len as i64),
                ),
                None => (None, None, None),
            };
            db.prepare_cached(
                "INSERT INTO nodes (id, seq, name_tag, record, blob_id, file_key, blob_len, needs_media)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?
            .execute(params![
                &n.id.as_bytes()[..],
                n.seq as i64,
                &n.name_tag[..],
                &n.record,
                bid,
                key,
                len,
                n.needs_media as i64,
            ])?;
            for d in &n.derivatives {
                db.prepare_cached(
                    "INSERT INTO derivatives (node_id, kind, blob_id, file_key, blob_len)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )?
                .execute(params![
                    &n.id.as_bytes()[..],
                    d.kind as i64,
                    &d.blob.id.as_bytes()[..],
                    d.blob.key.as_bytes(),
                    d.blob.len as i64,
                ])?;
            }
        }
        if let Some(state) = &snap.state {
            db.execute(
                "INSERT INTO state (one, seq, record) VALUES (1, ?1, ?2)",
                params![snap.seq as i64, state],
            )?;
        }
        Ok(())
    })();
    match res {
        Ok(()) => {
            db.execute_batch("COMMIT")?;
            Ok(())
        }
        Err(e) => {
            let _ = db.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

/// Size and form checks that need no database.
fn check_shape(w: &Write) -> Result<()> {
    if w.state.len() != STATE_LEN {
        return Err(Error::Refused("state record length"));
    }
    let mut ids = std::collections::HashSet::new();
    for n in &w.upserts {
        let body = n.record.len().saturating_sub(SEAL_OVERHEAD);
        if body == 0 || body > 4096 || !body.is_multiple_of(256) {
            return Err(Error::Refused("record length"));
        }
        let mut kinds = 0u8;
        for (kind, _, _) in &n.derivatives {
            if !(1..=2).contains(kind) || kinds & kind != 0 {
                return Err(Error::Refused("derivative kinds"));
            }
            kinds |= kind;
        }
        if !ids.insert(n.id) {
            return Err(Error::Refused("a node appears twice in one write"));
        }
    }
    for id in &w.deletes {
        if !ids.insert(*id) {
            return Err(Error::Refused("a node appears twice in one write"));
        }
    }
    Ok(())
}

/// Appends raw ciphertext to an upload's staging file.
pub struct UploadWriter {
    file: File,
    upload: Upload,
}

impl UploadWriter {
    /// The upload, with `received` counting what this writer appended.
    pub fn upload(&self) -> &Upload {
        &self.upload
    }

    /// Appends the next bytes. The server never sees plaintext: these are
    /// sealed chunks from the client, and it only checks that they fit the
    /// declared length.
    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        if self.upload.received + data.len() as u64 > self.upload.length {
            return Err(Error::Refused("more data than the declared length"));
        }
        self.file.write_all(data).ctx("write upload staging file")?;
        self.upload.received += data.len() as u64;
        Ok(())
    }
}

/// Opens a referenced blob for raw reading, returning the file and its
/// length. Stops at a missing file.
pub fn open_blob(store: &BlobStore, id: &BlobId) -> Result<(File, u64)> {
    let file = File::open(store.path(id)).map_err(|e| match e.kind() {
        ErrorKind::NotFound => Error::Corrupt("blob file missing"),
        _ => Error::Io {
            context: "open blob",
            source: e,
        },
    })?;
    let len = file.metadata().ctx("stat blob")?.len();
    Ok((file, len))
}
