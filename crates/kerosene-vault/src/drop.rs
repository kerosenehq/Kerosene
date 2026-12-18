//! Sealed drop box storage (`drop/` beside `blobs/`, FORMAT.md section 16).
//!
//! Each sealed item is a separate ciphertext file named by a random 16-byte
//! lowercase hex ID, written atomically with [`write_atomic_owned`]. The directory
//! is capped at [`DROP_MAX_ITEMS`] (10,000) items and [`DROP_MAX_BYTES`]
//! (64 MiB); once full, a single fixed overflow item (`ffff…ffff`) replaces
//! any further incoming items so disk usage stays bounded.

use std::fs::{self, File};
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use kerosene_crypto::{BLOB_HEADER_LEN, BlobId, BlobLayout, Ciphertext, DeviceId, check_blob_header};

use crate::error::IoContext;
use crate::fsutil::{
    VaultOwner, create_private_owned, fsync_dir, mkdir_private_owned, open_or_create_private,
    reject_symlink_or_non_dir, write_atomic_owned, write_public_atomic_owned,
};
use crate::vault::{now_ms, os_rng};
use crate::{Error, Result};

/// Directory name inside the vault data directory.
pub const DROP_DIR: &str = "drop";
/// Default total ciphertext quota for `drop/blobs/` + `drop/staging/` (10 GiB).
pub const DEFAULT_DROP_QUOTA: u64 = 10 * 1024 * 1024 * 1024;
/// Incomplete drop uploads untouched for this long are evicted (7 days).
const DROP_UPLOAD_EXPIRY_MS: i64 = 7 * 24 * 3600 * 1000;
const DROP_META_MAGIC: &[u8; 4] = b"KRDU";
const DROP_META_VERSION: u8 = 1;
const DROP_META_LEN: usize = 4 + 1 + 16 + 16 + 8 + 8 + 8; // 61 bytes
/// Maximum number of non-overflow drop items stored at once.
pub const DROP_MAX_ITEMS: usize = 10_000;
/// Maximum total ciphertext bytes across non-overflow drop items (64 MiB).
pub const DROP_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Fixed ID used for the single overflow item when the store is full.
pub const OVERFLOW_ID: BlobId = BlobId::from_bytes([0xff; 16]);

/// Metadata of one stored drop item (ID and ciphertext byte length).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DropMeta {
    /// Random 16-byte item ID (or [`OVERFLOW_ID`]).
    pub id: BlobId,
    /// Ciphertext file length in bytes.
    pub size: u64,
}

/// Manages the `drop/` directory of a vault. Usable both while locked (the
/// server sealing events under public slot 7) and while unlocked.
#[derive(Debug, Clone)]
pub struct DropStore {
    vault_dir: PathBuf,
    dir: PathBuf,
    max_items: usize,
    max_bytes: u64,
}

impl DropStore {
    /// Opens a drop store under `vault_dir/drop` with the default caps
    /// (10,000 items and 64 MiB).
    pub fn new(vault_dir: &Path) -> Self {
        Self::with_caps(vault_dir, DROP_MAX_ITEMS, DROP_MAX_BYTES)
    }

    /// Opens a drop store with custom caps (for tests).
    pub fn with_caps(vault_dir: &Path, max_items: usize, max_bytes: u64) -> Self {
        DropStore {
            vault_dir: vault_dir.to_path_buf(),
            dir: vault_dir.join(DROP_DIR),
            max_items,
            max_bytes,
        }
    }

    /// Lists all sealed items currently in `drop/`, oldest first (tie-broken by ID).
    pub fn list(&self) -> Result<Vec<DropMeta>> {
        if !self.dir.exists() {
            return Ok(Vec::new());
        }
        let mut rows: Vec<(u128, DropMeta)> = Vec::new();
        for entry in fs::read_dir(&self.dir).ctx("read drop directory")? {
            let entry = entry.ctx("read drop entry")?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Ok(id) = BlobId::from_hex(&name) else {
                continue; // skip temporary files from atomic writes
            };
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            rows.push((mtime, DropMeta { id, size: meta.len() }));
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.id.cmp(&b.1.id)));
        Ok(rows.into_iter().map(|(_, m)| m).collect())
    }

    /// Reads one drop item's raw ciphertext bytes.
    pub fn read(&self, id: &BlobId) -> Result<Vec<u8>> {
        let path = self.dir.join(id.to_string());
        match fs::read(&path) {
            Ok(b) => Ok(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Error::NotFound),
            Err(e) => Err(Error::Io {
                context: "read drop item",
                source: e,
            }),
        }
    }

    /// Deletes the given item IDs (ignoring IDs already absent) and fsyncs the
    /// directory if anything was removed. Returns the number of files deleted.
    pub fn delete(&self, ids: &[BlobId]) -> Result<usize> {
        if ids.is_empty() || !self.dir.exists() {
            return Ok(0);
        }
        let mut deleted = 0usize;
        for id in ids {
            let path = self.dir.join(id.to_string());
            match fs::remove_file(&path) {
                Ok(()) => deleted += 1,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(Error::Io {
                        context: "delete drop item",
                        source: e,
                    });
                }
            }
        }
        if deleted > 0 {
            fsync_dir(&self.dir)?;
        }
        Ok(deleted)
    }

    /// Atomically writes `item` under a fresh random ID if the store is below
    /// its item and byte caps. Returns `Ok(None)` when the store is full so
    /// the caller can write or replace the single overflow item instead.
    pub fn write_item(&self, item: &Ciphertext) -> Result<Option<BlobId>> {
        let owner = VaultOwner::from_vault_dir(&self.vault_dir).ctx("stat vault directory")?;
        mkdir_private_owned(&self.dir, owner)?;
        let existing = self.list()?;
        let mut count = 0usize;
        let mut bytes = 0u64;
        for m in &existing {
            if m.id == OVERFLOW_ID {
                continue;
            }
            count += 1;
            bytes = bytes.saturating_add(m.size);
        }
        if count >= self.max_items || bytes.saturating_add(item.len() as u64) > self.max_bytes {
            return Ok(None);
        }
        let mut rng = os_rng();
        let mut id = BlobId::generate(&mut rng);
        while id == OVERFLOW_ID {
            id = BlobId::generate(&mut rng);
        }
        write_atomic_owned(&self.dir, &id.to_string(), item, owner)?;
        Ok(Some(id))
    }

    /// Atomically writes or replaces the single overflow item (`OVERFLOW_ID`).
    pub fn write_overflow(&self, item: &Ciphertext) -> Result<BlobId> {
        let owner = VaultOwner::from_vault_dir(&self.vault_dir).ctx("stat vault directory")?;
        mkdir_private_owned(&self.dir, owner)?;
        write_atomic_owned(&self.dir, &OVERFLOW_ID.to_string(), item, owner)?;
        Ok(OVERFLOW_ID)
    }

    /// Writes `item` if under cap; otherwise increments `*overflow_count` and
    /// atomically replaces the single overflow item produced by `make_overflow`.
    pub fn put_or_overflow(
        &self,
        item: &Ciphertext,
        overflow_count: &mut u64,
        make_overflow: impl FnOnce(u64) -> Result<Ciphertext>,
    ) -> Result<BlobId> {
        if let Some(id) = self.write_item(item)? {
            return Ok(id);
        }
        *overflow_count = overflow_count.saturating_add(1);
        let ov = make_overflow(*overflow_count)?;
        self.write_overflow(&ov)
    }
}

// ===========================================================================
// Locked background drop blobs (`drop/blobs/` & `drop/staging/`, FORMAT.md 16.5)
// ===========================================================================

/// Metadata of one resumable locked drop upload stored in `drop/staging/<id>.meta`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DropUploadMeta {
    /// Random upload ID.
    pub id: BlobId,
    /// Target blob ID in `drop/blobs/`.
    pub blob: BlobId,
    /// Owning `role = 3` uploader device ID.
    pub device_id: DeviceId,
    /// Declared total STREAM ciphertext file length.
    pub length: u64,
    /// Bytes durably written to `drop/staging/<id>.part`.
    pub received: u64,
    /// Last modification time, Unix milliseconds.
    pub touched_at: i64,
}

impl DropUploadMeta {
    fn encode(&self) -> [u8; DROP_META_LEN] {
        let mut out = [0u8; DROP_META_LEN];
        out[0..4].copy_from_slice(DROP_META_MAGIC);
        out[4] = DROP_META_VERSION;
        out[5..21].copy_from_slice(self.blob.as_bytes());
        out[21..37].copy_from_slice(self.device_id.as_bytes());
        out[37..45].copy_from_slice(&self.length.to_be_bytes());
        out[45..53].copy_from_slice(&self.received.to_be_bytes());
        out[53..61].copy_from_slice(&self.touched_at.to_be_bytes());
        out
    }

    fn decode(id: BlobId, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != DROP_META_LEN || &bytes[0..4] != DROP_META_MAGIC || bytes[4] != DROP_META_VERSION {
            return Err(Error::Corrupt("malformed drop upload metadata"));
        }
        let blob = BlobId::from_bytes(bytes[5..21].try_into().expect("16"));
        let device_id = DeviceId::from_bytes(bytes[21..37].try_into().expect("16"));
        let length = u64::from_be_bytes(bytes[37..45].try_into().expect("8"));
        let received = u64::from_be_bytes(bytes[45..53].try_into().expect("8"));
        let touched_at = i64::from_be_bytes(bytes[53..61].try_into().expect("8"));
        Ok(DropUploadMeta {
            id,
            blob,
            device_id,
            length,
            received,
            touched_at,
        })
    }
}

/// Manages `drop/blobs/` and `drop/staging/` for locked background uploads
/// (`FORMAT.md` 16.5). Works completely without SQLCipher or `K_server`.
#[derive(Debug, Clone)]
pub struct DropBlobStore {
    vault_dir: PathBuf,
    blobs_dir: PathBuf,
    staging_dir: PathBuf,
    quota_bytes: u64,
}

impl DropBlobStore {
    /// Opens the drop blob store under `<vault_dir>/drop/{blobs,staging}` with
    /// the given total byte quota (`DEFAULT_DROP_QUOTA` = 10 GiB).
    pub fn new(vault_dir: &Path, quota_bytes: u64) -> Self {
        let base = vault_dir.join(DROP_DIR);
        DropBlobStore {
            vault_dir: vault_dir.to_path_buf(),
            blobs_dir: base.join("blobs"),
            staging_dir: base.join("staging"),
            quota_bytes,
        }
    }

    fn owner(&self) -> Result<Option<VaultOwner>> {
        VaultOwner::from_vault_dir(&self.vault_dir).ctx("stat vault directory")
    }

    /// Configured quota in bytes.
    pub fn quota_bytes(&self) -> u64 {
        self.quota_bytes
    }

    /// Sharded path for a completed drop blob: `drop/blobs/<h[0..2]>/<h[2..4]>/<h>`.
    pub fn blob_path(&self, blob: &BlobId) -> PathBuf {
        let hex = blob.to_string();
        self.blobs_dir.join(&hex[0..2]).join(&hex[2..4]).join(&hex)
    }

    fn staging_part(&self, id: &BlobId) -> PathBuf {
        self.staging_dir.join(format!("{id}.part"))
    }

    fn staging_meta(&self, id: &BlobId) -> PathBuf {
        self.staging_dir.join(format!("{id}.meta"))
    }

    fn ensure_dirs(&self, owner: Option<VaultOwner>) -> Result<()> {
        if let Some(drop_dir) = self.blobs_dir.parent() {
            mkdir_private_owned(drop_dir, owner)?;
        }
        mkdir_private_owned(&self.blobs_dir, owner)?;
        mkdir_private_owned(&self.staging_dir, owner)?;
        Ok(())
    }

    /// Lists all completed blobs in `drop/blobs/` as `(blob_id, file_len)`.
    pub fn list_blobs(&self) -> Result<Vec<(BlobId, u64)>> {
        if !self.blobs_dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for l1 in fs::read_dir(&self.blobs_dir).ctx("read drop/blobs")? {
            let l1 = l1.ctx("read drop/blobs shard")?;
            if !l1.file_type().ctx("stat drop/blobs shard")?.is_dir() {
                continue;
            }
            for l2 in fs::read_dir(l1.path()).ctx("read drop/blobs subshard")? {
                let l2 = l2.ctx("read drop/blobs subshard entry")?;
                if !l2.file_type().ctx("stat drop/blobs subshard")?.is_dir() {
                    continue;
                }
                for entry in fs::read_dir(l2.path()).ctx("read drop/blobs leaf")? {
                    let entry = entry.ctx("read drop/blobs entry")?;
                    let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                        continue;
                    };
                    let Ok(id) = BlobId::from_hex(&name) else {
                        continue;
                    };
                    let Ok(meta) = entry.metadata() else {
                        continue;
                    };
                    if meta.is_file() {
                        out.push((id, meta.len()));
                    }
                }
            }
        }
        Ok(out)
    }

    /// Lists active staging uploads, removing any that have expired (>7 days).
    pub fn list_staging(&self) -> Result<Vec<DropUploadMeta>> {
        if !self.staging_dir.exists() {
            return Ok(Vec::new());
        }
        let cutoff = now_ms() - DROP_UPLOAD_EXPIRY_MS;
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.staging_dir).ctx("read drop/staging")? {
            let entry = entry.ctx("read drop/staging entry")?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(hex_id) = name.strip_suffix(".meta") else {
                continue;
            };
            let Ok(id) = BlobId::from_hex(hex_id) else {
                continue;
            };
            let Ok(raw) = fs::read(entry.path()) else {
                continue;
            };
            let Ok(meta) = DropUploadMeta::decode(id, &raw) else {
                let _ = fs::remove_file(entry.path());
                let _ = fs::remove_file(self.staging_part(&id));
                continue;
            };
            if meta.touched_at < cutoff {
                let _ = fs::remove_file(entry.path());
                let _ = fs::remove_file(self.staging_part(&id));
                continue;
            }
            out.push(meta);
        }
        Ok(out)
    }

    /// Total ciphertext bytes currently held in `drop/blobs/` plus declared
    /// lengths reserved by active `drop/staging/` uploads.
    pub fn usage_bytes(&self) -> Result<u64> {
        let mut total = 0u64;
        for (_, len) in self.list_blobs()? {
            total = total.saturating_add(len);
        }
        for up in self.list_staging()? {
            total = total.saturating_add(up.length);
        }
        Ok(total)
    }

    fn write_meta(&self, meta: &DropUploadMeta, owner: Option<VaultOwner>) -> Result<()> {
        if owner.is_some() {
            reject_symlink_or_non_dir(&self.staging_dir)?;
        }
        let name = format!("{}.meta", meta.id);
        write_public_atomic_owned(&self.staging_dir, &name, &meta.encode(), owner)
    }

    /// Declares a new resumable drop blob upload owned by `device_id`, enforcing
    /// STREAM length validity and `quota_bytes`.
    pub fn create_upload(&self, device_id: DeviceId, blob: BlobId, length: u64) -> Result<DropUploadMeta> {
        BlobLayout::from_file_len(length).map_err(|_| Error::Refused("length is not a valid blob length"))?;
        let owner = self.owner()?;
        self.ensure_dirs(owner)?;
        if self.blob_path(&blob).exists() {
            return Err(Error::Refused("drop blob already exists"));
        }
        let active = self.list_staging()?;
        if active.iter().any(|u| u.blob == blob) {
            return Err(Error::Refused("an upload of this drop blob exists"));
        }
        let used = self.usage_bytes()?;
        if used.saturating_add(length) > self.quota_bytes {
            return Err(Error::QuotaExceeded);
        }
        let id = BlobId::generate(&mut os_rng());
        let meta = DropUploadMeta {
            id,
            blob,
            device_id,
            length,
            received: 0,
            touched_at: now_ms(),
        };
        let part = self.staging_part(&id);
        let _ = create_private_owned(&part, owner).ctx("create drop upload part")?;
        self.write_meta(&meta, owner)?;
        Ok(meta)
    }

    /// Loads metadata for one in-progress drop upload.
    pub fn get_upload(&self, id: &BlobId) -> Result<DropUploadMeta> {
        let path = self.staging_meta(id);
        let raw = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => return Err(Error::NotFound),
            Err(e) => {
                return Err(Error::Io {
                    context: "read drop upload meta",
                    source: e,
                });
            }
        };
        DropUploadMeta::decode(*id, &raw)
    }

    /// Opens the staging file for appending at its durable length.
    pub fn open_writer(&self, id: &BlobId) -> Result<DropBlobWriter> {
        let owner = self.owner()?;
        if owner.is_some() {
            reject_symlink_or_non_dir(&self.staging_dir)?;
        }
        let meta = self.get_upload(id)?;
        let path = self.staging_part(id);
        let file = open_or_create_private(&path, true, true, owner).ctx("open drop upload part")?;
        let on_disk = file.metadata().ctx("stat drop upload part")?.len();
        let received = meta.received.min(on_disk);
        file.set_len(received).ctx("truncate drop upload part")?;
        Ok(DropBlobWriter {
            file,
            meta: DropUploadMeta { received, ..meta },
        })
    }

    /// Makes bytes written to `w` durable. When `received == length`, checks
    /// the 24-byte STREAM blob header against `meta.blob` and atomically moves
    /// the file into `drop/blobs/<h[0..2]>/<h[2..4]>/<h>`. Returns `true` when
    /// finalized.
    pub fn checkpoint_upload(&self, w: &mut DropBlobWriter) -> Result<bool> {
        let owner = self.owner()?;
        w.file.sync_data().ctx("fsync drop upload part")?;
        w.meta.touched_at = now_ms();
        if w.meta.received == w.meta.length {
            let mut header = [0u8; BLOB_HEADER_LEN];
            w.file
                .read_exact_at(&mut header, 0)
                .map_err(|_| Error::Refused("blob shorter than its header"))?;
            if check_blob_header(&header, &w.meta.blob).is_err() {
                return Err(Error::Refused("blob header does not match its ID"));
            }
            let dest = self.blob_path(&w.meta.blob);
            if owner.is_some() {
                reject_symlink_or_non_dir(&self.blobs_dir)?;
            }
            if let Some(parent) = dest.parent() {
                if let Some(grandparent) = parent.parent() {
                    mkdir_private_owned(grandparent, owner)?;
                }
                mkdir_private_owned(parent, owner)?;
                fs::rename(self.staging_part(&w.meta.id), &dest).ctx("commit drop blob")?;
                fsync_dir(parent)?;
            }
            let _ = fs::remove_file(self.staging_meta(&w.meta.id));
            let _ = fsync_dir(&self.staging_dir);
            return Ok(true);
        }
        self.write_meta(&w.meta, owner)?;
        Ok(false)
    }

    /// Cancels an in-progress drop upload owned by `device_id`.
    pub fn cancel_upload(&self, id: &BlobId, device_id: &DeviceId) -> Result<()> {
        let meta = self.get_upload(id)?;
        if meta.device_id != *device_id {
            return Err(Error::NotFound);
        }
        let _ = fs::remove_file(self.staging_meta(id));
        let _ = fs::remove_file(self.staging_part(id));
        let _ = fsync_dir(&self.staging_dir);
        Ok(())
    }

    /// Reads the 24-byte STREAM blob header and file length of a completed drop
    /// blob so an unlocking client can verify blob ID & exact Padmé length
    /// before adopting (`FORMAT.md` 16.5).
    pub fn blob_head(&self, blob: &BlobId) -> Result<([u8; BLOB_HEADER_LEN], u64)> {
        let path = self.blob_path(blob);
        let file = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Err(Error::NotFound),
            Err(e) => {
                return Err(Error::Io {
                    context: "open drop blob",
                    source: e,
                });
            }
        };
        let len = file.metadata().ctx("stat drop blob")?.len();
        let mut header = [0u8; BLOB_HEADER_LEN];
        file.read_exact_at(&mut header, 0)
            .map_err(|_| Error::Refused("drop blob shorter than its header"))?;
        Ok((header, len))
    }

    /// Deletes one drop blob from `drop/blobs/` if present (used when rejecting
    /// bad/forged/revoked kind-2 items).
    pub fn delete_blob(&self, blob: &BlobId) -> Result<bool> {
        let path = self.blob_path(blob);
        match fs::remove_file(&path) {
            Ok(()) => {
                if let Some(p) = path.parent() {
                    let _ = fsync_dir(p);
                }
                Ok(true)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(Error::Io {
                context: "delete drop blob",
                source: e,
            }),
        }
    }

    /// Deletes a list of drop blobs, returning how many were removed.
    pub fn delete_blobs(&self, blobs: &[BlobId]) -> Result<usize> {
        let mut n = 0usize;
        for b in blobs {
            if self.delete_blob(b)? {
                n += 1;
            }
        }
        Ok(n)
    }
}

/// Appends raw STREAM ciphertext chunks to a locked drop upload staging file.
pub struct DropBlobWriter {
    file: File,
    meta: DropUploadMeta,
}

impl DropBlobWriter {
    /// Current upload metadata (with updated `received`).
    pub fn meta(&self) -> &DropUploadMeta {
        &self.meta
    }

    /// Appends the next sealed bytes, checking they fit the declared length.
    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        if self.meta.received + data.len() as u64 > self.meta.length {
            return Err(Error::Refused("more data than the declared length"));
        }
        self.file.write_all(data).ctx("write drop upload part")?;
        self.meta.received += data.len() as u64;
        Ok(())
    }
}
