//! Local-only RAM FUSE filesystem for Kerosene.
//!
//! Mounts a Kerosene vault at a local directory (`Files/` and `Photos/`) so
//! desktop applications can browse, stream, and edit encrypted files directly
//! from RAM without ever downloading plaintext copies to disk.
//!
//! Security properties:
//! - Mounted strictly for the invoking user (`0700` dirs, `0600` files, no
//!   `allow_other`, `nosuid`, `nodev`).
//! - Uses `FOPEN_DIRECT_IO` by default so the Linux kernel page cache does not
//!   retain decrypted file contents.
//! - STREAM chunks decrypt into locked, wipe-on-drop memory (`SecretBuf`).
//! - Open write buffers live strictly in RAM (capped at [`MAX_WRITE_BYTES`])
//!   and are explicitly zeroized on `release` / `Drop`.
//! - Deleting via `unlink`/`rmdir` moves items to Kerosene Trash (recoverable).

#![warn(missing_docs)]

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fuser::consts::FOPEN_DIRECT_IO;
use fuser::{
    BackgroundSession, FileAttr, FileType, Filesystem, MountOption, ReplyAttr, ReplyCreate, ReplyData,
    ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request, TimeOrNow,
};
use kerosene_client::{NewFile, OnConflict, Tree, os_rng};
use kerosene_crypto::secret::SecretBuf;
use kerosene_crypto::{CHUNK_SIZE, NodeId, NodeKind};
use kerosene_vault::{BlobReader, BlobWriter, Vault};
use zeroize::Zeroize;

/// Maximum single-file write buffer held in RAM (256 MiB). Larger bulk imports
/// should use `kerosene import` so nothing risks exhausting desktop memory.
pub const MAX_WRITE_BYTES: usize = 256 * 1024 * 1024;

const INO_ROOT: u64 = 1;
const INO_FILES: u64 = 2;
const INO_PHOTOS: u64 = 3;
const FIRST_DYNAMIC_INO: u64 = 4;

const TTL: Duration = Duration::from_secs(1);
const REFRESH_INTERVAL: Duration = Duration::from_secs(3);

/// Options controlling the mounted FUSE filesystem.
#[derive(Debug, Clone)]
pub struct MountOptions {
    /// Mount strictly read-only (`EROFS` on any write/rename/delete).
    pub read_only: bool,
    /// Disable Linux kernel page-cache retention of decrypted file contents
    /// via `FOPEN_DIRECT_IO` (default: `true`).
    pub direct_io: bool,
    /// Automatically unmount and wipe keys after this much inactivity.
    /// `None` disables the idle timeout.
    pub idle_lock: Option<Duration>,
    /// Filesystem label shown in `mount` output.
    pub fs_name: String,
}

impl Default for MountOptions {
    fn default() -> Self {
        MountOptions {
            read_only: false,
            direct_io: true,
            idle_lock: Some(Duration::from_secs(15 * 60)),
            fs_name: "kerosene".to_owned(),
        }
    }
}

/// Result error mapped cleanly to POSIX errno codes.
#[derive(Debug)]
pub struct FsError {
    /// POSIX errno (e.g. `libc::ENOENT`, `libc::EEXIST`).
    pub errno: i32,
    /// Non-secret diagnostic detail.
    pub message: String,
}

impl FsError {
    /// Creates an error with a specific errno.
    pub fn new(errno: i32, message: impl Into<String>) -> Self {
        FsError {
            errno,
            message: message.into(),
        }
    }

    /// Maps a `kerosene_client::Error` to an appropriate POSIX errno.
    pub fn from_client(e: kerosene_client::Error) -> Self {
        let errno = match e {
            kerosene_client::Error::NotFound => libc::ENOENT,
            kerosene_client::Error::InvalidName(_) => libc::EINVAL,
            kerosene_client::Error::WrongKind => libc::ENOTDIR,
            kerosene_client::Error::NotMedia => libc::EACCES,
            kerosene_client::Error::Refused(msg) => {
                if msg.contains("already exists") {
                    libc::EEXIST
                } else {
                    libc::EPERM
                }
            }
            kerosene_client::Error::Crypto(_)
            | kerosene_client::Error::Tampered(_)
            | kerosene_client::Error::Corrupt(_) => libc::EIO,
            _ => libc::EIO,
        };
        FsError::new(errno, e.to_string())
    }
}

/// Backend operations implemented by both local vaults ([`LocalBackend`]) and
/// remote HTTPS clients (`kerosene::remote::Remote`).
pub trait VaultBackend: Send {
    /// The verified client-side folder tree.
    fn tree(&self) -> &Tree;
    /// Pulls any changes made by other clients (no-op for exclusive local vaults).
    fn refresh(&mut self) -> Result<(), FsError>;
    /// Decrypts `[offset, offset + len)` of file `id` into RAM.
    fn read_range(&mut self, id: &NodeId, offset: u64, len: usize) -> Result<Vec<u8>, FsError>;
    /// Creates a new folder under `parent`.
    fn mkdir(&mut self, parent: &NodeId, name: &str) -> Result<NodeId, FsError>;
    /// Renames and/or moves `id` to `(new_parent, new_name)`.
    fn rename(&mut self, id: &NodeId, new_parent: &NodeId, new_name: &str) -> Result<(), FsError>;
    /// Moves `id` (and any children) into Kerosene Trash.
    fn trash(&mut self, id: &NodeId) -> Result<(), FsError>;
    /// Creates a new encrypted padded file in `parent` with `data`.
    fn create_file(
        &mut self,
        parent: &NodeId,
        name: &str,
        data: &[u8],
        modified_ms: i64,
    ) -> Result<NodeId, FsError>;
    /// Replaces an existing file's encrypted blob with `data`.
    fn replace_file(&mut self, id: &NodeId, data: &[u8], modified_ms: i64) -> Result<(), FsError>;
}

// ---------------------------------------------------------------------------
// LocalBackend: direct exclusive kerosene-vault::Vault

struct CachedLocalReader {
    node_id: NodeId,
    blob_id: kerosene_crypto::BlobId,
    reader: BlobReader,
    chunk: SecretBuf,
    cached_chunk: Option<(u64, Vec<u8>)>,
}

impl Drop for CachedLocalReader {
    fn drop(&mut self) {
        if let Some((_, mut b)) = self.cached_chunk.take() {
            b.zeroize();
        }
    }
}

/// Local vault backend directly over [`kerosene_vault::Vault`].
pub struct LocalBackend {
    vault: Vault,
    readers: Vec<CachedLocalReader>,
}

impl LocalBackend {
    /// Wraps an already-unlocked local [`Vault`].
    pub fn new(vault: Vault) -> Self {
        LocalBackend {
            vault,
            readers: Vec::new(),
        }
    }

    fn evict_reader(&mut self, id: &NodeId) {
        self.readers.retain(|r| r.node_id != *id);
    }
}

impl VaultBackend for LocalBackend {
    fn tree(&self) -> &Tree {
        self.vault.tree()
    }

    fn refresh(&mut self) -> Result<(), FsError> {
        Ok(())
    }

    fn read_range(&mut self, id: &NodeId, offset: u64, len: usize) -> Result<Vec<u8>, FsError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let entry = self
            .vault
            .tree()
            .get(id)
            .ok_or_else(|| FsError::new(libc::ENOENT, "not found"))?;
        let blob = entry
            .blob
            .as_ref()
            .ok_or_else(|| FsError::new(libc::EISDIR, "is a directory"))?
            .clone();
        let exact_size = entry.record.size.unwrap_or(0);
        if offset >= exact_size {
            return Ok(Vec::new());
        }

        // Reuse cached reader if matching node and blob ID.
        let pos = self
            .readers
            .iter()
            .position(|r| r.node_id == *id && r.blob_id == blob.id);
        let mut cached = if let Some(i) = pos {
            self.readers.remove(i)
        } else {
            let reader = BlobReader::open(
                self.vault.store().blobs(),
                self.vault.keys(),
                &blob.id,
                &blob.key,
                exact_size,
            )
            .map_err(|e| FsError::new(libc::EIO, e.to_string()))?;
            let chunk = SecretBuf::new(CHUNK_SIZE).map_err(|e| FsError::new(libc::ENOMEM, e.to_string()))?;
            CachedLocalReader {
                node_id: *id,
                blob_id: blob.id,
                reader,
                chunk,
                cached_chunk: None,
            }
        };

        let want = (len as u64).min(exact_size - offset) as usize;
        let mut out = Vec::with_capacity(want);
        let mut cur = offset;
        let end = offset + want as u64;
        while cur < end {
            let idx = cached.reader.layout().chunk_for_offset(cur);
            let need_load = cached.cached_chunk.as_ref().is_none_or(|(ci, _)| *ci != idx);
            if need_load {
                if let Some((_, mut old)) = cached.cached_chunk.take() {
                    old.zeroize();
                }
                cached
                    .reader
                    .read_chunk(idx, &mut cached.chunk)
                    .map_err(|e| FsError::new(libc::EIO, e.to_string()))?;
                let bytes = cached.chunk.as_slice().to_vec();
                cached.chunk.clear();
                cached.cached_chunk = Some((idx, bytes));
            }
            let (_, bytes) = cached.cached_chunk.as_ref().expect("just loaded");
            let chunk_base = idx * CHUNK_SIZE as u64;
            let from = (cur - chunk_base) as usize;
            if from >= bytes.len() {
                break;
            }
            let take = (bytes.len() - from).min((end - cur) as usize);
            out.extend_from_slice(&bytes[from..from + take]);
            cur += take as u64;
        }

        if self.readers.len() >= 8 {
            self.readers.remove(0);
        }
        self.readers.push(cached);
        Ok(out)
    }

    fn mkdir(&mut self, parent: &NodeId, name: &str) -> Result<NodeId, FsError> {
        let mut created = None;
        self.vault
            .change(|e| {
                created = Some(e.mkdir(parent, name)?);
                Ok::<(), kerosene_client::Error>(())
            })
            .map_err(map_vault_err)?;
        Ok(created.expect("created"))
    }

    fn rename(&mut self, id: &NodeId, new_parent: &NodeId, new_name: &str) -> Result<(), FsError> {
        let current_parent = self
            .vault
            .tree()
            .get(id)
            .and_then(|e| e.record.parent)
            .ok_or_else(|| FsError::new(libc::ENOENT, "not found"))?;
        self.vault
            .change(|e| {
                if current_parent != *new_parent {
                    e.move_to(&[*id], new_parent)?;
                }
                e.rename(id, new_name)?;
                Ok::<(), kerosene_client::Error>(())
            })
            .map_err(map_vault_err)
    }

    fn trash(&mut self, id: &NodeId) -> Result<(), FsError> {
        self.evict_reader(id);
        self.vault.change(|e| e.trash(&[*id])).map_err(map_vault_err)
    }

    fn create_file(
        &mut self,
        parent: &NodeId,
        name: &str,
        data: &[u8],
        modified_ms: i64,
    ) -> Result<NodeId, FsError> {
        let mut rng = os_rng();
        let mut writer = BlobWriter::new(self.vault.store().blobs(), &mut rng, data.len() as u64)
            .map_err(map_vault_err)?;
        if !data.is_empty() {
            writer.write(data).map_err(map_vault_err)?;
        }
        let staged = writer
            .finish(self.vault.keys(), &mut rng)
            .map_err(map_vault_err)?;
        let mut created = None;
        self.vault
            .change(|e| {
                let (id, _) = e.add_file(
                    parent,
                    name,
                    NewFile {
                        size: staged.size,
                        modified_ms,
                        blob: staged.id,
                        key: staged.wrapped_key.clone(),
                        padded: true,
                    },
                    OnConflict::Fail,
                )?;
                created = Some(id);
                Ok::<(), kerosene_client::Error>(())
            })
            .map_err(map_vault_err)?;
        Ok(created.expect("created"))
    }

    fn replace_file(&mut self, id: &NodeId, data: &[u8], modified_ms: i64) -> Result<(), FsError> {
        self.evict_reader(id);
        let mut rng = os_rng();
        let mut writer = BlobWriter::new(self.vault.store().blobs(), &mut rng, data.len() as u64)
            .map_err(map_vault_err)?;
        if !data.is_empty() {
            writer.write(data).map_err(map_vault_err)?;
        }
        let staged = writer
            .finish(self.vault.keys(), &mut rng)
            .map_err(map_vault_err)?;
        self.vault
            .change(|e| {
                e.replace_file_content(
                    id,
                    NewFile {
                        size: staged.size,
                        modified_ms,
                        blob: staged.id,
                        key: staged.wrapped_key.clone(),
                        padded: true,
                    },
                )
            })
            .map_err(map_vault_err)
    }
}

fn map_vault_err(e: kerosene_vault::Error) -> FsError {
    match e {
        kerosene_vault::Error::NotFound => FsError::new(libc::ENOENT, "not found"),
        kerosene_vault::Error::InvalidName(msg) => FsError::new(libc::EINVAL, msg),
        kerosene_vault::Error::WrongKind => FsError::new(libc::ENOTDIR, "wrong kind"),
        kerosene_vault::Error::NotMedia => FsError::new(libc::EACCES, "not a photo or video"),
        kerosene_vault::Error::Refused(msg) => {
            if msg.contains("already exists") {
                FsError::new(libc::EEXIST, msg)
            } else {
                FsError::new(libc::EPERM, msg)
            }
        }
        other => FsError::new(libc::EIO, other.to_string()),
    }
}

// ---------------------------------------------------------------------------
// FUSE filesystem state & implementation

struct WriteHandle {
    node_id: NodeId,
    buf: Vec<u8>,
    dirty: bool,
    modified_ms: i64,
}

impl Drop for WriteHandle {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

/// FUSE filesystem backed by any [`VaultBackend`].
pub struct KeroseneFs<B: VaultBackend> {
    backend: B,
    opts: MountOptions,
    uid: u32,
    gid: u32,
    next_ino: u64,
    ino_to_node: HashMap<u64, NodeId>,
    node_to_ino: HashMap<NodeId, u64>,
    next_fh: u64,
    read_handles: HashMap<u64, NodeId>,
    write_handles: HashMap<u64, WriteHandle>,
    last_refresh: Instant,
    last_activity: Arc<AtomicU64>,
}

impl<B: VaultBackend> KeroseneFs<B> {
    /// Creates a new [`KeroseneFs`] with an activity timestamp shared with the
    /// idle-lock monitor.
    pub fn new(backend: B, opts: MountOptions, last_activity: Arc<AtomicU64>) -> Self {
        // SAFETY: getuid/getgid are always safe POSIX syscalls.
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let mut fs = KeroseneFs {
            backend,
            opts,
            uid,
            gid,
            next_ino: FIRST_DYNAMIC_INO,
            ino_to_node: HashMap::new(),
            node_to_ino: HashMap::new(),
            next_fh: 1,
            read_handles: HashMap::new(),
            write_handles: HashMap::new(),
            last_refresh: Instant::now(),
            last_activity,
        };
        let files = fs.backend.tree().files_root();
        let photos = fs.backend.tree().photos_root();
        fs.ino_to_node.insert(INO_FILES, files);
        fs.node_to_ino.insert(files, INO_FILES);
        fs.ino_to_node.insert(INO_PHOTOS, photos);
        fs.node_to_ino.insert(photos, INO_PHOTOS);
        fs
    }

    fn touch(&self) {
        self.last_activity.store(now_secs(), Ordering::Relaxed);
    }

    fn maybe_refresh(&mut self) {
        if self.last_refresh.elapsed() >= REFRESH_INTERVAL {
            let _ = self.backend.refresh();
            self.last_refresh = Instant::now();
        }
    }

    fn ino_for(&mut self, id: NodeId) -> u64 {
        if let Some(&ino) = self.node_to_ino.get(&id) {
            return ino;
        }
        let ino = self.next_ino;
        self.next_ino += 1;
        self.ino_to_node.insert(ino, id);
        self.node_to_ino.insert(id, ino);
        ino
    }

    fn root_attr(&self) -> FileAttr {
        FileAttr {
            ino: INO_ROOT,
            size: 0,
            blocks: 0,
            atime: UNIX_EPOCH,
            mtime: UNIX_EPOCH,
            ctime: UNIX_EPOCH,
            crtime: UNIX_EPOCH,
            kind: FileType::Directory,
            perm: 0o500,
            nlink: 4,
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    fn node_attr(&self, ino: u64, id: &NodeId) -> Option<FileAttr> {
        let entry = self.backend.tree().get(id)?;
        if !entry.is_live() {
            return None;
        }
        let is_dir = entry.record.kind == NodeKind::Folder;
        let open_write_size = self
            .write_handles
            .values()
            .find(|h| h.node_id == *id)
            .map(|h| (h.buf.len() as u64, h.modified_ms));
        let (size, mod_ms) = match open_write_size {
            Some((sz, m)) => (sz, m),
            None => (entry.record.size.unwrap_or(0), entry.record.modified),
        };
        let mtime = ms_to_system_time(mod_ms);
        let crtime = ms_to_system_time(entry.record.created);
        let perm = if is_dir {
            if self.opts.read_only { 0o500 } else { 0o700 }
        } else if self.opts.read_only {
            0o400
        } else {
            0o600
        };
        Some(FileAttr {
            ino,
            size,
            blocks: size.div_ceil(512),
            atime: mtime,
            mtime,
            ctime: mtime,
            crtime,
            kind: if is_dir {
                FileType::Directory
            } else {
                FileType::RegularFile
            },
            perm,
            nlink: if is_dir { 2 } else { 1 },
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: CHUNK_SIZE as u32,
            flags: 0,
        })
    }

    fn flush_write_handle(&mut self, fh: u64) -> Result<(), FsError> {
        let (node_id, modified_ms, data_opt) = match self.write_handles.get(&fh) {
            Some(h) if h.dirty => (h.node_id, h.modified_ms, Some(h.buf.clone())),
            _ => return Ok(()),
        };
        if let Some(mut data) = data_opt {
            let res = self.backend.replace_file(&node_id, &data, modified_ms);
            data.zeroize();
            res?;
            if let Some(h) = self.write_handles.get_mut(&fh) {
                h.dirty = false;
            }
        }
        Ok(())
    }

    fn alloc_fh(&mut self) -> u64 {
        let fh = self.next_fh;
        self.next_fh += 1;
        fh
    }
}

impl<B: VaultBackend> Filesystem for KeroseneFs<B> {
    fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        self.touch();
        self.maybe_refresh();
        let Some(name_str) = name.to_str() else {
            reply.error(libc::ENOENT);
            return;
        };
        if parent == INO_ROOT {
            match name_str {
                "Files" => {
                    let id = self.backend.tree().files_root();
                    if let Some(attr) = self.node_attr(INO_FILES, &id) {
                        reply.entry(&TTL, &attr, 0);
                        return;
                    }
                }
                "Photos" => {
                    let id = self.backend.tree().photos_root();
                    if let Some(attr) = self.node_attr(INO_PHOTOS, &id) {
                        reply.entry(&TTL, &attr, 0);
                        return;
                    }
                }
                _ => {}
            }
            reply.error(libc::ENOENT);
            return;
        }
        let Some(&parent_id) = self.ino_to_node.get(&parent) else {
            reply.error(libc::ENOENT);
            return;
        };
        let Some(child_id) = self.backend.tree().find_child(&parent_id, name_str) else {
            reply.error(libc::ENOENT);
            return;
        };
        let ino = self.ino_for(child_id);
        match self.node_attr(ino, &child_id) {
            Some(attr) => reply.entry(&TTL, &attr, 0),
            None => reply.error(libc::ENOENT),
        }
    }

    fn getattr(&mut self, _req: &Request<'_>, ino: u64, _fh: Option<u64>, reply: ReplyAttr) {
        self.touch();
        if ino == INO_ROOT {
            reply.attr(&TTL, &self.root_attr());
            return;
        }
        let Some(&id) = self.ino_to_node.get(&ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        match self.node_attr(ino, &id) {
            Some(attr) => reply.attr(&TTL, &attr),
            None => reply.error(libc::ENOENT),
        }
    }

    fn readdir(&mut self, _req: &Request<'_>, ino: u64, _fh: u64, offset: i64, mut reply: ReplyDirectory) {
        self.touch();
        self.maybe_refresh();
        let mut entries: Vec<(u64, FileType, String)> = Vec::new();
        if ino == INO_ROOT {
            entries.push((INO_ROOT, FileType::Directory, ".".to_owned()));
            entries.push((INO_ROOT, FileType::Directory, "..".to_owned()));
            entries.push((INO_FILES, FileType::Directory, "Files".to_owned()));
            entries.push((INO_PHOTOS, FileType::Directory, "Photos".to_owned()));
        } else {
            let Some(&dir_id) = self.ino_to_node.get(&ino) else {
                reply.error(libc::ENOENT);
                return;
            };
            let parent_ino = self
                .backend
                .tree()
                .get(&dir_id)
                .and_then(|e| e.record.parent)
                .and_then(|p| self.node_to_ino.get(&p).copied())
                .unwrap_or(INO_ROOT);
            entries.push((ino, FileType::Directory, ".".to_owned()));
            entries.push((parent_ino, FileType::Directory, "..".to_owned()));
            let children: Vec<(NodeId, bool, String)> = self
                .backend
                .tree()
                .children(&dir_id)
                .into_iter()
                .map(|(cid, e)| (cid, e.is_folder(), e.name().to_owned()))
                .collect();
            for (cid, is_folder, name) in children {
                let cino = self.ino_for(cid);
                let kind = if is_folder {
                    FileType::Directory
                } else {
                    FileType::RegularFile
                };
                entries.push((cino, kind, name));
            }
        }
        for (idx, (e_ino, kind, name)) in entries.into_iter().enumerate().skip(offset.max(0) as usize) {
            if reply.add(e_ino, (idx + 1) as i64, kind, name) {
                break;
            }
        }
        reply.ok();
    }

    fn open(&mut self, _req: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        self.touch();
        let Some(&id) = self.ino_to_node.get(&ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        let Some(entry) = self.backend.tree().get(&id) else {
            reply.error(libc::ENOENT);
            return;
        };
        if !entry.is_live() {
            reply.error(libc::ENOENT);
            return;
        }
        if entry.is_folder() {
            reply.error(libc::EISDIR);
            return;
        }
        let accmode = flags & libc::O_ACCMODE;
        let wants_write =
            accmode == libc::O_WRONLY || accmode == libc::O_RDWR || (flags & libc::O_TRUNC) != 0;
        let open_flags = if self.opts.direct_io { FOPEN_DIRECT_IO } else { 0 };

        if wants_write {
            if self.opts.read_only {
                reply.error(libc::EROFS);
                return;
            }
            let size = entry.record.size.unwrap_or(0);
            let truncate = (flags & libc::O_TRUNC) != 0;
            let buf = if truncate || size == 0 {
                Vec::new()
            } else {
                if size as usize > MAX_WRITE_BYTES {
                    reply.error(libc::EFBIG);
                    return;
                }
                match self.backend.read_range(&id, 0, size as usize) {
                    Ok(b) => b,
                    Err(e) => {
                        reply.error(e.errno);
                        return;
                    }
                }
            };
            let fh = self.alloc_fh();
            self.write_handles.insert(
                fh,
                WriteHandle {
                    node_id: id,
                    buf,
                    dirty: truncate,
                    modified_ms: now_ms(),
                },
            );
            reply.opened(fh, open_flags);
        } else {
            let fh = self.alloc_fh();
            self.read_handles.insert(fh, id);
            reply.opened(fh, open_flags);
        }
    }

    fn read(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        self.touch();
        if offset < 0 {
            reply.error(libc::EINVAL);
            return;
        }
        if let Some(wh) = self.write_handles.get(&fh) {
            let start = (offset as usize).min(wh.buf.len());
            let end = start.saturating_add(size as usize).min(wh.buf.len());
            reply.data(&wh.buf[start..end]);
            return;
        }
        let id = match self.read_handles.get(&fh).or_else(|| self.ino_to_node.get(&ino)) {
            Some(&id) => id,
            None => {
                reply.error(libc::ENOENT);
                return;
            }
        };
        match self.backend.read_range(&id, offset as u64, size as usize) {
            Ok(mut bytes) => {
                reply.data(&bytes);
                bytes.zeroize();
            }
            Err(e) => reply.error(e.errno),
        }
    }

    fn create(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        _flags: i32,
        reply: ReplyCreate,
    ) {
        self.touch();
        if self.opts.read_only {
            reply.error(libc::EROFS);
            return;
        }
        if parent == INO_ROOT {
            reply.error(libc::EACCES);
            return;
        }
        let Some(name_str) = name.to_str() else {
            reply.error(libc::EINVAL);
            return;
        };
        let Some(&parent_id) = self.ino_to_node.get(&parent) else {
            reply.error(libc::ENOENT);
            return;
        };
        let now = now_ms();
        let id = match self.backend.create_file(&parent_id, name_str, &[], now) {
            Ok(id) => id,
            Err(e) => {
                reply.error(e.errno);
                return;
            }
        };
        let ino = self.ino_for(id);
        let fh = self.alloc_fh();
        self.write_handles.insert(
            fh,
            WriteHandle {
                node_id: id,
                buf: Vec::new(),
                dirty: false,
                modified_ms: now,
            },
        );
        let open_flags = if self.opts.direct_io { FOPEN_DIRECT_IO } else { 0 };
        match self.node_attr(ino, &id) {
            Some(attr) => reply.created(&TTL, &attr, 0, fh, open_flags),
            None => reply.error(libc::EIO),
        }
    }

    fn write(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        offset: i64,
        data: &[u8],
        _write_flags: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        self.touch();
        if self.opts.read_only {
            reply.error(libc::EROFS);
            return;
        }
        if offset < 0 {
            reply.error(libc::EINVAL);
            return;
        }
        let Some(wh) = self.write_handles.get_mut(&fh) else {
            reply.error(libc::EBADF);
            return;
        };
        let end = match (offset as usize).checked_add(data.len()) {
            Some(e) if e <= MAX_WRITE_BYTES => e,
            _ => {
                reply.error(libc::EFBIG);
                return;
            }
        };
        if end > wh.buf.len() {
            wh.buf.resize(end, 0);
        }
        wh.buf[offset as usize..end].copy_from_slice(data);
        wh.dirty = true;
        wh.modified_ms = now_ms();
        reply.written(data.len() as u32);
    }

    fn setattr(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _mode: Option<u32>,
        _uid: Option<u32>,
        _gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<TimeOrNow>,
        _mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        fh: Option<u64>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        self.touch();
        if ino == INO_ROOT {
            reply.attr(&TTL, &self.root_attr());
            return;
        }
        let Some(&id) = self.ino_to_node.get(&ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        if let Some(new_size) = size {
            if self.opts.read_only {
                reply.error(libc::EROFS);
                return;
            }
            if new_size as usize > MAX_WRITE_BYTES {
                reply.error(libc::EFBIG);
                return;
            }
            let target_fh = fh.filter(|h| self.write_handles.contains_key(h)).or_else(|| {
                self.write_handles
                    .iter()
                    .find(|(_, h)| h.node_id == id)
                    .map(|(&h, _)| h)
            });
            if let Some(h) = target_fh {
                let wh = self.write_handles.get_mut(&h).expect("handle exists");
                let old_len = wh.buf.len();
                let new_len = new_size as usize;
                if new_len < old_len {
                    wh.buf[new_len..].zeroize();
                }
                wh.buf.resize(new_len, 0);
                wh.dirty = true;
                wh.modified_ms = now_ms();
            } else {
                // Direct truncate(2) without an open write handle.
                let mut bytes = if new_size == 0 {
                    Vec::new()
                } else {
                    match self.backend.read_range(&id, 0, new_size as usize) {
                        Ok(mut b) => {
                            b.resize(new_size as usize, 0);
                            b
                        }
                        Err(e) => {
                            reply.error(e.errno);
                            return;
                        }
                    }
                };
                let res = self.backend.replace_file(&id, &bytes, now_ms());
                bytes.zeroize();
                if let Err(e) = res {
                    reply.error(e.errno);
                    return;
                }
            }
        }
        match self.node_attr(ino, &id) {
            Some(attr) => reply.attr(&TTL, &attr),
            None => reply.error(libc::ENOENT),
        }
    }

    fn flush(&mut self, _req: &Request<'_>, _ino: u64, fh: u64, _lock_owner: u64, reply: ReplyEmpty) {
        self.touch();
        match self.flush_write_handle(fh) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e.errno),
        }
    }

    fn release(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        _flags: i32,
        _lock_owner: Option<u64>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        self.touch();
        self.read_handles.remove(&fh);
        let res = self.flush_write_handle(fh);
        self.write_handles.remove(&fh); // Drop zeroizes buffer
        match res {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e.errno),
        }
    }

    fn mkdir(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        reply: ReplyEntry,
    ) {
        self.touch();
        if self.opts.read_only {
            reply.error(libc::EROFS);
            return;
        }
        if parent == INO_ROOT {
            reply.error(libc::EACCES);
            return;
        }
        let Some(name_str) = name.to_str() else {
            reply.error(libc::EINVAL);
            return;
        };
        let Some(&parent_id) = self.ino_to_node.get(&parent) else {
            reply.error(libc::ENOENT);
            return;
        };
        match self.backend.mkdir(&parent_id, name_str) {
            Ok(id) => {
                let ino = self.ino_for(id);
                match self.node_attr(ino, &id) {
                    Some(attr) => reply.entry(&TTL, &attr, 0),
                    None => reply.error(libc::EIO),
                }
            }
            Err(e) => reply.error(e.errno),
        }
    }

    fn unlink(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        self.touch();
        if self.opts.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let Some(name_str) = name.to_str() else {
            reply.error(libc::EINVAL);
            return;
        };
        let Some(&parent_id) = self.ino_to_node.get(&parent) else {
            reply.error(libc::ENOENT);
            return;
        };
        let Some(id) = self.backend.tree().find_child(&parent_id, name_str) else {
            reply.error(libc::ENOENT);
            return;
        };
        if self.backend.tree().get(&id).is_some_and(|e| e.is_folder()) {
            reply.error(libc::EISDIR);
            return;
        }
        match self.backend.trash(&id) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e.errno),
        }
    }

    fn rmdir(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        self.touch();
        if self.opts.read_only {
            reply.error(libc::EROFS);
            return;
        }
        if parent == INO_ROOT {
            reply.error(libc::EACCES);
            return;
        }
        let Some(name_str) = name.to_str() else {
            reply.error(libc::EINVAL);
            return;
        };
        let Some(&parent_id) = self.ino_to_node.get(&parent) else {
            reply.error(libc::ENOENT);
            return;
        };
        let Some(id) = self.backend.tree().find_child(&parent_id, name_str) else {
            reply.error(libc::ENOENT);
            return;
        };
        if !self.backend.tree().get(&id).is_some_and(|e| e.is_folder()) {
            reply.error(libc::ENOTDIR);
            return;
        }
        if !self.backend.tree().children(&id).is_empty() {
            reply.error(libc::ENOTEMPTY);
            return;
        }
        match self.backend.trash(&id) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e.errno),
        }
    }

    fn rename(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
        _flags: u32,
        reply: ReplyEmpty,
    ) {
        self.touch();
        if self.opts.read_only {
            reply.error(libc::EROFS);
            return;
        }
        if parent == INO_ROOT || newparent == INO_ROOT {
            reply.error(libc::EACCES);
            return;
        }
        let (Some(old_name), Some(new_name)) = (name.to_str(), newname.to_str()) else {
            reply.error(libc::EINVAL);
            return;
        };
        let (Some(&old_parent_id), Some(&new_parent_id)) =
            (self.ino_to_node.get(&parent), self.ino_to_node.get(&newparent))
        else {
            reply.error(libc::ENOENT);
            return;
        };
        let Some(id) = self.backend.tree().find_child(&old_parent_id, old_name) else {
            reply.error(libc::ENOENT);
            return;
        };
        // POSIX rename atomically replaces an existing target file: trash the
        // target first if it exists and is a file (common in vim/LibreOffice saves).
        if let Some(existing) = self.backend.tree().find_child(&new_parent_id, new_name)
            && existing != id
        {
            if self.backend.tree().get(&existing).is_some_and(|e| e.is_folder()) {
                reply.error(libc::EISDIR);
                return;
            }
            if let Err(e) = self.backend.trash(&existing) {
                reply.error(e.errno);
                return;
            }
        }
        match self.backend.rename(&id, &new_parent_id, new_name) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e.errno),
        }
    }

    fn statfs(&mut self, _req: &Request<'_>, _ino: u64, reply: ReplyStatfs) {
        self.touch();
        let files = self.backend.tree().len() as u64;
        // Report generous virtual capacity; actual quota is host disk.
        let bsize = 4096u32;
        let blocks = 1024 * 1024 * 1024 / 4; // 1 TiB nominal
        reply.statfs(
            blocks,
            blocks / 2,
            blocks / 2,
            files,
            1_000_000,
            bsize,
            255,
            bsize,
        );
    }
}

/// Mounts `backend` at `mountpoint` in the background, returning the session
/// handle and shared activity tracker. Dropping the returned [`BackgroundSession`]
/// cleanly unmounts the filesystem and wipes all keys/buffers in memory.
pub fn spawn_mount<B: VaultBackend + 'static>(
    backend: B,
    mountpoint: &Path,
    opts: MountOptions,
) -> std::io::Result<(BackgroundSession, Arc<AtomicU64>)> {
    let last_activity = Arc::new(AtomicU64::new(now_secs()));
    let mut fuse_opts = vec![
        MountOption::FSName(opts.fs_name.clone()),
        MountOption::NoDev,
        MountOption::NoSuid,
        MountOption::DefaultPermissions,
    ];
    if opts.read_only {
        fuse_opts.push(MountOption::RO);
    } else {
        fuse_opts.push(MountOption::RW);
    }
    let fs = KeroseneFs::new(backend, opts, Arc::clone(&last_activity));
    let session = fuser::spawn_mount2(fs, mountpoint, &fuse_opts)?;
    Ok((session, last_activity))
}

/// Mounts `backend` at `mountpoint` and blocks until `stop` becomes `true`,
/// the idle-lock timeout expires, or the filesystem is externally unmounted.
/// Always unmounts and wipes all keys/buffers before returning.
pub fn run_mount<B: VaultBackend + 'static>(
    backend: B,
    mountpoint: &Path,
    opts: MountOptions,
    stop: Arc<AtomicBool>,
) -> std::io::Result<MountExit> {
    let idle = opts.idle_lock;
    let (session, last_activity) = spawn_mount(backend, mountpoint, opts)?;
    loop {
        if stop.load(Ordering::Relaxed) {
            drop(session);
            return Ok(MountExit::Signal);
        }
        if let Some(limit) = idle {
            let elapsed = now_secs().saturating_sub(last_activity.load(Ordering::Relaxed));
            if elapsed >= limit.as_secs() {
                drop(session);
                return Ok(MountExit::IdleLock);
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Why [`run_mount`] stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountExit {
    /// Stopped by signal (Ctrl-C / SIGTERM).
    Signal,
    /// Unmounted automatically after idle-lock timeout.
    IdleLock,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn ms_to_system_time(ms: i64) -> SystemTime {
    if ms >= 0 {
        UNIX_EPOCH + Duration::from_millis(ms as u64)
    } else {
        UNIX_EPOCH
    }
}
