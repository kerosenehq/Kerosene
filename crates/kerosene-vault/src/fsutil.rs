//! Small file system helpers. Every vault write goes through a `Ciphertext`
//! (except public/authenticated metadata written through
//! [`write_public_atomic_owned`] / [`write_atomic_file_owned`]).
//!
//! When a process runs as root (`euid == 0`) against a vault directory owned by
//! another user (for example `sudo kerosene --data /var/lib/kerosene import`),
//! [`VaultOwner`] records that directory's `(uid, gid)` and every newly created
//! file or directory inside the vault is `fchown`ed through its open file
//! descriptor before being moved into place. Symlinks are never followed.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use kerosene_crypto::Ciphertext;

use crate::error::IoContext;
use crate::{Error, Result};

/// Target `(uid, gid)` to apply to files and directories created inside a vault
/// when the process runs as root on a vault owned by a non-root user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultOwner {
    uid: libc::uid_t,
    gid: libc::gid_t,
}

impl VaultOwner {
    /// Inspects `dir` and returns `Some(VaultOwner)` when the current process
    /// is root (`euid == 0`) and `dir` is an existing directory owned by a
    /// non-root user. Returns `Ok(None)` when not root, when `dir` does not
    /// exist yet, or when root already owns `dir`.
    pub fn from_vault_dir(dir: &Path) -> io::Result<Option<Self>> {
        // SAFETY: geteuid has no preconditions and never fails.
        if unsafe { libc::geteuid() } != 0 {
            return Ok(None);
        }
        // A symlink owned by someone else could point root at any directory,
        // e.g. a root-owned one, which would turn every guard below off.
        // Root-owned links (`/var/lib/kerosene -> /srv/kerosene`) stay usable.
        let dir = &last_component_path(dir);
        match fs::symlink_metadata(dir) {
            Ok(m) if m.file_type().is_symlink() && m.uid() != 0 => {
                return Err(io::Error::from_raw_os_error(libc::ELOOP));
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        }
        let meta = match fs::metadata(dir) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if !meta.is_dir() {
            return Ok(None);
        }
        let uid = meta.uid();
        let gid = meta.gid();
        if uid == 0 {
            return Ok(None);
        }
        Ok(Some(VaultOwner { uid, gid }))
    }

    /// [`VaultOwner::from_vault_dir`] for a vault opened by an offline command.
    /// Root refuses while the vault's owner has processes running: such a
    /// process (a compromised service) could swap paths under root mid-write,
    /// and SQLite opens its files by path. The person who ran `sudo` owns
    /// nothing they could not already do as root, so their own vault is fine.
    pub fn for_offline_vault(dir: &Path) -> Result<Option<Self>> {
        let owner = Self::from_vault_dir(dir).ctx("stat vault directory")?;
        if let Some(o) = owner
            && sudo_uid() != Some(o.uid)
            && uid_has_processes(o.uid).ctx("list processes")?
        {
            return Err(Error::OwnerBusy(o.uid));
        }
        Ok(owner)
    }

    /// Constructs an explicit `(uid, gid)` owner (e.g. `root:kerosene` for
    /// `/etc/kerosene/tls`).
    pub fn from_ids(uid: libc::uid_t, gid: libc::gid_t) -> Self {
        VaultOwner { uid, gid }
    }

    /// Target user ID.
    pub fn uid(self) -> libc::uid_t {
        self.uid
    }

    /// Target group ID.
    pub fn gid(self) -> libc::gid_t {
        self.gid
    }

    /// Applies this owner to an already-open file or directory descriptor via
    /// `fchown(2)`. Never operates on a path. Does nothing when the owner is
    /// already right: backup disks and shares that assign owners themselves
    /// (FAT, SMB, sshfs) may refuse any `fchown`.
    pub fn apply_fd(self, fd: RawFd) -> io::Result<()> {
        // SAFETY: libc::stat is a plain C struct for which all-zeros is valid.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fstat writes into our struct for a descriptor the caller owns.
        if unsafe { libc::fstat(fd, &mut st) } == 0 && st.st_uid == self.uid && st.st_gid == self.gid {
            return Ok(());
        }
        // SAFETY: fchown operates on an open file descriptor owned by the caller.
        if unsafe { libc::fchown(fd, self.uid, self.gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// The uid of the person who ran `sudo`, if any.
fn sudo_uid() -> Option<libc::uid_t> {
    std::env::var("SUDO_UID").ok()?.parse().ok()
}

/// True if any process runs with `uid` as its real, effective, saved or
/// file system user ID. Processes that exit while being listed are skipped.
fn uid_has_processes(uid: libc::uid_t) -> io::Result<bool> {
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        if !entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
        {
            continue;
        }
        let Ok(status) = fs::read_to_string(entry.path().join("status")) else {
            continue;
        };
        let ids = status.lines().find_map(|l| l.strip_prefix("Uid:"));
        if ids.is_some_and(|ids| ids.split_whitespace().any(|id| id.parse() == Ok(uid))) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Opens `dir` as a directory without following a symlink at its last
/// component, so later `*at` calls stay inside it even if the path is
/// swapped afterwards. A symlink is followed only if both it and the
/// directory holding it belong to root (an admin's `/var/lib/kerosene ->
/// /srv/kerosene`): the vault's owner can neither create nor move such a link.
pub(crate) fn open_dir_nofollow(dir: &Path) -> io::Result<File> {
    let dir = &last_component_path(dir);
    let open = |flags| {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | flags)
            .open(dir)
    };
    match open(libc::O_NOFOLLOW) {
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            let link_by_root = fs::symlink_metadata(dir)?.uid() == 0;
            let parent = dir
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            if link_by_root && fs::metadata(parent)?.uid() == 0 {
                open(0)
            } else {
                Err(e)
            }
        }
        r => r,
    }
}

/// `dir` without a trailing `/` or `/.`: with one, `lstat` and `O_NOFOLLOW`
/// act on the symlink's target instead of the symlink.
fn last_component_path(dir: &Path) -> PathBuf {
    dir.components().collect()
}

fn c_name(name: &str) -> io::Result<std::ffi::CString> {
    if name.is_empty() || name.contains('/') {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    std::ffi::CString::new(name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

/// Removes the file `name` inside the open directory `dir`.
pub(crate) fn unlink_at(dir: &File, name: &str) -> io::Result<()> {
    let c = c_name(name)?;
    // SAFETY: `dir` is an open directory descriptor and `c` a NUL-terminated name.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), c.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn fchown_dir_nofollow(dir: &Path, owner: VaultOwner) -> io::Result<()> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)?;
    owner.apply_fd(f.as_raw_fd())
}

/// Refuses if `dir` is a symlink or not a directory (`lstat`).
pub(crate) fn reject_symlink_or_non_dir(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir).ctx("inspect directory")?;
    if meta.file_type().is_symlink() {
        return Err(Error::Io {
            context: "inspect directory",
            source: io::Error::from_raw_os_error(libc::ELOOP),
        });
    }
    if !meta.file_type().is_dir() {
        return Err(Error::Io {
            context: "inspect directory",
            source: io::Error::from_raw_os_error(libc::ENOTDIR),
        });
    }
    Ok(())
}

/// Refuses if `path` exists and is a symlink (`lstat`). Missing paths are ok.
pub(crate) fn reject_symlink_if_exists(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(Error::Io {
            context: "inspect path",
            source: io::Error::from_raw_os_error(libc::ELOOP),
        }),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::Io {
            context: "inspect path",
            source: e,
        }),
    }
}

/// Ensures an existing regular file at `path` (opened with `O_NOFOLLOW`) has
/// `owner`. Missing paths are ignored; symlinks and non-regular files fail.
pub(crate) fn ensure_file_owner_nofollow(path: &Path, owner: VaultOwner) -> Result<()> {
    let f = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(Error::Io {
                context: "open file for ownership check",
                source: e,
            });
        }
    };
    let meta = f.metadata().ctx("stat file for ownership check")?;
    // A hard link to a file outside the vault must not be chowned.
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(Error::Io {
            context: "check file type",
            source: io::Error::from_raw_os_error(libc::EINVAL),
        });
    }
    if meta.uid() != owner.uid() || meta.gid() != owner.gid() {
        owner.apply_fd(f.as_raw_fd()).ctx("set file owner")?;
    }
    Ok(())
}

/// Makes a directory's entries (creations, renames, deletions) durable.
pub(crate) fn fsync_dir(dir: &Path) -> Result<()> {
    File::open(dir).and_then(|d| d.sync_all()).ctx("fsync directory")
}

/// Creates a directory with mode 0700. Returns true if it was created.
pub(crate) fn mkdir_private(dir: &Path) -> Result<bool> {
    mkdir_private_owned(dir, None)
}

/// Creates a directory with mode 0700, applying `owner` via `fchown` on an
/// `O_DIRECTORY | O_NOFOLLOW` descriptor when newly created. Pre-existing
/// directories are not re-chowned; when `owner.is_some()`, pre-existing
/// symlinks or non-directories are rejected.
pub fn mkdir_private_owned(dir: &Path, owner: Option<VaultOwner>) -> Result<bool> {
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {
            if let Some(owner) = owner
                && let Err(e) = fchown_dir_nofollow(dir, owner)
            {
                let _ = fs::remove_dir(dir);
                return Err(Error::Io {
                    context: "set directory owner",
                    source: e,
                });
            }
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            if owner.is_some() {
                reject_symlink_or_non_dir(dir)?;
            }
            Ok(false)
        }
        Err(e) => Err(Error::Io {
            context: "create directory",
            source: e,
        }),
    }
}

/// Opens a new file with `mode` and `O_NOFOLLOW`, failing if it exists, and
/// applies `owner` via `fchown` on the open descriptor. Removes the file and
/// fails if `fchown` fails.
pub fn create_file_owned(path: &Path, mode: u32, owner: Option<VaultOwner>) -> io::Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    if let Some(owner) = owner
        && let Err(e) = owner.apply_fd(file.as_raw_fd())
    {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(e);
    }
    Ok(file)
}

/// Opens a new file with mode 0600 and applies `owner` via `fchown`.
pub(crate) fn create_private_owned(path: &Path, owner: Option<VaultOwner>) -> io::Result<File> {
    create_file_owned(path, 0o600, owner)
}

/// Opens an existing file with `O_NOFOLLOW` or creates a new 0600 file with
/// `O_NOFOLLOW` + `fchown` (never chowning a pre-existing file).
pub(crate) fn open_or_create_private(
    path: &Path,
    read: bool,
    append: bool,
    owner: Option<VaultOwner>,
) -> io::Result<File> {
    for _ in 0..2 {
        match OpenOptions::new()
            .read(read)
            .write(!append)
            .append(append)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
        {
            Ok(file) => {
                if let Some(owner) = owner
                    && let Err(e) = owner.apply_fd(file.as_raw_fd())
                {
                    drop(file);
                    let _ = fs::remove_file(path);
                    return Err(e);
                }
                return Ok(file);
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                match OpenOptions::new()
                    .read(read)
                    .write(!append)
                    .append(append)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(path)
                {
                    Ok(file) => return Ok(file),
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        }
    }
    OpenOptions::new()
        .read(read)
        .write(!append)
        .append(append)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

/// Replaces `dir/name` with `data` atomically and durably:
/// write `name.tmp`, set `owner`, fsync, rename over `name`, fsync the directory.
pub(crate) fn write_atomic_owned(
    dir: &Path,
    name: &str,
    data: &Ciphertext,
    owner: Option<VaultOwner>,
) -> Result<()> {
    write_atomic_file_owned(dir, name, data.as_bytes(), 0o600, owner)
}

/// Replaces `dir/name` with public/authenticated metadata (manifests, signatures,
/// auth mirrors) atomically and durably. Never pass plaintext here.
pub(crate) fn write_public_atomic_owned(
    dir: &Path,
    name: &str,
    bytes: &[u8],
    owner: Option<VaultOwner>,
) -> Result<()> {
    write_atomic_file_owned(dir, name, bytes, 0o600, owner)
}

/// Replaces `dir/name` with `bytes` atomically and durably using `mode`:
/// create `name.tmp` (`O_NOFOLLOW`), `fchown` to `owner`, write, `fsync`,
/// rename over `name`, and `fsync` `dir`. Never pass vault plaintext here.
pub fn write_atomic_file_owned(
    dir: &Path,
    name: &str,
    bytes: &[u8],
    mode: u32,
    owner: Option<VaultOwner>,
) -> Result<()> {
    if let Some(owner) = owner {
        return write_atomic_at(dir, name, bytes, mode, owner);
    }
    let tmp = dir.join(format!("{name}.tmp"));
    let _ = fs::remove_file(&tmp);
    let mut f = create_file_owned(&tmp, mode, owner).ctx("create temporary file")?;
    if let Err(e) = f.set_permissions(fs::Permissions::from_mode(mode)) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(Error::Io {
            context: "chmod temporary file",
            source: e,
        });
    }
    if let Err(e) = f.write_all(bytes) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(Error::Io {
            context: "write temporary file",
            source: e,
        });
    }
    if let Err(e) = f.sync_all() {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(Error::Io {
            context: "fsync temporary file",
            source: e,
        });
    }
    drop(f);
    fs::rename(&tmp, dir.join(name)).ctx("rename temporary file")?;
    fsync_dir(dir)
}

/// Root's [`write_atomic_file_owned`]: every step goes through one directory
/// descriptor opened without following symlinks, so the directory's owner
/// cannot redirect the write by swapping `dir` for a symlink midway.
fn write_atomic_at(dir: &Path, name: &str, bytes: &[u8], mode: u32, owner: VaultOwner) -> Result<()> {
    let d = open_dir_nofollow(dir).ctx("open directory")?;
    let tmp_name = format!("{name}.tmp");
    let tmp = c_name(&tmp_name).ctx("create temporary file")?;
    let dst = c_name(name).ctx("rename temporary file")?;
    let _ = unlink_at(&d, &tmp_name);
    // SAFETY: `d` is an open directory descriptor and `tmp` a NUL-terminated name.
    let fd = unsafe {
        libc::openat(
            d.as_raw_fd(),
            tmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error()).ctx("create temporary file");
    }
    // SAFETY: `fd` was just returned by openat and nothing else owns it.
    let mut f = unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(fd) };
    let written = owner
        .apply_fd(f.as_raw_fd())
        .and_then(|()| f.set_permissions(fs::Permissions::from_mode(mode)))
        .and_then(|()| f.write_all(bytes))
        .and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = written {
        let _ = unlink_at(&d, &tmp_name);
        return Err(Error::Io {
            context: "write temporary file",
            source: e,
        });
    }
    // SAFETY: both names are NUL-terminated and resolved inside the open directory `d`.
    if unsafe { libc::renameat(d.as_raw_fd(), tmp.as_ptr(), d.as_raw_fd(), dst.as_ptr()) } != 0 {
        let e = io::Error::last_os_error();
        let _ = unlink_at(&d, &tmp_name);
        return Err(Error::Io {
            context: "rename temporary file",
            source: e,
        });
    }
    d.sync_all().ctx("fsync directory")
}

/// True if `inner` is `outer` or below it. Both must exist.
pub(crate) fn is_within(inner: &Path, outer: &Path) -> Result<bool> {
    let inner = inner.canonicalize().ctx("resolve path")?;
    let outer = outer.canonicalize().ctx("resolve path")?;
    Ok(inner.starts_with(outer))
}

/// True if the directory does not exist or has no entries.
pub(crate) fn is_empty_or_missing(dir: &Path) -> Result<bool> {
    match fs::read_dir(dir) {
        Ok(mut entries) => Ok(entries.next().is_none()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(true),
        Err(e) => Err(Error::Io {
            context: "read directory",
            source: e,
        }),
    }
}
