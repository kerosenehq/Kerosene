//! Small file system helpers. Every write goes through a `Ciphertext`.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use kerosene_crypto::Ciphertext;

use crate::error::IoContext;
use crate::{Error, Result};

/// Makes a directory's entries (creations, renames, deletions) durable.
pub(crate) fn fsync_dir(dir: &Path) -> Result<()> {
    File::open(dir).and_then(|d| d.sync_all()).ctx("fsync directory")
}

/// Creates a directory with mode 0700. Returns true if it was created.
pub(crate) fn mkdir_private(dir: &Path) -> Result<bool> {
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(Error::Io {
            context: "create directory",
            source: e,
        }),
    }
}

/// Opens a new file with mode 0600, failing if it exists.
pub(crate) fn create_private(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Replaces `dir/name` with `data` atomically and durably:
/// write `name.tmp`, fsync, rename over `name`, fsync the directory.
pub(crate) fn write_atomic(dir: &Path, name: &str, data: &Ciphertext) -> Result<()> {
    write_public_atomic(dir, name, data.as_bytes())
}

/// Replaces `dir/name` with public/authenticated metadata (manifests, signatures,
/// auth mirrors) atomically and durably. Never pass plaintext here.
pub(crate) fn write_public_atomic(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let tmp = dir.join(format!("{name}.tmp"));
    let _ = fs::remove_file(&tmp);
    let mut f = create_private(&tmp).ctx("create temporary file")?;
    f.write_all(bytes).ctx("write temporary file")?;
    f.sync_all().ctx("fsync temporary file")?;
    drop(f);
    fs::rename(&tmp, dir.join(name)).ctx("rename temporary file")?;
    fsync_dir(dir)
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
