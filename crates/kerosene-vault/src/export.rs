//! Export: the deliberate plaintext copy of vault contents to a directory
//! the user names, like a download. It is the one path in Kerosene that
//! writes plaintext, and it refuses any target inside the vault directory.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use kerosene_crypto::secret::SecretBuf;
use kerosene_crypto::{CHUNK_SIZE, NodeId};

use crate::blobs::BlobReader;
use crate::error::IoContext;
use crate::vault::Vault;
use crate::{Error, Result};
use kerosene_client::Entry;

/// Counts for an export. No names.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ExportReport {
    /// Files written.
    pub files: u64,
    /// Folders created.
    pub folders: u64,
    /// Plaintext bytes written.
    pub bytes: u64,
}

/// What an export includes besides the current files.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ExportOptions {
    /// Also write each file's kept versions beside it, as
    /// `name (version YYYY-MM-DD HH.MM.SS).ext` (FORMAT.md 15.4).
    pub versions: bool,
}

/// Exports node `id` to `dest`. A folder's contents go into `dest`, which
/// must be missing or empty; a file becomes the file `dest`, which must not
/// exist.
pub fn export(vault: &Vault, id: NodeId, dest: &Path) -> Result<ExportReport> {
    export_with(vault, id, dest, ExportOptions::default())
}

/// [`export`] with options.
pub fn export_with(vault: &Vault, id: NodeId, dest: &Path, opts: ExportOptions) -> Result<ExportReport> {
    refuse_inside_vault(vault, dest)?;
    let node = vault.tree().get(&id).ok_or(Error::NotFound)?;
    let mut report = ExportReport::default();
    let mut chunk = SecretBuf::new(CHUNK_SIZE)?;
    if node.is_folder() {
        if !crate::fsutil::is_empty_or_missing(dest)? {
            return Err(Error::NotEmpty);
        }
        fs::create_dir_all(dest).ctx("create export directory")?;
        export_folder(vault, &id, dest, opts, &mut chunk, &mut report)?;
    } else {
        export_file(vault, node, dest, &mut chunk, &mut report)?;
        if opts.versions {
            export_versions(vault, &id, dest, &mut chunk, &mut report)?;
        }
    }
    Ok(report)
}

/// Writes the versions of file `id` (exported at `path`) beside it.
fn export_versions(
    vault: &Vault,
    id: &NodeId,
    path: &Path,
    chunk: &mut SecretBuf,
    report: &mut ExportReport,
) -> Result<()> {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return Ok(());
    };
    let dir = path.parent().unwrap_or(Path::new("."));
    for (_, v) in vault.tree().versions(id) {
        let mut out = dir.join(kerosene_client::time::version_name(name, v.record.created));
        let mut n = 2;
        while out.exists() {
            out = dir.join(kerosene_client::time::version_name(
                &format!("{name} {n}"),
                v.record.created,
            ));
            n += 1;
        }
        export_file(vault, v, &out, chunk, report)?;
    }
    Ok(())
}

/// Exports the whole vault: Files into `dest/Files` and Photos into
/// `dest/Photos`. Separate folders, since a Files folder may well be called
/// Photos too. `dest` must be missing or empty.
pub fn export_all(vault: &Vault, dest: &Path) -> Result<ExportReport> {
    export_all_with(vault, dest, ExportOptions::default())
}

/// [`export_all`] with options.
pub fn export_all_with(vault: &Vault, dest: &Path, opts: ExportOptions) -> Result<ExportReport> {
    refuse_inside_vault(vault, dest)?;
    if !crate::fsutil::is_empty_or_missing(dest)? {
        return Err(Error::NotEmpty);
    }
    let mut total = ExportReport::default();
    for (id, dir) in [
        (vault.tree().files_root(), "Files"),
        (vault.tree().photos_root(), "Photos"),
    ] {
        let r = export_with(vault, id, &dest.join(dir), opts)?;
        total.files += r.files;
        total.folders += r.folders + 1;
        total.bytes += r.bytes;
    }
    Ok(total)
}

fn refuse_inside_vault(vault: &Vault, dest: &Path) -> Result<()> {
    // The nearest existing ancestor decides where `dest` would land.
    let mut probe = if dest.is_absolute() {
        dest.to_path_buf()
    } else {
        std::env::current_dir().ctx("current directory")?.join(dest)
    };
    while !probe.exists() {
        if !probe.pop() {
            break;
        }
    }
    if crate::fsutil::is_within(&probe, vault.dir())? {
        return Err(Error::Refused("export target is inside the vault directory"));
    }
    Ok(())
}

fn export_folder(
    vault: &Vault,
    folder: &NodeId,
    dir: &Path,
    opts: ExportOptions,
    chunk: &mut SecretBuf,
    report: &mut ExportReport,
) -> Result<()> {
    for (id, child) in vault.tree().children(folder) {
        let path = dir.join(child.name());
        if child.is_folder() {
            fs::create_dir(&path).ctx("create export folder")?;
            report.folders += 1;
            export_folder(vault, &id, &path, opts, chunk, report)?;
        } else {
            export_file(vault, child, &path, chunk, report)?;
        }
    }
    if opts.versions {
        for (id, child) in vault.tree().children(folder) {
            if child.is_file() {
                export_versions(vault, &id, &dir.join(child.name()), chunk, report)?;
            }
        }
    }
    Ok(())
}

fn export_file(
    vault: &Vault,
    node: &Entry,
    path: &Path,
    chunk: &mut SecretBuf,
    report: &mut ExportReport,
) -> Result<()> {
    let blob = node
        .blob
        .as_ref()
        .ok_or(Error::Corrupt("file node without blob"))?;
    let size = node.record.size.unwrap_or(0);
    let mut reader = BlobReader::open(vault.store().blobs(), vault.keys(), &blob.id, &blob.key, size)?;
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .ctx("create export file")?;
    for i in 0..reader.layout().chunk_count() {
        reader.read_chunk(i, chunk)?;
        out.write_all(chunk.as_slice()).ctx("write export file")?;
    }
    chunk.clear();
    if node.record.modified >= 0 {
        let _ = out.set_modified(UNIX_EPOCH + Duration::from_millis(node.record.modified as u64));
    }
    out.sync_all().ctx("fsync export file")?;
    report.files += 1;
    report.bytes += size;
    Ok(())
}
