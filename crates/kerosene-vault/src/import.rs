//! Import of files and folders from the local file system.
//!
//! Workers read and encrypt files in parallel, padded (FORMAT.md 11.8),
//! straight into `blobs/`; the calling thread walks the tree and owns the
//! vault. Files are committed in batches, each one sealed write made only
//! after the shard directories of its blobs are fsynced, so a crash leaves
//! either committed files or orphans that the next open removes.
//!
//! Names are normalized to NFC, as every name in a record is.
//!
//! Re-running an interrupted import resumes it: a file whose name, size and
//! modification time already match is skipped.
//!
//! Into the Photos root, only photos and videos are imported and folders
//! are flattened (Photos has none). Flattening can bring two files of one
//! name together, so a clash gets " (1)" and so on rather than being
//! skipped; resume then also matches those suffixed names.

use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use kerosene_crypto::secret::SecretBuf;
use kerosene_crypto::{NodeId, NodeKind, check_name};
use unicode_normalization::UnicodeNormalization;

use crate::blobs::{BlobWriter, StagedBlob};
use crate::fsutil::fsync_dir;
use crate::vault::{Vault, os_rng};
use crate::{Error, Result};
use kerosene_client::{NewFile, OnConflict};

/// Plaintext read size per worker, held in locked memory. Four chunks: big
/// enough for full speed, small enough for the default 8 MiB memlock limit.
const READ_BUF: usize = 256 * 1024;
/// Commit at least this often.
const COMMIT_EVERY: Duration = Duration::from_secs(2);
const COMMIT_FILES: usize = 512;

/// Import settings.
#[derive(Debug, Clone, Copy)]
pub struct ImportOptions {
    /// Encryption threads.
    pub workers: usize,
    /// A file already in the vault under the same name but with another
    /// size or time is replaced; its old content becomes a version
    /// (FORMAT.md 15.4). Without this it counts as a conflict.
    pub replace: bool,
}

impl Default for ImportOptions {
    fn default() -> Self {
        let cores = thread::available_parallelism().map(|n| n.get()).unwrap_or(2);
        ImportOptions {
            workers: cores.clamp(1, 4),
            replace: false,
        }
    }
}

/// Counts for an import. No names.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ImportReport {
    /// Files imported.
    pub files: u64,
    /// Plaintext bytes imported.
    pub bytes: u64,
    /// Files whose content was replaced (the old content kept as a version).
    pub replaced: u64,
    /// Folders created.
    pub folders: u64,
    /// Files already present with the same size and time (resume).
    pub skipped_existing: u64,
    /// Files skipped because a different file of that name exists.
    pub conflicts: u64,
    /// Symlinks, devices, sockets and non-UTF-8 names, skipped.
    pub unsupported: u64,
    /// Files that could not be read.
    pub read_errors: u64,
    /// Into Photos: files that are not photos or videos, skipped.
    pub not_media: u64,
}

struct Job {
    path: PathBuf,
    parent: NodeId,
    name: String,
    size: u64,
    modified_ms: i64,
    /// The file this job replaces (`--replace`), if any.
    replaces: Option<NodeId>,
}

struct Done {
    job: Job,
    result: Result<StagedBlob>,
}

fn modified_ms(meta: &fs::Metadata) -> i64 {
    meta.mtime() * 1000 + meta.mtime_nsec() / 1_000_000
}

/// The NFC form of a file system name, if it is a valid vault name.
fn vault_name(name: &std::ffi::OsStr) -> Option<String> {
    let n: String = name.to_str()?.nfc().collect();
    check_name(&n).is_ok().then_some(n)
}

/// Imports `src` (a file or a folder tree) into the folder `dest`.
/// `progress` is called about twice a second with the running totals.
pub fn import(
    vault: &mut Vault,
    src: &Path,
    dest: NodeId,
    opts: ImportOptions,
    progress: &mut dyn FnMut(&ImportReport),
) -> Result<ImportReport> {
    if !vault
        .tree()
        .get(&dest)
        .is_some_and(|e| e.is_folder() && e.is_live())
    {
        return Err(Error::WrongKind);
    }
    if crate::fsutil::is_within(src, vault.dir())? || crate::fsutil::is_within(vault.dir(), src)? {
        return Err(Error::Refused("source and vault directories overlap"));
    }
    let (job_tx, job_rx) = mpsc::sync_channel::<Job>(opts.workers * 4);
    let job_rx = Arc::new(Mutex::new(job_rx));
    let (done_tx, done_rx) = mpsc::channel::<Done>();
    let store = vault.store().blobs().clone();
    // The workers wrap file keys while the walk changes the vault: they
    // share the vault's one set of keys (never a copy).
    let keys_arc = vault.keys_shared();
    let keys: &kerosene_crypto::VaultKeys = &keys_arc;

    thread::scope(|scope| {
        for _ in 0..opts.workers.max(1) {
            let job_rx = Arc::clone(&job_rx);
            let done_tx = done_tx.clone();
            let store = &store;
            scope.spawn(move || {
                let mut buf = match SecretBuf::new(READ_BUF).and_then(|mut b| b.resize(READ_BUF).map(|_| b)) {
                    Ok(b) => b,
                    Err(e) => {
                        // Report the memory error on the first job and stop.
                        if let Ok(job) = job_rx.lock().unwrap().recv() {
                            let _ = done_tx.send(Done {
                                job,
                                result: Err(e.into()),
                            });
                        }
                        return;
                    }
                };
                loop {
                    let job = match job_rx.lock().unwrap_or_else(|e| e.into_inner()).recv() {
                        Ok(job) => job,
                        Err(_) => return,
                    };
                    let result = encrypt_file(store, keys, &job.path, job.size, &mut buf);
                    if done_tx.send(Done { job, result }).is_err() {
                        return;
                    }
                }
            });
        }
        drop(done_tx);

        let photos = dest == vault.tree().photos_root();
        let mut run = Run {
            vault,
            photos,
            replace: opts.replace,
            reserved: HashSet::new(),
            report: ImportReport::default(),
            pending_dirs: BTreeSet::new(),
            batch: Vec::new(),
            last_commit: Instant::now(),
            last_progress: Instant::now(),
            done_rx,
            progress,
            fatal: None,
        };
        let walk = run.walk(src, dest, &job_tx);
        drop(job_tx); // workers finish the queue, then exit
        while let Ok(done) = run.done_rx.recv() {
            run.finish_one(done)?;
        }
        walk?;
        run.commit()?;
        (run.progress)(&run.report);
        match run.fatal {
            Some(e) => Err(e),
            None => Ok(run.report),
        }
    })
}

/// A source file that changed size while it was read: the declared
/// (padded) length no longer fits.
fn changed_while_read(e: &Error) -> bool {
    matches!(
        e,
        Error::Crypto(kerosene_crypto::Error::Malformed(
            "more plaintext than declared" | "less plaintext than declared"
        ))
    )
}

fn encrypt_file(
    store: &crate::blobs::BlobStore,
    keys: &kerosene_crypto::VaultKeys,
    path: &Path,
    size: u64,
    buf: &mut SecretBuf,
) -> Result<StagedBlob> {
    let mut rng = os_rng();
    let mut file = File::open(path).map_err(|e| Error::Io {
        context: "open source file",
        source: e,
    })?;
    let mut writer = BlobWriter::new(store, &mut rng, size)?;
    loop {
        let n = match file.read(buf.as_mut_slice()) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(Error::Io {
                    context: "read source file",
                    source: e,
                });
            }
        };
        writer.write(&buf.as_slice()[..n])?;
    }
    writer.finish(keys, &mut rng)
}

struct Run<'v, 'p> {
    vault: &'v mut Vault,
    /// Importing into the Photos root (flat, photos and videos only).
    photos: bool,
    /// Replace changed files instead of counting conflicts.
    replace: bool,
    /// Names handed to jobs not yet committed.
    reserved: HashSet<(NodeId, String)>,
    report: ImportReport,
    pending_dirs: BTreeSet<PathBuf>,
    batch: Vec<(Job, StagedBlob)>,
    last_commit: Instant,
    last_progress: Instant,
    done_rx: mpsc::Receiver<Done>,
    progress: &'p mut dyn FnMut(&ImportReport),
    fatal: Option<Error>,
}

impl Run<'_, '_> {
    fn walk(&mut self, path: &Path, parent: NodeId, jobs: &mpsc::SyncSender<Job>) -> Result<()> {
        let meta = fs::symlink_metadata(path).map_err(|e| Error::Io {
            context: "stat source",
            source: e,
        })?;
        let Some(file_name) = path.file_name() else {
            return Err(Error::Refused("source path has no final component"));
        };
        let Some(name) = vault_name(file_name) else {
            self.report.unsupported += 1;
            return Ok(());
        };
        if meta.is_dir() && self.photos {
            // Photos has no folders: walk into this one, keep the root.
            let mut entries: Vec<_> = match fs::read_dir(path) {
                Ok(rd) => rd.filter_map(|e| e.ok()).map(|e| e.path()).collect(),
                Err(_) => {
                    self.report.read_errors += 1;
                    return Ok(());
                }
            };
            entries.sort();
            for entry in entries {
                if self.fatal.is_some() {
                    break;
                }
                self.walk(&entry, parent, jobs)?;
            }
        } else if meta.is_dir() {
            let existing = self.vault.tree().find_child(&parent, &name);
            let id = match existing {
                Some(id) if self.vault.tree().get(&id).is_some_and(|e| e.is_folder()) => id,
                Some(_) => {
                    self.report.conflicts += 1;
                    return Ok(());
                }
                None => {
                    // Files below wait in batches; their folder must exist
                    // first, so commit what is pending, then the folder.
                    self.commit()?;
                    self.report.folders += 1;
                    self.vault.change(|e| e.mkdir(&parent, &name))?
                }
            };
            let mut entries: Vec<_> = match fs::read_dir(path) {
                Ok(rd) => rd.filter_map(|e| e.ok()).map(|e| e.path()).collect(),
                Err(_) => {
                    self.report.read_errors += 1;
                    return Ok(());
                }
            };
            entries.sort();
            for entry in entries {
                if self.fatal.is_some() {
                    break;
                }
                self.walk(&entry, id, jobs)?;
            }
        } else if meta.is_file() && self.photos {
            if kerosene_client::media::media_type(&name).is_none() {
                self.report.not_media += 1;
                return Ok(());
            }
            let modified_ms = modified_ms(&meta);
            let Some(name) = self.photos_name(parent, &name, meta.len(), modified_ms)? else {
                self.report.skipped_existing += 1;
                return Ok(());
            };
            self.reserved.insert((parent, name.clone()));
            self.send(
                Job {
                    path: path.to_path_buf(),
                    parent,
                    name,
                    size: meta.len(),
                    modified_ms,
                    replaces: None,
                },
                jobs,
            )?;
        } else if meta.is_file() {
            let modified_ms = modified_ms(&meta);
            if let Some(existing) = self.vault.tree().find_child(&parent, &name) {
                let r = &self.vault.tree().get(&existing).expect("found").record;
                if r.kind == NodeKind::File && r.size == Some(meta.len()) && r.modified == modified_ms {
                    self.report.skipped_existing += 1;
                } else if r.kind == NodeKind::File
                    && self.replace
                    && self.reserved.insert((parent, name.clone()))
                {
                    self.send(
                        Job {
                            path: path.to_path_buf(),
                            parent,
                            name,
                            size: meta.len(),
                            modified_ms,
                            replaces: Some(existing),
                        },
                        jobs,
                    )?;
                } else {
                    self.report.conflicts += 1;
                }
                return Ok(());
            }
            if !self.reserved.insert((parent, name.clone())) {
                self.report.conflicts += 1;
                return Ok(());
            }
            self.send(
                Job {
                    path: path.to_path_buf(),
                    parent,
                    name,
                    size: meta.len(),
                    modified_ms,
                    replaces: None,
                },
                jobs,
            )?;
        } else {
            self.report.unsupported += 1;
        }
        Ok(())
    }

    /// Into Photos: the name to import under, or `None` if this file is
    /// already there (the name or a " (n)" variant of it, same size and
    /// time: a resumed import).
    fn photos_name(&self, parent: NodeId, name: &str, size: u64, modified_ms: i64) -> Result<Option<String>> {
        let (stem, ext) = match name.rfind('.') {
            Some(i) if i > 0 => (&name[..i], &name[i..]),
            _ => (name, ""),
        };
        for n in 0..10_000 {
            let candidate = if n == 0 {
                name.to_owned()
            } else {
                format!("{stem} ({n}){ext}")
            };
            if check_name(&candidate).is_err() || self.reserved.contains(&(parent, candidate.clone())) {
                continue;
            }
            match self.vault.tree().find_child(&parent, &candidate) {
                Some(id) => {
                    let r = &self.vault.tree().get(&id).expect("found").record;
                    if r.kind == NodeKind::File && r.size == Some(size) && r.modified == modified_ms {
                        return Ok(None);
                    }
                }
                None => return Ok(Some(candidate)),
            }
        }
        Err(Error::InvalidName("too many files with this name"))
    }

    /// Hands a job to the workers, handling finished files while the queue
    /// is full.
    fn send(&mut self, mut job: Job, jobs: &mpsc::SyncSender<Job>) -> Result<()> {
        loop {
            match jobs.try_send(job) {
                Ok(()) => break,
                Err(mpsc::TrySendError::Full(j)) => {
                    job = j;
                    match self.done_rx.recv_timeout(Duration::from_millis(50)) {
                        Ok(done) => self.finish_one(done)?,
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => {
                            return Err(self
                                .fatal
                                .take()
                                .unwrap_or(Error::Refused("import workers stopped")));
                        }
                    }
                }
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    return Err(self
                        .fatal
                        .take()
                        .unwrap_or(Error::Refused("import workers stopped")));
                }
            }
        }
        while let Ok(done) = self.done_rx.try_recv() {
            self.finish_one(done)?;
        }
        Ok(())
    }

    fn finish_one(&mut self, done: Done) -> Result<()> {
        match done.result {
            Ok(staged) => {
                self.pending_dirs.insert(staged.shard_dir.clone());
                self.batch.push((done.job, staged));
            }
            // Source-side problems skip the file; vault-side ones stop the import.
            Err(Error::Io {
                context: "open source file" | "read source file",
                ..
            }) => {
                self.reserved.remove(&(done.job.parent, done.job.name));
                self.report.read_errors += 1;
            }
            Err(e) if changed_while_read(&e) => {
                self.reserved.remove(&(done.job.parent, done.job.name));
                self.report.read_errors += 1;
            }
            Err(e) => {
                if self.fatal.is_none() {
                    self.fatal = Some(e);
                }
            }
        }
        if self.batch.len() >= COMMIT_FILES || self.last_commit.elapsed() >= COMMIT_EVERY {
            self.commit()?;
        }
        if self.last_progress.elapsed() >= Duration::from_millis(500) {
            (self.progress)(&self.report);
            self.last_progress = Instant::now();
        }
        Ok(())
    }

    /// Makes this batch's blobs durable, then commits them in one write.
    fn commit(&mut self) -> Result<()> {
        self.last_commit = Instant::now();
        if self.batch.is_empty() {
            return Ok(());
        }
        for dir in std::mem::take(&mut self.pending_dirs) {
            fsync_dir(&dir)?;
        }
        let batch = std::mem::take(&mut self.batch);
        let (files, bytes, replaced) = self.vault.change(|e| {
            let (mut files, mut bytes, mut replaced) = (0, 0, 0);
            for (job, staged) in &batch {
                let f = NewFile {
                    size: staged.size,
                    modified_ms: job.modified_ms,
                    blob: staged.id,
                    key: staged.wrapped_key.clone(),
                    padded: true,
                };
                match job.replaces {
                    Some(id) => {
                        e.replace_file_content(&id, f)?;
                        replaced += 1;
                    }
                    None => {
                        e.add_file(&job.parent, &job.name, f, OnConflict::Rename)?;
                    }
                }
                files += 1;
                bytes += staged.size;
            }
            Ok::<_, kerosene_client::Error>((files, bytes, replaced))
        })?;
        self.report.replaced += replaced;
        for (job, _) in batch {
            self.reserved.remove(&(job.parent, job.name));
        }
        self.report.files += files;
        self.report.bytes += bytes;
        Ok(())
    }
}
