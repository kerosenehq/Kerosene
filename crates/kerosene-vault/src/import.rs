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
//!
//! When importing into Photos from an unpacked Google Takeout or iCloud
//! Photos export, sidecar JSON / CSV metadata is matched across all sources
//! in the run, duplicate copies are merged by content, and capture times,
//! favorites and album memberships are committed atomically with the files.

use std::collections::{BTreeSet, HashMap, HashSet};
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

use crate::blobs::{BlobReader, BlobWriter, StagedBlob};
use crate::fsutil::fsync_dir;
use crate::photos_import::{PhotosPlan, PlannedPhoto, detect_and_plan, sha256_file};
use crate::tz::{TimeZoneInfo, init_local_zone};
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
    /// Into Photos (Takeout/iCloud): imported files matched to a sidecar or CSV row.
    pub metadata_matched: u64,
    /// Into Photos (Takeout/iCloud): imported files with no sidecar or CSV row found.
    pub metadata_missing: u64,
    /// Into Photos (Takeout/iCloud): duplicate copies merged by content.
    pub duplicates_merged: u64,
    /// Into Photos (Takeout/iCloud): photos skipped because the same content
    /// is already in Photos under another name or time (also counted in
    /// `skipped_existing`).
    pub already_in_vault: u64,
    /// Into Photos (Takeout/iCloud): new albums created.
    pub albums_created: u64,
    /// Into Photos (Takeout/iCloud): new album items created.
    pub album_items_created: u64,
    /// Into Photos (Takeout/iCloud): files marked as favorite.
    pub favorites_set: u64,
    /// Into Photos (iCloud): CSV files whose column layout was not recognized.
    pub unrecognized_csv: u64,
    /// Into Photos (Takeout/iCloud): photos whose name fits the metadata of
    /// several photos, so a time, favorite mark or album was left out.
    pub metadata_ambiguous: u64,
    /// Into Photos (Takeout/iCloud): files that received a capture time from a sidecar or CSV.
    pub taken_from_metadata: u64,
    /// Host local time zone used when `taken_from_metadata > 0`.
    pub time_zone: Option<TimeZoneInfo>,
}

struct Job {
    path: PathBuf,
    parent: NodeId,
    name: String,
    size: u64,
    modified_ms: i64,
    /// The file this job replaces (`--replace`), if any.
    replaces: Option<NodeId>,
    /// Capture time from Takeout/iCloud metadata (local wall clock as UTC ms).
    taken_ms: Option<i64>,
    /// Mark as favorite from Takeout/iCloud metadata.
    favorite: bool,
    /// Validated NFC album names for this photo.
    albums: Vec<String>,
    /// True when scheduled from a detected Takeout/iCloud plan.
    from_export: bool,
    /// True when matched to a Takeout sidecar or iCloud CSV row.
    metadata_matched: bool,
    /// Extra duplicate copies merged into this job.
    duplicates_merged: u64,
}

/// Missing metadata or album memberships to apply to an already-imported photo
/// on resume or after an interrupted import.
struct ExistingPhotoUpdate {
    id: NodeId,
    taken_ms: Option<i64>,
    favorite: bool,
    albums: Vec<String>,
}

struct Done {
    job: Job,
    result: Result<StagedBlob>,
}

/// Internal commit tuning; tests use this to simulate crashes between commits.
#[derive(Clone, Copy)]
struct CommitPolicy {
    max_files: usize,
    /// Stop right after this many non-empty commits (for crash tests).
    stop_after_commits: Option<usize>,
}

impl Default for CommitPolicy {
    fn default() -> Self {
        CommitPolicy {
            max_files: COMMIT_FILES,
            stop_after_commits: None,
        }
    }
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
    import_many(vault, &[src], dest, opts, progress)
}

/// Imports one or more `sources` (files or folder trees) into `dest` in one
/// run. Into Photos, Google Takeout sidecars and iCloud CSVs are matched
/// across all sources together and duplicate copies are merged by content.
pub fn import_many<P: AsRef<Path>>(
    vault: &mut Vault,
    sources: &[P],
    dest: NodeId,
    opts: ImportOptions,
    progress: &mut dyn FnMut(&ImportReport),
) -> Result<ImportReport> {
    let paths: Vec<&Path> = sources.iter().map(AsRef::as_ref).collect();
    import_inner(vault, &paths, dest, opts, CommitPolicy::default(), progress)
}

fn import_inner(
    vault: &mut Vault,
    sources: &[&Path],
    dest: NodeId,
    opts: ImportOptions,
    policy: CommitPolicy,
    progress: &mut dyn FnMut(&ImportReport),
) -> Result<ImportReport> {
    if !vault
        .tree()
        .get(&dest)
        .is_some_and(|e| e.is_folder() && e.is_live())
    {
        return Err(Error::WrongKind);
    }
    for &src in sources {
        if crate::fsutil::is_within(src, vault.dir())? || crate::fsutil::is_within(vault.dir(), src)? {
            return Err(Error::Refused("source and vault directories overlap"));
        }
    }

    let photos = dest == vault.tree().photos_root();
    // Initialize libc's local time zone once on the main thread before any
    // worker threads start, so `localtime_r` honors `TZ` safely.
    let local_tz = photos.then(init_local_zone);
    let plan = if photos { detect_and_plan(sources)? } else { None };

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

        let mut run = Run {
            vault,
            photos,
            replace: opts.replace,
            local_tz,
            policy,
            commits: 0,
            stopped_early: false,
            reserved: HashSet::new(),
            claimed_existing: HashSet::new(),
            vault_by_size: None,
            vault_hashes: HashMap::new(),
            report: ImportReport::default(),
            pending_dirs: BTreeSet::new(),
            batch: Vec::new(),
            existing_updates: Vec::new(),
            last_commit: Instant::now(),
            last_progress: Instant::now(),
            done_rx,
            progress,
            fatal: None,
        };

        let walk = match plan {
            Some(plan) => run.run_photos_plan(plan, dest, &job_tx),
            None => {
                let mut res = Ok(());
                for &src in sources {
                    if run.fatal.is_some() || run.stopped_early {
                        break;
                    }
                    res = run.walk(src, dest, &job_tx);
                    if res.is_err() {
                        break;
                    }
                }
                res
            }
        };
        drop(job_tx); // workers finish the queue, then exit
        while let Ok(done) = run.done_rx.recv() {
            if run.stopped_early {
                // Leave any in-flight staged blobs uncommitted to mimic a
                // crash right after the commit boundary.
                continue;
            }
            run.finish_one(done)?;
        }
        walk?;
        if !run.stopped_early {
            run.commit()?;
        }
        if run.report.taken_from_metadata > 0 {
            run.report.time_zone = run.local_tz;
        }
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

/// The content hash of a planned photo, or `None` if it cannot be read: its
/// import then fails and counts it.
fn source_hash(photo: &PlannedPhoto) -> Option<[u8; 32]> {
    photo.content_hash.or_else(|| sha256_file(&photo.path).ok())
}

struct Run<'v, 'p> {
    vault: &'v mut Vault,
    /// Importing into the Photos root (flat, photos and videos only).
    photos: bool,
    /// Replace changed files instead of counting conflicts.
    replace: bool,
    /// Host local time zone initialized before workers started.
    local_tz: Option<TimeZoneInfo>,
    policy: CommitPolicy,
    commits: usize,
    stopped_early: bool,
    /// Names handed to jobs not yet committed.
    reserved: HashSet<(NodeId, String)>,
    /// Existing vault nodes already matched by an earlier planned photo in this run.
    claimed_existing: HashSet<NodeId>,
    /// Live files directly in Photos by size, as they stood before this run;
    /// built on the first content lookup.
    vault_by_size: Option<HashMap<u64, Vec<NodeId>>>,
    /// Content hashes of vault files read so far in this run.
    vault_hashes: HashMap<NodeId, [u8; 32]>,
    report: ImportReport,
    pending_dirs: BTreeSet<PathBuf>,
    batch: Vec<(Job, StagedBlob)>,
    existing_updates: Vec<ExistingPhotoUpdate>,
    last_commit: Instant,
    last_progress: Instant,
    done_rx: mpsc::Receiver<Done>,
    progress: &'p mut dyn FnMut(&ImportReport),
    fatal: Option<Error>,
}

impl Run<'_, '_> {
    fn run_photos_plan(
        &mut self,
        plan: PhotosPlan,
        dest: NodeId,
        jobs: &mpsc::SyncSender<Job>,
    ) -> Result<()> {
        self.report.not_media += plan.not_media;
        self.report.unsupported += plan.unsupported;
        self.report.read_errors += plan.read_errors;
        self.report.unrecognized_csv += plan.unrecognized_csv;
        self.report.metadata_ambiguous += plan.metadata_ambiguous;

        for photo in plan.photos {
            if self.fatal.is_some() || self.stopped_early {
                break;
            }
            let mut existing = self.find_existing_photo(dest, &photo)?;
            if existing.is_none() {
                existing = self.find_existing_by_content(dest, &photo)?;
                if existing.is_some() {
                    self.report.already_in_vault += 1;
                }
            }
            if let Some(existing_id) = existing {
                self.claimed_existing.insert(existing_id);
                self.report.skipped_existing += 1 + photo.duplicates_merged;
                self.queue_existing_photo_updates(existing_id, &photo)?;
                continue;
            }
            let name = self.allocate_photos_name(dest, &photo.name)?;
            self.reserved.insert((dest, name.clone()));
            self.send(
                Job {
                    path: photo.path,
                    parent: dest,
                    name,
                    size: photo.size,
                    modified_ms: photo.modified_ms,
                    replaces: None,
                    taken_ms: photo.taken_ms,
                    favorite: photo.favorite,
                    albums: photo.albums,
                    from_export: true,
                    metadata_matched: photo.metadata_matched,
                    duplicates_merged: photo.duplicates_merged,
                },
                jobs,
            )?;
        }
        Ok(())
    }

    /// Finds a live file directly in `dest` with the same content as `photo`,
    /// whatever its name and time: the same photo uploaded earlier from a
    /// phone, or imported from another export. Only files of the same size
    /// are read, so a vault without such a file costs nothing.
    fn find_existing_by_content(&mut self, dest: NodeId, photo: &PlannedPhoto) -> Result<Option<NodeId>> {
        if self.vault_by_size.is_none() {
            let mut by_size: HashMap<u64, Vec<NodeId>> = HashMap::new();
            for (id, e) in self.vault.tree().children(&dest) {
                if e.is_file()
                    && e.is_live()
                    && e.blob.is_some()
                    && let Some(size) = e.record.size
                {
                    by_size.entry(size).or_default().push(id);
                }
            }
            self.vault_by_size = Some(by_size);
        }
        let candidates: Vec<NodeId> = self
            .vault_by_size
            .as_ref()
            .and_then(|m| m.get(&photo.size))
            .map(|ids| {
                ids.iter()
                    .filter(|id| !self.claimed_existing.contains(*id))
                    .copied()
                    .collect()
            })
            .unwrap_or_default();
        if candidates.is_empty() {
            return Ok(None);
        }
        let Some(want) = source_hash(photo) else {
            return Ok(None);
        };
        for id in candidates {
            if self.vault_hash(id)? == want {
                return Ok(Some(id));
            }
        }
        Ok(None)
    }

    /// [`Self::vault_file_hash`], read once per run.
    fn vault_hash(&mut self, id: NodeId) -> Result<[u8; 32]> {
        if let Some(h) = self.vault_hashes.get(&id) {
            return Ok(*h);
        }
        let h = self.vault_file_hash(&id)?;
        self.vault_hashes.insert(id, h);
        Ok(h)
    }

    /// SHA-256 of a vault file's plaintext, decrypted chunk by chunk into
    /// locked memory. A blob that fails to open or authenticate is an error,
    /// not a mismatch: it means the vault is damaged.
    fn vault_file_hash(&self, id: &NodeId) -> Result<[u8; 32]> {
        use sha2::{Digest, Sha256};
        let e = self.vault.tree().get(id).ok_or(Error::NotFound)?;
        let blob = e.blob.as_ref().ok_or(Error::Corrupt("file node without blob"))?;
        let size = e.record.size.unwrap_or(0);
        let mut reader = BlobReader::open(
            self.vault.store().blobs(),
            self.vault.keys(),
            &blob.id,
            &blob.key,
            size,
        )?;
        let mut chunk = SecretBuf::new(kerosene_crypto::CHUNK_SIZE)?;
        let mut hasher = Sha256::new();
        for i in 0..reader.layout().chunk_count() {
            reader.read_chunk(i, &mut chunk)?;
            hasher.update(chunk.as_slice());
        }
        chunk.clear();
        Ok(hasher.finalize().into())
    }

    /// Finds an already-imported live photo in `dest` matching any of
    /// `photo`'s `(name, modified_ms)` aliases (or their `" (n)"` variants)
    /// and its content: uncompressed RAW files of one camera share sizes, and
    /// unpacking an export can give every file the same time.
    fn find_existing_photo(&mut self, dest: NodeId, photo: &PlannedPhoto) -> Result<Option<NodeId>> {
        let mut want = photo.content_hash;
        for (alias_name, alias_mtime) in &photo.aliases {
            let (stem, ext) = match alias_name.rfind('.') {
                Some(i) if i > 0 => (&alias_name[..i], &alias_name[i..]),
                _ => (alias_name.as_str(), ""),
            };
            for n in 0..10_000 {
                let candidate = if n == 0 {
                    alias_name.clone()
                } else {
                    format!("{stem} ({n}){ext}")
                };
                if check_name(&candidate).is_err() {
                    continue;
                }
                let Some(id) = self.vault.tree().find_child(&dest, &candidate) else {
                    // Names are assigned sequentially without gaps; stop scanning
                    // higher suffixes once a free slot is reached (unless reserved).
                    if !self.reserved.contains(&(dest, candidate)) {
                        break;
                    }
                    continue;
                };
                if self.claimed_existing.contains(&id) {
                    continue;
                }
                let r = &self.vault.tree().get(&id).expect("found").record;
                if r.kind == NodeKind::File && r.size == Some(photo.size) && r.modified == *alias_mtime {
                    if want.is_none() {
                        want = source_hash(photo);
                    }
                    let Some(want) = want else {
                        return Ok(None);
                    };
                    if self.vault_hash(id)? == want {
                        return Ok(Some(id));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Picks the next free name (or `"name (n).ext"`) in `dest` without
    /// treating existing files as matches (resume was already checked).
    fn allocate_photos_name(&self, dest: NodeId, name: &str) -> Result<String> {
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
            if check_name(&candidate).is_err() || self.reserved.contains(&(dest, candidate.clone())) {
                continue;
            }
            if self.vault.tree().find_child(&dest, &candidate).is_none() {
                return Ok(candidate);
            }
        }
        Err(Error::InvalidName("too many files with this name"))
    }

    /// Checks whether an already-imported photo is missing any albums,
    /// `taken` (only when currently unset), or `favorite` mark, and queues
    /// the repair so resumed/crash-recovered runs finish all albums cleanly.
    fn queue_existing_photo_updates(&mut self, id: NodeId, photo: &PlannedPhoto) -> Result<()> {
        let entry = self.vault.tree().get(&id).expect("existing photo");
        let need_taken = if entry.record.taken.is_none() {
            photo.taken_ms
        } else {
            None
        };
        let need_favorite = photo.favorite && entry.record.favorite.is_none();

        let current_album_names: HashSet<&str> = self
            .vault
            .tree()
            .albums_of(&id)
            .into_iter()
            .filter_map(|aid| self.vault.tree().get(&aid).map(|e| e.name()))
            .collect();
        let missing_albums: Vec<String> = photo
            .albums
            .iter()
            .filter(|a| !current_album_names.contains(a.as_str()))
            .cloned()
            .collect();

        if need_taken.is_some() || need_favorite || !missing_albums.is_empty() {
            self.existing_updates.push(ExistingPhotoUpdate {
                id,
                taken_ms: need_taken,
                favorite: need_favorite,
                albums: missing_albums,
            });
            if self.existing_updates.len() >= self.policy.max_files {
                self.commit()?;
            }
        }
        Ok(())
    }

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
                if self.fatal.is_some() || self.stopped_early {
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
                if self.fatal.is_some() || self.stopped_early {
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
                    taken_ms: None,
                    favorite: false,
                    albums: Vec::new(),
                    from_export: false,
                    metadata_matched: false,
                    duplicates_merged: 0,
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
                            taken_ms: None,
                            favorite: false,
                            albums: Vec::new(),
                            from_export: false,
                            metadata_matched: false,
                            duplicates_merged: 0,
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
                    taken_ms: None,
                    favorite: false,
                    albums: Vec::new(),
                    from_export: false,
                    metadata_matched: false,
                    duplicates_merged: 0,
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
            if self.stopped_early {
                return Ok(());
            }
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
            if self.stopped_early {
                break;
            }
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
        if self.batch.len() >= self.policy.max_files || self.last_commit.elapsed() >= COMMIT_EVERY {
            self.commit()?;
        }
        if self.last_progress.elapsed() >= Duration::from_millis(500) {
            (self.progress)(&self.report);
            self.last_progress = Instant::now();
        }
        Ok(())
    }

    /// Makes this batch's blobs durable, then commits them (together with
    /// their metadata, favorites, albums and album items) in one sealed write.
    fn commit(&mut self) -> Result<()> {
        self.last_commit = Instant::now();
        if self.batch.is_empty() && self.existing_updates.is_empty() {
            return Ok(());
        }
        for dir in std::mem::take(&mut self.pending_dirs) {
            fsync_dir(&dir)?;
        }
        let batch = std::mem::take(&mut self.batch);
        let existing_updates = std::mem::take(&mut self.existing_updates);

        let delta = self.vault.change(|e| {
            let mut delta = CommitDelta::default();
            for (job, staged) in &batch {
                let f = NewFile {
                    size: staged.size,
                    modified_ms: job.modified_ms,
                    blob: staged.id,
                    key: staged.wrapped_key.clone(),
                    padded: true,
                };
                let id = match job.replaces {
                    Some(id) => {
                        e.replace_file_content(&id, f)?;
                        delta.replaced += 1;
                        id
                    }
                    None => e.add_file(&job.parent, &job.name, f, OnConflict::Rename)?.0,
                };
                if let Some(taken_ms) = job.taken_ms {
                    e.update_record(&id, |r| {
                        if r.taken.is_none() {
                            r.taken = Some(taken_ms);
                        }
                    })?;
                    delta.taken_from_metadata += 1;
                }
                if job.favorite {
                    e.set_favorite(&[id], true)?;
                    delta.favorites_set += 1;
                }
                for album_name in &job.albums {
                    let album_id = match e.find_album(album_name) {
                        Some(aid) => aid,
                        None => {
                            delta.albums_created += 1;
                            e.create_album(album_name)?
                        }
                    };
                    delta.album_items_created += e.album_add(&album_id, &[id])? as u64;
                }
                if job.from_export {
                    if job.metadata_matched {
                        delta.metadata_matched += 1;
                    } else {
                        delta.metadata_missing += 1;
                    }
                    delta.duplicates_merged += job.duplicates_merged;
                }
                delta.files += 1;
                delta.bytes += staged.size;
            }

            for upd in &existing_updates {
                if let Some(taken_ms) = upd.taken_ms
                    && e.record(&upd.id).is_some_and(|r| r.taken.is_none())
                {
                    e.update_record(&upd.id, |r| r.taken = Some(taken_ms))?;
                    delta.taken_from_metadata += 1;
                }
                if upd.favorite && e.record(&upd.id).is_some_and(|r| r.favorite.is_none()) {
                    e.set_favorite(&[upd.id], true)?;
                    delta.favorites_set += 1;
                }
                for album_name in &upd.albums {
                    let album_id = match e.find_album(album_name) {
                        Some(aid) => aid,
                        None => {
                            delta.albums_created += 1;
                            e.create_album(album_name)?
                        }
                    };
                    delta.album_items_created += e.album_add(&album_id, &[upd.id])? as u64;
                }
            }
            Ok::<_, kerosene_client::Error>(delta)
        })?;

        for (job, _) in batch {
            self.reserved.remove(&(job.parent, job.name));
        }
        self.report.files += delta.files;
        self.report.bytes += delta.bytes;
        self.report.replaced += delta.replaced;
        self.report.metadata_matched += delta.metadata_matched;
        self.report.metadata_missing += delta.metadata_missing;
        self.report.duplicates_merged += delta.duplicates_merged;
        self.report.albums_created += delta.albums_created;
        self.report.album_items_created += delta.album_items_created;
        self.report.favorites_set += delta.favorites_set;
        self.report.taken_from_metadata += delta.taken_from_metadata;

        self.commits += 1;
        if self
            .policy
            .stop_after_commits
            .is_some_and(|limit| self.commits >= limit)
        {
            self.stopped_early = true;
        }
        Ok(())
    }
}

#[derive(Default)]
struct CommitDelta {
    files: u64,
    bytes: u64,
    replaced: u64,
    metadata_matched: u64,
    metadata_missing: u64,
    duplicates_merged: u64,
    albums_created: u64,
    album_items_created: u64,
    favorites_set: u64,
    taken_from_metadata: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{OpenOptions, Unlock, verify};
    use kerosene_crypto::{KdfParams, Password, testing};
    use std::sync::atomic::{AtomicU32, Ordering};

    fn scratch(name: &str) -> PathBuf {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "kerosene-import-crash-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn open_opts(dir: &Path) -> OpenOptions {
        OpenOptions {
            seen_dir: Some(dir.join("seen")),
            enforce_kdf_floor: false,
            accept_older_state: false,
        }
    }

    /// Two photos of one name, size and time in one export: the first is
    /// committed before the second is looked up, and must not hide it.
    #[test]
    fn committed_photo_does_not_hide_another_of_its_name() {
        let dir = scratch("same-name");
        let pw = Password::new("pw").unwrap();
        let kdf: KdfParams = testing::insecure_params(256, 1, 1).unwrap();
        let mut v = Vault::init(&dir.join("data"), &pw, kdf, &open_opts(&dir))
            .unwrap()
            .0;
        let time = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let put = |year: &str, name: &str, bytes: &[u8]| {
            let folder = dir.join(format!("takeout/Google Photos/Photos from {year}"));
            fs::create_dir_all(&folder).unwrap();
            fs::write(folder.join(name), bytes).unwrap();
            let f = File::options().write(true).open(folder.join(name)).unwrap();
            f.set_modified(time).unwrap();
        };
        put("2019", "DSC00001.ARW", &[1; 4096]);
        // More files than the queue holds, so the first is done by then.
        for i in 0..12usize {
            put("2020", &format!("F{i:02}.jpg"), &vec![1; 10 + i]);
        }
        put("2023", "DSC00001.ARW", &[2; 4096]);

        let photos_root = v.tree().photos_root();
        let opts = ImportOptions {
            workers: 1,
            replace: false,
        };
        let policy = CommitPolicy {
            max_files: 1,
            stop_after_commits: None,
        };
        let src = dir.join("takeout");
        for (files, skipped) in [(14, 0), (0, 14)] {
            let r = import_inner(&mut v, &[&src], photos_root, opts, policy, &mut |_| {}).unwrap();
            assert_eq!((r.files, r.skipped_existing), (files, skipped));
        }
        assert!(verify(&v, true, 2, &mut |_, _| {}).unwrap().is_ok());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Simulates a crash right after the first batch commit during a Takeout
    /// import with albums, then reopens the vault and resumes.
    #[test]
    fn crash_between_commits_finishes_albums_on_resume() {
        let dir = scratch("between-commits");
        let pw = Password::new("pw").unwrap();
        let kdf: KdfParams = testing::insecure_params(256, 1, 1).unwrap();
        let mut v = Vault::init(&dir.join("data"), &pw, kdf, &open_opts(&dir))
            .unwrap()
            .0;

        // Build a 6-photo Takeout tree across a year folder and two albums,
        // with one photo duplicated across the year folder and both albums.
        let gp = dir.join("takeout/Takeout/Google Photos");
        let year = gp.join("Photos from 2023");
        let alb1 = gp.join("Summer Trip");
        let alb2 = gp.join("Best Shots");
        fs::create_dir_all(&year).unwrap();
        fs::create_dir_all(&alb1).unwrap();
        fs::create_dir_all(&alb2).unwrap();
        fs::write(alb1.join("metadata.json"), r#"{"title": "Summer 2023"}"#).unwrap();

        for i in 1..=6u8 {
            let bytes = vec![0xFF, 0xD8, 0xFF, 0xE0, i, i.wrapping_mul(17), 0xFF, 0xD9];
            let name = format!("IMG_000{i}.jpg");
            let sidecar = format!(
                r#"{{"title":"{name}","photoTakenTime":{{"timestamp":"{}"}},"favorited":{}}}"#,
                1_689_400_000 + i64::from(i) * 3600,
                i % 2 == 0
            );
            fs::write(year.join(&name), &bytes).unwrap();
            fs::write(year.join(format!("{name}.json")), &sidecar).unwrap();
            if i <= 4 {
                fs::write(alb1.join(&name), &bytes).unwrap();
            }
            if i >= 3 {
                fs::write(alb2.join(&name), &bytes).unwrap();
            }
        }

        let photos_root = v.tree().photos_root();
        let src = dir.join("takeout");
        let opts = ImportOptions {
            workers: 1,
            replace: false,
        };

        // Crash right after commit #1 (2 files committed, 4 left).
        let partial = import_inner(
            &mut v,
            &[src.as_path()],
            photos_root,
            opts,
            CommitPolicy {
                max_files: 2,
                stop_after_commits: Some(1),
            },
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(partial.files, 2);
        drop(v);

        // Reopen (orphan staged blobs from in-flight workers are cleaned up).
        let mut v = Vault::open(&dir.join("data"), Unlock::Password(&pw), &open_opts(&dir)).unwrap();
        assert!(verify(&v, true, 2, &mut |_, _| {}).unwrap().is_ok());

        // Resume to completion.
        let resumed = import(&mut v, &src, photos_root, opts, &mut |_| {}).unwrap();
        assert_eq!(resumed.files, 4);
        assert!(resumed.skipped_existing >= 2);

        // Check final state: 6 unique photos, 2 albums with exact memberships, 3 favorites.
        assert_eq!(v.tree().children(&photos_root).len(), 6);
        let albums = v.tree().albums();
        assert_eq!(albums.len(), 2);
        let summer = albums.iter().find(|(_, e)| e.name() == "Summer 2023").unwrap().0;
        let best = albums.iter().find(|(_, e)| e.name() == "Best Shots").unwrap().0;
        assert_eq!(v.tree().album_photos(&summer).len(), 4);
        assert_eq!(v.tree().album_photos(&best).len(), 4);
        let favs = v
            .tree()
            .children(&photos_root)
            .into_iter()
            .filter(|(_, e)| e.record.favorite.is_some())
            .count();
        assert_eq!(favs, 3);
        assert!(verify(&v, true, 2, &mut |_, _| {}).unwrap().is_ok());

        // A third run changes nothing at all.
        let seq_before = v.tree().seq();
        let again = import(&mut v, &src, photos_root, opts, &mut |_| {}).unwrap();
        assert_eq!(again.files, 0);
        assert_eq!(again.albums_created, 0);
        assert_eq!(again.album_items_created, 0);
        assert_eq!(again.favorites_set, 0);
        assert_eq!(again.duplicates_merged, 0);
        assert_eq!(again.taken_from_metadata, 0);
        assert!(again.time_zone.is_none());
        assert_eq!(v.tree().seq(), seq_before);
    }
}
