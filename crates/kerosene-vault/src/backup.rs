//! Signed online backups with generations, pruning, verification and restore
//! (FORMAT.md section 17).
//!
//! Layout of a backup directory:
//! ```text
//! DEST/
//!   blobs/<h[0..2]>/<h[2..4]>/<h>     shared ciphertext blobs across generations
//!   staging/                          temporary copies during backup
//!   vault.lock                        flock held while writing or pruning
//!   snapshots/
//!     <counter>/
//!       vault.header                  snapshot vault header
//!       index.db                      SQLCipher snapshot (SQLite backup API)
//!       vault.roster                  (when devices are enrolled)
//!       devices.auth                  (when devices are enrolled)
//!       manifest                      177-byte BackupManifest (FORMAT.md 17.3)
//!       manifest.sig                  3,373-byte hybrid signature (when signed)
//!       blobs -> ../../blobs          best-effort symlink so opening works directly
//! ```
//!
//! Everything copied is ciphertext or public authenticated metadata; no
//! plaintext passes through the backup or restore path.

use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use kerosene_client::Tree;
use kerosene_crypto::secret::SecretBuf;
use kerosene_crypto::{
    BackupManifest, BlobId, CHUNK_SIZE, HybridSignature, NodeId, VaultHeader, VaultKeys, VaultSignPublicKey,
    check_sealed_roster, hash_blob_list,
};
use sha2::{Digest, Sha256};

use crate::blobs::{BlobReader, BlobStore};
use crate::devices::{DeviceAuthEntry, read_auth_table, read_roster, write_roster_and_auth};
use crate::error::IoContext;
use crate::fsutil::{
    VaultOwner, create_private_owned, fsync_dir, is_empty_or_missing, is_within, mkdir_private,
    mkdir_private_owned, reject_symlink_or_non_dir, write_atomic_owned, write_public_atomic_owned,
};
use crate::seen::Seen;
use crate::store::{
    Snapshot, Store, referenced_blobs_with_len_from_db, snapshot_from_db, write_snapshot_index_from_feed,
};
use crate::vault::{HEADER, INDEX, Unlock, Vault, now_ms, os_rng, take_lock};
use crate::{Error, Result, schema};

/// Default number of generations retained by backup pruning (FORMAT.md 17.5).
pub const DEFAULT_KEEP_GENERATIONS: usize = 7;
/// Subdirectory holding numbered generation snapshots.
pub const SNAPSHOTS_DIR: &str = "snapshots";
/// 177-byte manifest body file inside each generation directory.
pub const MANIFEST_FILE: &str = "manifest";
/// 3,373-byte hybrid signature file inside each signed generation directory.
pub const MANIFEST_SIG_FILE: &str = "manifest.sig";

/// Counts and outcome of a backup run.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BackupReport {
    /// State counter of the snapshot written or verified up to date.
    pub counter: u64,
    /// True if `manifest.sig` is present on this generation.
    pub signed: bool,
    /// True if a generation at `counter` with the same header was already signed.
    pub already_present: bool,
    /// Blobs copied in this run.
    pub copied: u64,
    /// Bytes of ciphertext copied.
    pub copied_bytes: u64,
    /// Blobs already present in the target.
    pub unchanged: u64,
    /// Target blobs removed because no kept generation references them.
    pub pruned: u64,
    /// Older generations removed to stay within the keep limit.
    pub pruned_generations: u64,
}

/// Summary of one generation directory under `DEST/snapshots/<counter>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupGeneration {
    /// State counter (matches both directory name and `manifest.state_counter`).
    pub counter: u64,
    /// Creation time from `manifest.created` (Unix milliseconds).
    pub created: i64,
    /// True if `manifest.sig` exists and has valid hybrid signature length.
    pub signed: bool,
    /// Parsed 177-byte manifest body.
    pub manifest: BackupManifest,
    /// Path to `DEST/snapshots/<counter>`.
    pub path: PathBuf,
}

/// Options for [`verify_backup`].
#[derive(Debug, Clone)]
pub struct BackupVerifyOptions<'a> {
    /// Decrypt and authenticate every chunk of every blob and run SQLCipher integrity checks.
    pub deep: bool,
    /// Parallel worker threads for blob checking.
    pub workers: usize,
    /// Seen-state directory for rollback checks against the newest generation.
    pub seen_dir: Option<&'a Path>,
    /// Enforce the 256 MiB / 1-lane Argon2id floor.
    pub enforce_kdf_floor: bool,
    /// Accept a backup whose counter is older than what `seen_dir` remembers.
    pub allow_older: bool,
}

impl Default for BackupVerifyOptions<'_> {
    fn default() -> Self {
        BackupVerifyOptions {
            deep: false,
            workers: 4,
            seen_dir: None,
            enforce_kdf_floor: true,
            allow_older: false,
        }
    }
}

/// Result of verifying a backup directory or a single generation.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BackupVerifyReport {
    /// Number of generations checked.
    pub generations: usize,
    /// Highest verified state counter.
    pub newest_counter: u64,
    /// Number of unique blobs checked across all checked generations.
    pub blobs_checked: u64,
    /// Plaintext bytes verified (deep) or accounted for (quick).
    pub bytes: u64,
    /// Whether `--deep` full chunk decryption was performed.
    pub deep: bool,
    /// Index integrity problems found (non-zero fails verification).
    pub index_problems: usize,
    /// Broken tree rules.
    pub rule_problems: Vec<&'static str>,
    /// Nodes whose blob or derivative is missing.
    pub missing: Vec<NodeId>,
    /// Nodes whose blob or derivative is truncated, wrong length, or fails authentication.
    pub damaged: Vec<NodeId>,
}

impl BackupVerifyReport {
    /// True when every check passed.
    pub fn is_ok(&self) -> bool {
        self.index_problems == 0
            && self.rule_problems.is_empty()
            && self.missing.is_empty()
            && self.damaged.is_empty()
    }
}

/// Options for [`restore_backup`].
#[derive(Debug, Clone)]
pub struct RestoreOptions<'a> {
    /// Decrypt and verify every chunk before restoring (otherwise quick verification).
    pub deep: bool,
    /// Worker threads for verification.
    pub workers: usize,
    /// Seen-state directory for rollback enforcement and updating.
    pub seen_dir: Option<&'a Path>,
    /// Enforce the 256 MiB / 1-lane Argon2id floor.
    pub enforce_kdf_floor: bool,
    /// Allow restoring a generation older than the highest counter in `seen_dir`.
    pub allow_older: bool,
}

impl Default for RestoreOptions<'_> {
    fn default() -> Self {
        RestoreOptions {
            deep: false,
            workers: 4,
            seen_dir: None,
            enforce_kdf_floor: true,
            allow_older: false,
        }
    }
}

/// Result of [`restore_backup`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RestoreReport {
    /// State counter restored.
    pub counter: u64,
    /// Number of blobs copied into the restored vault.
    pub blobs: u64,
    /// Total ciphertext bytes copied.
    pub bytes: u64,
}

// ===========================================================================
// Offline and online backups
// ===========================================================================

/// Backs `vault` up into `dest` (signed, keeping [`DEFAULT_KEEP_GENERATIONS`]
/// generations).
pub fn backup(
    vault: &mut Vault,
    dest: &Path,
    progress: &mut dyn FnMut(&BackupReport),
) -> Result<BackupReport> {
    backup_with_keep(vault, dest, DEFAULT_KEEP_GENERATIONS, progress)
}

/// Like [`backup`], with an explicit generation keep count (minimum 1).
pub fn backup_with_keep(
    vault: &mut Vault,
    dest: &Path,
    keep: usize,
    progress: &mut dyn FnMut(&BackupReport),
) -> Result<BackupReport> {
    let keep = keep.max(1);
    let state_digest = *vault.tree().state_digest();
    let keys = vault.keys_shared();
    snapshot_store_single(vault.store(), dest, keep, Some((&keys, state_digest)), progress)
}

/// Takes a consistent online snapshot of a running server's [`Store`] into
/// `dest` using a two-pass strategy:
/// 1. Pre-copy missing blobs without holding `store_mutex`, so uploads and
///    reads are not stalled on initial backups.
/// 2. Acquire `store_mutex` for the atomic SQLite backup API snapshot and any
///    newly committed delta blobs.
/// 3. Write an unsigned manifest (the server never holds `M`), install
///    `snapshots/<counter>` atomically, and prune old generations and
///    unreferenced blobs outside `store_mutex`.
pub fn backup_store_online(
    store_mutex: &Mutex<Store>,
    dest: &Path,
    keep: usize,
    progress: &mut dyn FnMut(&BackupReport),
) -> Result<BackupReport> {
    let keep = keep.max(1);
    let mut report = BackupReport::default();

    // Pass 1: brief lock to gather vault identity, directory, server key, and
    // current blob list for lock-free pre-copying.
    let (vault_id, src_dir, server_key, initial_blobs) = {
        let store = store_mutex.lock().unwrap_or_else(|e| e.into_inner());
        (
            store.header().vault_id(),
            store.dir().to_path_buf(),
            SecretBuf::from_slice(store.server_key().as_slice())?,
            store.referenced_blobs_with_len()?,
        )
    };

    prepare_dest(dest, &src_dir, &vault_id)?;
    let owner = dest_owner(dest)?;
    let _lock = take_lock(dest, owner)?;
    let target = BlobStore::with_owner(dest, owner);
    target.create_dirs()?;
    target.clear_staging(&Default::default())?;
    let snaps_dir = dest.join(SNAPSHOTS_DIR);
    mkdir_private_owned(&snaps_dir, owner)?;
    cleanup_temp_snapshots(&snaps_dir);

    // Pre-copy blobs without holding `store_mutex`. A blob deleted concurrently
    // before Pass 2 is harmlessly skipped (`ignore_missing = true`).
    let src_blobs = BlobStore::new(&src_dir);
    copy_missing_blobs(&src_blobs, &target, &initial_blobs, true, &mut report, progress)?;

    // Pass 2: hold `store_mutex` for the consistent SQLite snapshot + delta blobs.
    let tmp_dir = snaps_dir.join(format!(".tmp-{}", os_rng_u64()));
    mkdir_private_owned(&tmp_dir, owner)?;
    let pass2 = (|| -> Result<Pass2Outcome> {
        let store = store_mutex.lock().unwrap_or_else(|e| e.into_inner());
        let seq = store.seq()?;
        if seq == 0 {
            return Err(Error::Refused("vault has no state to back up"));
        }
        let header = store.header().clone();
        let header_bytes = header.to_bytes();
        let header_sha: [u8; 32] = Sha256::digest(header_bytes.as_bytes()).into();

        // Do not overwrite an existing generation (signed or pending) at the
        // same (seq, header_sha256): nothing in the vault changed, and
        // rewriting a pending manifest would change `created` under a client
        // currently signing it.
        let final_dir = snaps_dir.join(seq.to_string());
        if let Ok(existing) = read_generation_dir(&final_dir, seq)
            && existing.manifest.header_sha256 == header_sha
        {
            return Ok(Pass2Outcome::AlreadyPresent {
                counter: seq,
                signed: existing.signed,
                unchanged: existing.manifest.blob_count,
            });
        }

        let blobs = store.referenced_blobs_with_len()?;
        copy_missing_blobs(&src_blobs, &target, &blobs, false, &mut report, progress)?;

        let tmp_index = tmp_dir.join(INDEX);
        create_private_owned(&tmp_index, owner).ctx("create index snapshot")?;
        store.snapshot_index_to(&tmp_index)?;
        let roster = if let Some(digest) = header.roster_digest()
            && let Some(raw) = read_roster(store.dir())?
        {
            let ct = check_sealed_roster(&raw, &digest.hash)?;
            let auth = read_auth_table(store.dir())?;
            Some((ct, auth))
        } else {
            None
        };
        Ok(Pass2Outcome::Captured(Box::new(CapturedSnapshot {
            seq,
            header,
            header_bytes,
            header_sha,
            blobs,
            roster,
        })))
    })();

    let captured = match pass2 {
        Ok(Pass2Outcome::AlreadyPresent {
            counter,
            signed,
            unchanged,
        }) => {
            let _ = remove_snapshot_dir(&tmp_dir);
            report.counter = counter;
            report.signed = signed;
            report.already_present = true;
            report.unchanged = unchanged;
            progress(&report);
            return Ok(report);
        }
        Ok(Pass2Outcome::Captured(c)) => *c,
        Err(e) => {
            let _ = remove_snapshot_dir(&tmp_dir);
            return Err(e);
        }
    };

    // Pass 3: finalize snapshot files, manifest, atomic install, and prune.
    let CapturedSnapshot {
        seq,
        header,
        header_bytes,
        header_sha,
        blobs,
        roster,
    } = captured;
    let res = finalize_snapshot(
        dest,
        &snaps_dir,
        &tmp_dir,
        seq,
        &header,
        &header_bytes,
        header_sha,
        &blobs,
        roster,
        None,
        keep,
        server_key.as_slice(),
        owner,
        &mut report,
    );
    if res.is_err() {
        let _ = remove_snapshot_dir(&tmp_dir);
    }
    res?;
    progress(&report);
    Ok(report)
}

struct CapturedSnapshot {
    seq: u64,
    header: VaultHeader,
    header_bytes: kerosene_crypto::Ciphertext,
    header_sha: [u8; 32],
    blobs: Vec<(BlobId, u64)>,
    roster: Option<(kerosene_crypto::Ciphertext, Vec<DeviceAuthEntry>)>,
}

enum Pass2Outcome {
    AlreadyPresent {
        counter: u64,
        signed: bool,
        unchanged: u64,
    },
    Captured(Box<CapturedSnapshot>),
}

fn snapshot_store_single(
    store: &Store,
    dest: &Path,
    keep: usize,
    signing: Option<(&VaultKeys, [u8; 32])>,
    progress: &mut dyn FnMut(&BackupReport),
) -> Result<BackupReport> {
    let vault_id = store.header().vault_id();
    prepare_dest(dest, store.dir(), &vault_id)?;
    let owner = dest_owner(dest)?;
    let _lock = take_lock(dest, owner)?;
    let target = BlobStore::with_owner(dest, owner);
    target.create_dirs()?;
    target.clear_staging(&Default::default())?;
    let snaps_dir = dest.join(SNAPSHOTS_DIR);

    let mut report = BackupReport::default();
    mkdir_private_owned(&snaps_dir, owner)?;
    cleanup_temp_snapshots(&snaps_dir);

    let seq = store.seq()?;
    if seq == 0 {
        return Err(Error::Refused("vault has no state to back up"));
    }
    let header = store.header().clone();
    let header_bytes = header.to_bytes();
    let header_sha: [u8; 32] = Sha256::digest(header_bytes.as_bytes()).into();

    let final_dir = snaps_dir.join(seq.to_string());
    if let Ok(existing) = read_generation_dir(&final_dir, seq)
        && existing.signed
        && existing.manifest.header_sha256 == header_sha
    {
        report.counter = seq;
        report.signed = true;
        report.already_present = true;
        report.unchanged = existing.manifest.blob_count;
        let (pruned_gens, pruned_blobs) = prune_generations(dest, keep, store.server_key().as_slice())?;
        report.pruned_generations = pruned_gens;
        report.pruned = pruned_blobs;
        progress(&report);
        return Ok(report);
    }

    let blobs = store.referenced_blobs_with_len()?;
    copy_missing_blobs(store.blobs(), &target, &blobs, false, &mut report, progress)?;

    let tmp_dir = snaps_dir.join(format!(".tmp-{}", os_rng_u64()));
    mkdir_private_owned(&tmp_dir, owner)?;
    let res = (|| -> Result<()> {
        let tmp_index = tmp_dir.join(INDEX);
        create_private_owned(&tmp_index, owner).ctx("create index snapshot")?;
        store.snapshot_index_to(&tmp_index)?;
        let roster = if let Some(digest) = header.roster_digest()
            && let Some(raw) = read_roster(store.dir())?
        {
            let ct = check_sealed_roster(&raw, &digest.hash)?;
            let auth = read_auth_table(store.dir())?;
            Some((ct, auth))
        } else {
            None
        };
        finalize_snapshot(
            dest,
            &snaps_dir,
            &tmp_dir,
            seq,
            &header,
            &header_bytes,
            header_sha,
            &blobs,
            roster,
            signing,
            keep,
            store.server_key().as_slice(),
            owner,
            &mut report,
        )
    })();
    if res.is_err() {
        let _ = remove_snapshot_dir(&tmp_dir);
    }
    res?;
    progress(&report);
    Ok(report)
}

/// Writes a signed backup generation into `dest` from data pulled over HTTPS
/// (`kerosene backup DEST --url URL`).
#[allow(clippy::too_many_arguments)]
pub fn write_remote_backup(
    dest: &Path,
    keep: usize,
    header: &VaultHeader,
    roster: Option<&[u8]>,
    auth: &[DeviceAuthEntry],
    snap: &Snapshot,
    keys: &VaultKeys,
    state_digest: [u8; 32],
    fetch_blob: &mut dyn FnMut(&BlobId, &mut File) -> Result<()>,
    progress: &mut dyn FnMut(&BackupReport),
) -> Result<BackupReport> {
    let keep = keep.max(1);
    let vault_id = header.vault_id();
    let server_key = keys.server_key()?;
    if dest.join(SNAPSHOTS_DIR).exists() {
        check_dest_vault_id(dest, &vault_id)?;
    } else if !is_empty_or_missing(dest)? {
        return Err(Error::NotEmpty);
    }
    mkdir_private(dest)?;
    let owner = dest_owner(dest)?;
    let _lock = take_lock(dest, owner)?;
    let target = BlobStore::with_owner(dest, owner);
    target.create_dirs()?;
    target.clear_staging(&Default::default())?;
    let snaps_dir = dest.join(SNAPSHOTS_DIR);

    let mut report = BackupReport::default();
    mkdir_private_owned(&snaps_dir, owner)?;
    cleanup_temp_snapshots(&snaps_dir);

    if snap.seq == 0 {
        return Err(Error::Refused("vault has no state to back up"));
    }

    let mut blobs = Vec::new();
    for n in &snap.nodes {
        if let Some(b) = &n.blob {
            blobs.push((b.id, b.len));
        }
        for d in &n.derivatives {
            blobs.push((d.blob.id, d.blob.len));
        }
    }

    let mut rng = os_rng();
    let mut shards = BTreeSet::new();
    for &(id, expected_len) in &blobs {
        if fs::metadata(target.path(&id)).is_ok_and(|m| m.len() == expected_len) {
            report.unchanged += 1;
            continue;
        }
        target.remove(&id)?;
        let tmp = target.new_part_path(&mut rng)?;
        let mut file = create_private_owned(&tmp, owner).ctx("create remote backup blob")?;
        if let Err(e) = fetch_blob(&id, &mut file) {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        let got_len = file.metadata().ctx("stat downloaded backup blob")?.len();
        if got_len != expected_len {
            let _ = fs::remove_file(&tmp);
            return Err(Error::Corrupt("downloaded blob length does not match index"));
        }
        file.sync_all().ctx("fsync downloaded backup blob")?;
        drop(file);
        shards.insert(target.commit(&tmp, &id)?);
        report.copied += 1;
        report.copied_bytes += got_len;
        if report.copied.is_multiple_of(64) {
            progress(&report);
        }
    }
    for dir in shards {
        fsync_dir(&dir)?;
    }

    let header_bytes = header.to_bytes();
    let header_sha: [u8; 32] = Sha256::digest(header_bytes.as_bytes()).into();
    let tmp_dir = snaps_dir.join(format!(".tmp-{}", os_rng_u64()));
    mkdir_private_owned(&tmp_dir, owner)?;
    let res = (|| -> Result<()> {
        let tmp_index = tmp_dir.join(INDEX);
        create_private_owned(&tmp_index, owner).ctx("create index snapshot")?;
        write_snapshot_index_from_feed(&tmp_index, server_key.as_slice(), snap)?;
        let roster_pair = if let Some(digest) = header.roster_digest()
            && let Some(raw) = roster
        {
            Some((check_sealed_roster(raw, &digest.hash)?, auth.to_vec()))
        } else {
            None
        };
        finalize_snapshot(
            dest,
            &snaps_dir,
            &tmp_dir,
            snap.seq,
            header,
            &header_bytes,
            header_sha,
            &blobs,
            roster_pair,
            Some((keys, state_digest)),
            keep,
            server_key.as_slice(),
            owner,
            &mut report,
        )
    })();
    if res.is_err() {
        let _ = remove_snapshot_dir(&tmp_dir);
    }
    res?;
    progress(&report);
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn finalize_snapshot(
    dest: &Path,
    snaps_dir: &Path,
    tmp_dir: &Path,
    seq: u64,
    header: &VaultHeader,
    header_bytes: &kerosene_crypto::Ciphertext,
    header_sha: [u8; 32],
    blobs: &[(BlobId, u64)],
    roster: Option<(kerosene_crypto::Ciphertext, Vec<DeviceAuthEntry>)>,
    signing: Option<(&VaultKeys, [u8; 32])>,
    keep: usize,
    server_key: &[u8],
    owner: Option<VaultOwner>,
    report: &mut BackupReport,
) -> Result<()> {
    let index_path = tmp_dir.join(INDEX);
    File::open(&index_path)
        .and_then(|f| f.sync_all())
        .ctx("fsync index snapshot")?;
    for stale in ["-wal", "-shm", "-journal"] {
        let _ = fs::remove_file(tmp_dir.join(format!("{INDEX}{stale}")));
    }
    if let Some((ct, auth)) = roster {
        write_roster_and_auth(tmp_dir, &ct, &auth, owner)?;
    }
    write_atomic_owned(tmp_dir, HEADER, header_bytes, owner)?;

    let index_sha = sha256_file(&index_path)?;
    let (blob_count, blobs_sha256) = hash_blob_list(blobs)?;
    let roster_version = header.roster_digest().map_or(0, |d| d.version);
    let state_digest = signing.map_or([0u8; 32], |(_, d)| d);
    let manifest = BackupManifest {
        vault_id: header.vault_id(),
        created: now_ms(),
        state_counter: seq,
        state_digest,
        roster_version,
        header_sha256: header_sha,
        index_sha256: index_sha,
        blob_count,
        blobs_sha256,
    };
    write_public_atomic_owned(tmp_dir, MANIFEST_FILE, &manifest.to_bytes(), owner)?;
    if let Some((keys, _)) = signing {
        let epoch = header.vault_sign_key().map_or(1, |k| k.epoch);
        let kp = keys.vault_sign_keypair(epoch)?;
        let sig = kp.sign_manifest(&manifest)?;
        write_public_atomic_owned(tmp_dir, MANIFEST_SIG_FILE, &sig.to_bytes(), owner)?;
        report.signed = true;
    }

    // Best-effort relative symlink so opening/serving `snapshots/<counter>`
    // finds the shared `blobs/` directly on filesystems that support symlinks.
    // Its own owner does not matter: nothing checks it, and the directory's
    // owner can replace or remove it.
    let _ = std::os::unix::fs::symlink("../../blobs", tmp_dir.join("blobs"));
    fsync_dir(tmp_dir)?;

    let final_dir = snaps_dir.join(seq.to_string());
    if final_dir.exists() {
        let old_tmp = snaps_dir.join(format!(".old-{seq}-{}", os_rng_u64()));
        fs::rename(&final_dir, &old_tmp).ctx("rotate existing snapshot")?;
        if let Err(e) = fs::rename(tmp_dir, &final_dir) {
            let _ = fs::rename(&old_tmp, &final_dir);
            return Err(Error::Io {
                context: "install snapshot",
                source: e,
            });
        }
        let _ = remove_snapshot_dir(&old_tmp);
    } else {
        fs::rename(tmp_dir, &final_dir).ctx("install snapshot")?;
    }
    fsync_dir(snaps_dir)?;

    report.counter = seq;
    let (pruned_gens, pruned_blobs) = prune_generations(dest, keep, server_key)?;
    report.pruned_generations = pruned_gens;
    report.pruned = pruned_blobs;
    Ok(())
}

/// Lists all valid generation directories under `dest/snapshots/`, sorted
/// ascending by state counter. Returns an empty vector if `dest/snapshots`
/// does not exist yet.
pub fn list_generations(dest: &Path) -> Result<Vec<BackupGeneration>> {
    let snaps_dir = dest.join(SNAPSHOTS_DIR);
    let entries = match fs::read_dir(&snaps_dir) {
        Ok(e) => e,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(Error::Io {
                context: "read snapshots directory",
                source: e,
            });
        }
    };
    let mut gens = Vec::new();
    for entry in entries {
        let entry = entry.ctx("read snapshots directory")?;
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if s.starts_with('.') {
            continue;
        }
        let Ok(counter) = s.parse::<u64>() else {
            continue;
        };
        if !entry.path().is_dir() {
            continue;
        }
        if let Ok(g) = read_generation_dir(&entry.path(), counter) {
            gens.push(g);
        }
    }
    gens.sort_by_key(|g| g.counter);
    Ok(gens)
}

/// Returns manifests of generations in `dest/snapshots/` that are not yet
/// signed (`manifest.sig` absent), sorted ascending by counter.
pub fn pending_manifests(dest: &Path) -> Result<Vec<BackupManifest>> {
    Ok(list_generations(dest)?
        .into_iter()
        .filter(|g| !g.signed)
        .map(|g| g.manifest)
        .collect())
}

/// Reads a pending generation's `vault.header` and records `Snapshot` so a
/// client can verify and sign a snapshot taken at an earlier state counter.
pub fn read_generation_for_signing(
    dest: &Path,
    counter: u64,
    server_key: &[u8],
) -> Result<(Vec<u8>, Snapshot)> {
    let dir = dest.join(SNAPSHOTS_DIR).join(counter.to_string());
    if !dir.is_dir() {
        return Err(Error::NotFound);
    }
    let header_bytes = fs::read(dir.join(HEADER)).ctx("read snapshot header")?;
    let db = schema::open_readonly(&dir.join(INDEX), server_key)?;
    let snap = snapshot_from_db(&db, 0)?;
    Ok((header_bytes, snap))
}

/// Finalizes and attaches a client-produced hybrid signature to an unsigned
/// generation in `dest/snapshots/<counter>/`.
///
/// The server checks that `verify_key` verifies `signature` over the finalized
/// manifest (with `state_digest` filled in and all server-recorded fields kept
/// verbatim) before writing `manifest` and `manifest.sig` atomically.
pub fn sign_pending_generation(
    dest: &Path,
    counter: u64,
    state_digest: [u8; 32],
    signature: &HybridSignature,
    verify_key: &VaultSignPublicKey,
) -> Result<BackupManifest> {
    let owner = dest_owner(dest)?;
    let _lock = take_lock(dest, owner)?;
    let dir = dest.join(SNAPSHOTS_DIR).join(counter.to_string());
    if !dir.is_dir() {
        return Err(Error::NotFound);
    }
    if owner.is_some() {
        reject_symlink_or_non_dir(&dest.join(SNAPSHOTS_DIR))?;
        reject_symlink_or_non_dir(&dir)?;
    }
    let g = read_generation_dir(&dir, counter)?;
    if g.signed {
        // Idempotent if already signed with the same digest.
        if g.manifest.state_digest == state_digest {
            return Ok(g.manifest);
        }
        return Err(Error::Refused("backup generation is already signed"));
    }
    let mut finalized = g.manifest;
    finalized.state_digest = state_digest;
    verify_key.verify_manifest(&finalized, signature)?;
    write_public_atomic_owned(&dir, MANIFEST_FILE, &finalized.to_bytes(), owner)?;
    write_public_atomic_owned(&dir, MANIFEST_SIG_FILE, &signature.to_bytes(), owner)?;
    Ok(finalized)
}

// ===========================================================================
// Verification and Restore (FORMAT.md 17.4–17.5)
// ===========================================================================

/// Verifies a backup directory (`DEST`, checking all generations and checking
/// the newest against `seen.rs`) or a single generation (`DEST/snapshots/<N>`).
///
/// Order of checks per generation:
/// 1. Manifest structure and directory counter match.
/// 2. `vault.header` hash matches `manifest.header_sha256`; unlock authenticates
///    `header_mac` and re-derives slot 8 from `M`.
/// 3. Hybrid signature (`manifest.sig`, both Ed25519 and ML-DSA-65).
/// 4. Anti-rollback counter, roster version, and same-counter digest against
///    `seen.rs` (on the newest generation, or on the named generation unless
///    `opts.allow_older`).
/// 5. `index.db` hash matches `manifest.index_sha256`, opens with `K_server`,
///    all sealed records and state digest match `manifest.state_digest`, and
///    sorted `(blob_id, file_length)` list matches `manifest.blobs_sha256`.
/// 6. Every blob file exists in `DEST/blobs/`, matches its length and 28-byte
///    header, and with `opts.deep` every chunk decrypts and authenticates.
pub fn verify_backup(
    target: &Path,
    unlock: Unlock<'_>,
    opts: &BackupVerifyOptions<'_>,
    progress: &mut (dyn FnMut(u64, u64) + Send),
) -> Result<BackupVerifyReport> {
    let (blobs_root, gen_dirs) = resolve_verify_target(target)?;
    if gen_dirs.is_empty() {
        return Err(Error::Corrupt("no backup generations found"));
    }

    // Unlock using the newest generation first so we have `VaultKeys` once
    // (avoiding redundant Argon2id derivations across generations).
    let newest_dir = &gen_dirs[gen_dirs.len() - 1];
    let newest_header_bytes = fs::read(newest_dir.1.join(HEADER)).ctx("read backup vault header")?;
    let newest_header = VaultHeader::parse(&newest_header_bytes)?;
    let vault_id = newest_header.vault_id();
    let seen = opts.seen_dir.map(|d| Seen::new(d, &vault_id));
    let public = newest_header
        .public_params()
        .ok_or(Error::Corrupt("the header has no password slot"))?;
    if opts.enforce_kdf_floor {
        let floor = match &seen {
            Some(s) => s.kdf_floor()?,
            None => None,
        };
        public.check_floor(floor)?;
    }
    let keys = unlock_header(&newest_header, unlock)?;
    let server_key = keys.server_key()?;

    let mut report = BackupVerifyReport {
        generations: gen_dirs.len(),
        newest_counter: newest_dir.0,
        deep: opts.deep,
        ..Default::default()
    };

    // Unique blobs to verify across all generations (deduplicated by BlobId).
    struct BlobCheckItem {
        node: NodeId,
        blob: BlobId,
        key: kerosene_crypto::WrappedFileKey,
        exact_size: u64,
        file_len: u64,
    }
    let mut seen_blobs: HashSet<BlobId> = HashSet::new();
    let mut blob_items: Vec<BlobCheckItem> = Vec::new();
    let mut newest_manifest: Option<BackupManifest> = None;

    // Verify newest generation first (against seen.rs), then older generations.
    for (idx, (dir_counter, gen_dir)) in gen_dirs.iter().enumerate().rev() {
        let is_newest = idx == gen_dirs.len() - 1;

        let manifest_raw = fs::read(gen_dir.join(MANIFEST_FILE)).map_err(|e| match e.kind() {
            ErrorKind::NotFound => Error::Corrupt("backup manifest is missing"),
            _ => Error::Io {
                context: "read backup manifest",
                source: e,
            },
        })?;
        let manifest = BackupManifest::parse(&manifest_raw)?;
        if manifest.state_counter != *dir_counter {
            return Err(Error::Corrupt("backup manifest counter does not match directory"));
        }
        if manifest.vault_id != vault_id {
            return Err(Error::VaultMismatch);
        }

        let sig_raw = fs::read(gen_dir.join(MANIFEST_SIG_FILE)).map_err(|e| match e.kind() {
            // Only the newest snapshot can be legitimately waiting for a
            // signature: the next unlock signs it. An older one never is.
            ErrorKind::NotFound if is_newest => Error::BackupNotSigned(*dir_counter),
            ErrorKind::NotFound => Error::Corrupt("backup manifest is not signed"),
            _ => Error::Io {
                context: "read backup manifest signature",
                source: e,
            },
        })?;
        let sig = HybridSignature::from_bytes(&sig_raw)?;

        // Check header hash, header MAC (via key check / slot 8 re-derivation), and roster version.
        let header_bytes = fs::read(gen_dir.join(HEADER)).ctx("read generation vault header")?;
        let header_sha: [u8; 32] = Sha256::digest(&header_bytes).into();
        if header_sha != manifest.header_sha256 {
            return Err(Error::Corrupt("backup vault.header does not match manifest"));
        }
        let header = VaultHeader::parse(&header_bytes)?;
        if header.vault_id() != vault_id {
            return Err(Error::VaultMismatch);
        }
        // Re-verify header MAC + slot 7 + slot 8 on older generations' headers too!
        verify_header_with_keys(&header, &keys)?;
        let header_roster_ver = header.roster_digest().map_or(0, |d| d.version);
        if header_roster_ver != manifest.roster_version {
            return Err(Error::Corrupt("backup roster_version does not match header"));
        }

        // Verify hybrid signature under the master-key-derived vault signing key.
        let sign_epoch = header.vault_sign_key().map_or(1, |k| k.epoch);
        let verify_key = keys.vault_sign_public_key(sign_epoch)?;
        verify_key.verify_manifest(&manifest, &sig)?;

        // Anti-rollback check against seen.rs for the newest generation.
        if is_newest {
            if let Some(s) = &seen
                && !opts.allow_older
            {
                s.check_roster_version(manifest.roster_version)?;
                if let Some(old) = s.load()?
                    && manifest.state_counter < old.counter
                {
                    return Err(Error::Crypto(kerosene_crypto::Error::Rollback));
                }
                s.check_same_counter_digest(manifest.state_counter, &manifest.state_digest)?;
            }
            newest_manifest = Some(manifest.clone());
        }

        // Check sealed device roster file if present in header.
        if let Some(digest) = header.roster_digest() {
            let raw = read_roster(gen_dir)?.ok_or(Error::Crypto(kerosene_crypto::Error::RosterMismatch))?;
            let _ = keys.open_roster(&raw, &digest)?;
        }

        // Check index.db hash, open read-only, verify all records + sealed state digest.
        let index_path = gen_dir.join(INDEX);
        if !index_path.is_file() {
            return Err(Error::Corrupt("backup index.db is missing"));
        }
        let index_sha = sha256_file(&index_path)?;
        if index_sha != manifest.index_sha256 {
            return Err(Error::Corrupt("backup index.db does not match manifest"));
        }
        let db = schema::open_readonly(&index_path, server_key.as_slice())?;
        if opts.deep {
            report.index_problems += schema::integrity_problems(&db)?;
        }
        let snap = snapshot_from_db(&db, 0)?;
        let tree = Tree::load(&keys, snap, None)?;
        if tree.seq() != manifest.state_counter || *tree.state_digest() != manifest.state_digest {
            return Err(Error::Corrupt(
                "backup index state does not match signed manifest",
            ));
        }
        for prob in tree.rule_problems() {
            if !report.rule_problems.contains(&prob) {
                report.rule_problems.push(prob);
            }
        }

        // Recompute sorted (blob_id || file_length) list from the verified tree.
        let mut gen_blobs = Vec::new();
        for (node_id, entry) in tree.iter() {
            if let Some(b) = &entry.blob {
                gen_blobs.push((b.id, b.len));
                if seen_blobs.insert(b.id) {
                    blob_items.push(BlobCheckItem {
                        node: *node_id,
                        blob: b.id,
                        key: b.key.clone(),
                        exact_size: entry.record.size.unwrap_or(0),
                        file_len: b.len,
                    });
                }
            }
            for d in &entry.derivatives {
                gen_blobs.push((d.blob.id, d.blob.len));
                if seen_blobs.insert(d.blob.id) {
                    let size = match d.kind {
                        1 => entry.record.thumb.map(|t| t.1),
                        _ => entry.record.preview.map(|p| p.1),
                    };
                    blob_items.push(BlobCheckItem {
                        node: *node_id,
                        blob: d.blob.id,
                        key: d.blob.key.clone(),
                        exact_size: size.unwrap_or(0),
                        file_len: d.blob.len,
                    });
                }
            }
        }
        let (count, blobs_sha) = hash_blob_list(&gen_blobs)?;
        if count != manifest.blob_count || blobs_sha != manifest.blobs_sha256 {
            return Err(Error::Corrupt("backup blob list does not match signed manifest"));
        }
    }

    // Verify all unique blobs (length, 28-byte header, and full chunk decrypt if --deep).
    let blob_store = BlobStore::new(&blobs_root);
    let total_bytes: u64 = blob_items.iter().map(|i| i.exact_size).sum();
    let next = AtomicUsize::new(0);
    let done_bytes = AtomicU64::new(0);
    let problems = Mutex::new((Vec::new(), Vec::new()));
    let fatal = Mutex::new(None);
    let deep = opts.deep;
    let workers = opts.workers.max(1);

    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut chunk = match SecretBuf::new(CHUNK_SIZE) {
                    Ok(c) => c,
                    Err(e) => {
                        fatal.lock().unwrap().get_or_insert(Error::from(e));
                        return;
                    }
                };
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = blob_items.get(i) else { return };
                    let res = (|| -> Result<()> {
                        let path = blob_store.path(&item.blob);
                        let meta = fs::metadata(&path).map_err(|e| match e.kind() {
                            ErrorKind::NotFound => Error::Corrupt("blob file missing"),
                            _ => Error::Io {
                                context: "stat backup blob",
                                source: e,
                            },
                        })?;
                        if meta.len() != item.file_len {
                            return Err(Error::Corrupt("blob file length does not match manifest"));
                        }
                        let mut reader =
                            BlobReader::open(&blob_store, &keys, &item.blob, &item.key, item.exact_size)?;
                        if deep {
                            for c in 0..reader.layout().chunk_count() {
                                reader.read_chunk(c, &mut chunk)?;
                            }
                            chunk.clear();
                        }
                        Ok(())
                    })();
                    match res {
                        Ok(()) => {}
                        Err(Error::Corrupt("blob file missing")) => {
                            problems.lock().unwrap().0.push(item.node);
                        }
                        Err(Error::Corrupt(_) | Error::Crypto(_)) => {
                            problems.lock().unwrap().1.push(item.node);
                        }
                        Err(e) => {
                            fatal.lock().unwrap().get_or_insert(e);
                            return;
                        }
                    }
                    done_bytes.fetch_add(item.exact_size, Ordering::Relaxed);
                }
            });
        }
        let mut last = Instant::now();
        while next.load(Ordering::Relaxed) < blob_items.len() + workers {
            if fatal.lock().unwrap().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
            if last.elapsed() >= Duration::from_millis(500) {
                progress(done_bytes.load(Ordering::Relaxed), total_bytes);
                last = Instant::now();
            }
        }
    });
    if let Some(e) = fatal.into_inner().unwrap() {
        return Err(e);
    }
    progress(done_bytes.load(Ordering::Relaxed), total_bytes);
    let (mut missing, mut damaged) = problems.into_inner().unwrap();
    missing.sort_unstable();
    missing.dedup();
    damaged.sort_unstable();
    damaged.dedup();
    report.blobs_checked = blob_items.len() as u64;
    report.bytes = done_bytes.into_inner();
    report.missing = missing;
    report.damaged = damaged;

    if report.is_ok()
        && let Some(s) = &seen
        && !opts.allow_older
        && let Some(m) = newest_manifest
    {
        s.raise_all(
            m.state_counter,
            Some(public.kdf()),
            m.roster_version,
            Some(m.state_digest),
        )?;
    }

    Ok(report)
}

/// Restores a verified snapshot directory (`DEST/snapshots/<N>`) into a new or
/// empty vault directory `new_dir`. Refuses a generation older than `seen_dir`
/// unless `opts.allow_older` is set.
pub fn restore_backup(
    snapshot_dir: &Path,
    new_dir: &Path,
    unlock: Unlock<'_>,
    opts: &RestoreOptions<'_>,
    progress: &mut dyn FnMut(&RestoreReport),
) -> Result<RestoreReport> {
    if !is_empty_or_missing(new_dir)? {
        return Err(Error::NotEmpty);
    }
    let (blobs_root, gen_dirs) = resolve_verify_target(snapshot_dir)?;
    if gen_dirs.len() != 1 || snapshot_dir.join(SNAPSHOTS_DIR).is_dir() {
        return Err(Error::Refused(
            "pass a specific snapshot directory (DEST/snapshots/N) to restore",
        ));
    }
    let (counter, gen_dir) = &gen_dirs[0];

    // Verify the snapshot completely before copying a single byte.
    let v_opts = BackupVerifyOptions {
        deep: opts.deep,
        workers: opts.workers,
        seen_dir: opts.seen_dir,
        enforce_kdf_floor: opts.enforce_kdf_floor,
        allow_older: opts.allow_older,
    };
    let v_report = verify_backup(gen_dir, unlock.reborrow(), &v_opts, &mut |_, _| {})?;
    if !v_report.is_ok() {
        return Err(Error::Corrupt("backup failed verification; refusing to restore"));
    }

    let header_bytes = fs::read(gen_dir.join(HEADER)).ctx("read backup header")?;
    let header = VaultHeader::parse(&header_bytes)?;
    let keys = unlock_header(&header, unlock)?;
    let server_key = keys.server_key()?;
    let db = schema::open_readonly(&gen_dir.join(INDEX), server_key.as_slice())?;
    let blobs = referenced_blobs_with_len_from_db(&db)?;
    drop(db);

    mkdir_private(new_dir)?;
    if is_within(new_dir, &blobs_root)? || is_within(&blobs_root, new_dir)? {
        return Err(Error::Refused("restore destination and backup directory overlap"));
    }
    let owner = VaultOwner::for_offline_vault(new_dir)?;
    let _lock = take_lock(new_dir, owner)?;
    let src_store = BlobStore::new(&blobs_root);
    let dst_store = BlobStore::with_owner(new_dir, owner);
    dst_store.create_dirs()?;

    let mut report = RestoreReport {
        counter: *counter,
        blobs: 0,
        bytes: 0,
    };
    let mut rng = os_rng();
    let mut shards = BTreeSet::new();
    for (id, expected_len) in &blobs {
        let src = src_store.path(id);
        let tmp = dst_store.new_part_path(&mut rng)?;
        copy_file(&src, &tmp, owner)?;
        let len = fs::metadata(&tmp).ctx("stat restored blob")?.len();
        if len != *expected_len {
            let _ = fs::remove_file(&tmp);
            return Err(Error::Corrupt("blob length changed during restore"));
        }
        shards.insert(dst_store.commit(&tmp, id)?);
        report.blobs += 1;
        report.bytes += len;
        if report.blobs.is_multiple_of(128) {
            progress(&report);
        }
    }
    for dir in shards {
        fsync_dir(&dir)?;
    }

    copy_file(&gen_dir.join(INDEX), &new_dir.join(INDEX), owner)?;
    if let Some(digest) = header.roster_digest()
        && let Some(raw) = read_roster(gen_dir)?
    {
        let ct = check_sealed_roster(&raw, &digest.hash)?;
        let auth = read_auth_table(gen_dir)?;
        write_roster_and_auth(new_dir, &ct, &auth, owner)?;
    }
    write_atomic_owned(new_dir, HEADER, &header.to_bytes(), owner)?;
    fsync_dir(new_dir)?;

    // When restoring an older generation with --allow-older, reset seen.rs so
    // the restored vault opens cleanly without a spurious rollback error.
    if opts.allow_older
        && let Some(seen_dir) = opts.seen_dir
    {
        let manifest = BackupManifest::parse(&fs::read(gen_dir.join(MANIFEST_FILE)).ctx("read manifest")?)?;
        let seen = Seen::new(seen_dir, &header.vault_id());
        let _ = fs::remove_file(seen.path_for_reset());
        seen.raise_all(
            manifest.state_counter,
            header.password_params(),
            manifest.roster_version,
            Some(manifest.state_digest),
        )?;
    }

    progress(&report);
    Ok(report)
}

// ===========================================================================
// Internal helpers
// ===========================================================================

impl<'a> Unlock<'a> {
    fn reborrow(&self) -> Unlock<'_> {
        match self {
            Unlock::Password(p) => Unlock::Password(p),
            Unlock::PasswordWithHw(p, h) => Unlock::PasswordWithHw(p, h),
            Unlock::Recovery(r) => Unlock::Recovery(r),
            Unlock::Device(d) => Unlock::Device(d),
        }
    }
}

fn unlock_header(header: &VaultHeader, unlock: Unlock<'_>) -> Result<VaultKeys> {
    match unlock {
        Unlock::Password(_) if header.has_hw_factor() => Err(Error::Refused(
            "this vault requires its hardware second factor (pass --hw-secret-fd or recover with --recovery)",
        )),
        Unlock::Password(p) => Ok(header.unlock_with_password(p)?),
        Unlock::PasswordWithHw(p, hw) => Ok(header.unlock_with_password_and_hw(p, hw)?),
        Unlock::Recovery(r) => Ok(header.unlock_with_recovery(r)?),
        Unlock::Device(d) => Ok(header.unlock_with_device(d)?),
    }
}

/// Verifies `header`'s MAC, slot 7 and slot 8 against already-unlocked `keys`
/// without running Argon2id again.
fn verify_header_with_keys(header: &VaultHeader, keys: &VaultKeys) -> Result<()> {
    // `set_vault_sign_key` / `check_keys` is private, so verify by cloning and
    // checking `header_mac` via `remove_device_slot` (a no-op check_keys) plus
    // explicit slot 7 & slot 8 re-derivation.
    let mut copy = header.clone();
    let bogus = kerosene_crypto::DeviceId::from_bytes([0u8; 16]);
    copy.remove_device_slot(keys, &bogus)?;
    if let Some(dk) = header.drop_key() {
        let expected = keys.drop_public_key(dk.epoch)?;
        if !dk.ct_eq(&expected) {
            return Err(Error::Crypto(kerosene_crypto::Error::HeaderTampered));
        }
    }
    if let Some(vk) = header.vault_sign_key() {
        let expected = keys.vault_sign_public_key(vk.epoch)?;
        if !vk.ct_eq(&expected) {
            return Err(Error::Crypto(kerosene_crypto::Error::HeaderTampered));
        }
    }
    Ok(())
}

fn resolve_verify_target(target: &Path) -> Result<(PathBuf, Vec<(u64, PathBuf)>)> {
    let snaps_dir = target.join(SNAPSHOTS_DIR);
    if snaps_dir.is_dir() {
        let gens = list_generations(target)?;
        let list = gens.into_iter().map(|g| (g.counter, g.path)).collect();
        return Ok((target.to_path_buf(), list));
    }
    if target.join(MANIFEST_FILE).is_file() || target.join(HEADER).is_file() {
        if let Some(parent) = target.parent()
            && parent.file_name().and_then(|n| n.to_str()) == Some(SNAPSHOTS_DIR)
            && let Some(root) = parent.parent()
        {
            let counter = target
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or(Error::Corrupt("snapshot directory name is not a counter"))?;
            return Ok((root.to_path_buf(), vec![(counter, target.to_path_buf())]));
        }
        return Err(Error::NotAVault);
    }
    Err(Error::NotAVault)
}

fn prepare_dest(dest: &Path, vault_dir: &Path, vault_id: &[u8; 16]) -> Result<()> {
    if dest.join(SNAPSHOTS_DIR).exists() {
        check_dest_vault_id(dest, vault_id)?;
    } else if !is_empty_or_missing(dest)? {
        return Err(Error::NotEmpty);
    }
    mkdir_private(dest)?;
    if is_within(dest, vault_dir)? || is_within(vault_dir, dest)? {
        return Err(Error::Refused("backup target and vault directories overlap"));
    }
    Ok(())
}

/// Who should own what root writes into the backup directory: the owner of
/// the directory, so `sudo kerosene backup` does not lock the service out of
/// the directory its scheduled backups use. A directory root owns stays
/// root's, out of the service's reach.
fn dest_owner(dest: &Path) -> Result<Option<VaultOwner>> {
    VaultOwner::from_vault_dir(dest).ctx("stat backup directory")
}

fn check_dest_vault_id(dest: &Path, vault_id: &[u8; 16]) -> Result<()> {
    for g in list_generations(dest)? {
        if g.manifest.vault_id != *vault_id {
            return Err(Error::VaultMismatch);
        }
    }
    Ok(())
}

fn read_generation_dir(dir: &Path, expected_counter: u64) -> Result<BackupGeneration> {
    let raw = fs::read(dir.join(MANIFEST_FILE)).ctx("read generation manifest")?;
    let manifest = BackupManifest::parse(&raw)?;
    if manifest.state_counter != expected_counter {
        return Err(Error::Corrupt("manifest counter does not match directory"));
    }
    let sig_path = dir.join(MANIFEST_SIG_FILE);
    let signed = fs::metadata(&sig_path)
        .is_ok_and(|m| m.is_file() && m.len() as usize == kerosene_crypto::HYBRID_SIG_LEN);
    Ok(BackupGeneration {
        counter: expected_counter,
        created: manifest.created,
        signed,
        manifest,
        path: dir.to_path_buf(),
    })
}

fn copy_missing_blobs(
    src_store: &BlobStore,
    dst_store: &BlobStore,
    blobs: &[(BlobId, u64)],
    ignore_missing: bool,
    report: &mut BackupReport,
    progress: &mut dyn FnMut(&BackupReport),
) -> Result<()> {
    let mut rng = os_rng();
    let mut shards = BTreeSet::new();
    for &(id, _) in blobs {
        let src = src_store.path(&id);
        let src_len = match fs::metadata(&src) {
            Ok(m) => m.len(),
            Err(e) if e.kind() == ErrorKind::NotFound && ignore_missing => continue,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(Error::Corrupt("blob file missing; run verify"));
            }
            Err(e) => {
                return Err(Error::Io {
                    context: "stat blob",
                    source: e,
                });
            }
        };
        if fs::metadata(dst_store.path(&id)).is_ok_and(|m| m.len() == src_len) {
            report.unchanged += 1;
            continue;
        }
        dst_store.remove(&id)?;
        let tmp = dst_store.new_part_path(&mut rng)?;
        if let Err(e) = copy_file(&src, &tmp, dst_store.owner()) {
            let _ = fs::remove_file(&tmp);
            if ignore_missing
                && matches!(&e, Error::Io { source, .. } if source.kind() == ErrorKind::NotFound)
            {
                continue;
            }
            return Err(e);
        }
        shards.insert(dst_store.commit(&tmp, &id)?);
        report.copied += 1;
        report.copied_bytes += src_len;
        if report.copied.is_multiple_of(256) {
            progress(report);
        }
    }
    for dir in shards {
        fsync_dir(&dir)?;
    }
    Ok(())
}

/// Prunes generations beyond `keep` (keeping the newest by counter) and removes
/// blobs no remaining kept generation references. Returns `(pruned_generations, pruned_blobs)`.
pub fn prune_generations(dest: &Path, keep: usize, server_key: &[u8]) -> Result<(u64, u64)> {
    let keep = keep.max(1);
    let gens = list_generations(dest)?;
    let mut pruned_gens = 0u64;
    let to_drop = gens.len().saturating_sub(keep);
    for g in gens.iter().take(to_drop) {
        remove_snapshot_dir(&g.path)?;
        pruned_gens += 1;
    }
    if pruned_gens > 0 {
        fsync_dir(&dest.join(SNAPSHOTS_DIR))?;
    }

    let kept = &gens[to_drop..];
    let mut referenced: HashSet<BlobId> = HashSet::new();
    for g in kept {
        let db = schema::open_readonly(&g.path.join(INDEX), server_key)?;
        for (id, _) in referenced_blobs_with_len_from_db(&db)? {
            referenced.insert(id);
        }
    }

    let target = BlobStore::with_owner(dest, dest_owner(dest)?);
    let (present, _) = target.scan()?;
    let mut pruned_blobs = 0u64;
    for id in present.iter().filter(|id| !referenced.contains(id)) {
        target.remove(id)?;
        pruned_blobs += 1;
    }
    Ok((pruned_gens, pruned_blobs))
}

fn cleanup_temp_snapshots(snaps_dir: &Path) {
    let Ok(entries) = fs::read_dir(snaps_dir) else {
        return;
    };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str()
            && (name.starts_with(".tmp-") || name.starts_with(".old-") || name.starts_with(".convert-"))
        {
            let _ = remove_snapshot_dir(&entry.path());
        }
    }
}

fn remove_snapshot_dir(dir: &Path) -> Result<()> {
    // A snapshot entry that is itself a symlink: remove only the link, never
    // look inside where it points.
    if fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink()) {
        return fs::remove_file(dir).ctx("remove snapshot directory");
    }
    // Unlink any `blobs` symlink explicitly first (extra defense in depth;
    // `remove_dir_all` never follows symlinks, either).
    let link = dir.join("blobs");
    if fs::symlink_metadata(&link).is_ok_and(|m| m.file_type().is_symlink()) {
        let _ = fs::remove_file(&link);
    }
    match fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::Io {
            context: "remove snapshot directory",
            source: e,
        }),
    }
}

fn sha256_file(path: &Path) -> Result<[u8; 32]> {
    let mut f = File::open(path).ctx("open file for sha256")?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).ctx("read file for sha256")?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().into())
}

fn os_rng_u64() -> u64 {
    let mut b = [0u8; 8];
    rand_core::Rng::fill_bytes(&mut os_rng(), &mut b);
    u64::from_be_bytes(b)
}

/// Copies an existing blob or index file byte for byte. No plaintext passes
/// through this path.
fn copy_file(src: &Path, dst: &Path, owner: Option<VaultOwner>) -> Result<()> {
    let mut from = File::open(src).ctx("open file for backup")?;
    let mut to = create_private_owned(dst, owner).ctx("create backup file")?;
    io::copy(&mut from, &mut to).ctx("copy backup file")?;
    to.sync_all().ctx("fsync backup file")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kerosene_crypto::{KdfParams, Password};
    use std::sync::Arc;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "kerosene-backup-{tag}-{}-{}",
                std::process::id(),
                os_rng_u64()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn fast_params() -> KdfParams {
        KdfParams::read(64, 1, 1).unwrap()
    }

    fn make_vault(dir: &Path, pw: &str, seen_dir: Option<PathBuf>) -> Vault {
        let opts = crate::OpenOptions {
            seen_dir,
            enforce_kdf_floor: false,
            accept_older_state: false,
        };
        let (v, _) = Vault::init(dir, &Password::new(pw).unwrap(), fast_params(), &opts).unwrap();
        v
    }

    fn add_file(v: &mut Vault, name: &str, data: &[u8]) -> NodeId {
        let mut rng = os_rng();
        let mut bw = crate::BlobWriter::new(v.store().blobs(), &mut rng, data.len() as u64).unwrap();
        bw.write(data).unwrap();
        let staged = bw.finish(v.keys(), &mut rng).unwrap();
        fsync_dir(&staged.shard_dir).unwrap();
        let files_root = v.tree().files_root();
        let nf = crate::NewFile {
            blob: staged.id,
            key: staged.wrapped_key,
            size: staged.size,
            modified_ms: now_ms(),
            padded: true,
        };
        v.change(|e| e.add_file(&files_root, name, nf, crate::OnConflict::Fail))
            .unwrap()
            .0
    }

    #[test]
    fn generations_delete_preserves_old_and_pruning_frees_blobs() {
        let work = TempDir::new("gens");
        let vdir = work.path().join("vault");
        let bdir = work.path().join("backup");
        let seen = work.path().join("seen");
        let pw = Password::new("backup-pass").unwrap();

        let mut v = make_vault(&vdir, "backup-pass", Some(seen.clone()));
        let f1 = add_file(&mut v, "alpha.txt", b"alpha payload 12345");
        let r1 = backup_with_keep(&mut v, &bdir, 2, &mut |_| {}).unwrap();
        assert!(r1.signed);
        assert_eq!(r1.copied, 1);

        // Delete alpha.txt, add beta.txt, back up again -> gen 1 still holds alpha.txt!
        v.change(|e| e.trash(&[f1])).unwrap();
        v.change(|e| e.purge(&[f1])).unwrap();
        let _f2 = add_file(&mut v, "beta.txt", b"beta payload 67890");
        let r2 = backup_with_keep(&mut v, &bdir, 2, &mut |_| {}).unwrap();
        assert!(r2.signed);
        assert!(r2.counter > r1.counter);
        assert_eq!(r2.pruned, 0, "alpha blob still kept for gen 1");
        assert_eq!(list_generations(&bdir).unwrap().len(), 2);

        // Verify both generations (deep!).
        let vopts = BackupVerifyOptions {
            deep: true,
            workers: 2,
            seen_dir: Some(&seen),
            enforce_kdf_floor: false,
            allow_older: false,
        };
        let vr = verify_backup(&bdir, Unlock::Password(&pw), &vopts, &mut |_, _| {}).unwrap();
        assert!(vr.is_ok());
        assert_eq!(vr.generations, 2);
        assert_eq!(vr.blobs_checked, 2);

        // Restore gen 1 (older counter) -> refused without --allow-older, works with it!
        let rdir = work.path().join("restored-old");
        let gen1_path = bdir.join(SNAPSHOTS_DIR).join(r1.counter.to_string());
        let ropts_strict = RestoreOptions {
            deep: true,
            workers: 2,
            seen_dir: Some(&seen),
            enforce_kdf_floor: false,
            allow_older: false,
        };
        assert!(matches!(
            restore_backup(
                &gen1_path,
                &rdir,
                Unlock::Password(&pw),
                &ropts_strict,
                &mut |_| {}
            ),
            Err(Error::Crypto(kerosene_crypto::Error::Rollback))
        ));
        let ropts_allow = RestoreOptions {
            allow_older: true,
            seen_dir: None, // keep `seen` at newest for the next step
            ..ropts_strict
        };
        let rr = restore_backup(
            &gen1_path,
            &rdir,
            Unlock::Password(&pw),
            &ropts_allow,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(rr.counter, r1.counter);
        // Open the restored old vault and verify alpha.txt is back!
        let old_v = Vault::open(
            &rdir,
            Unlock::Password(&pw),
            &crate::OpenOptions {
                seen_dir: None,
                enforce_kdf_floor: false,
                accept_older_state: true,
            },
        )
        .unwrap();
        assert!(old_v.tree().get(&f1).is_some(), "alpha.txt restored from gen 1");

        // Add gamma.txt and back up with keep=2 -> gen 1 pruned, alpha blob freed!
        let _f3 = add_file(&mut v, "gamma.txt", b"gamma payload");
        let r3 = backup_with_keep(&mut v, &bdir, 2, &mut |_| {}).unwrap();
        assert_eq!(r3.pruned_generations, 1);
        assert_eq!(r3.pruned, 1, "alpha blob pruned once gen 1 dropped");
        assert_eq!(list_generations(&bdir).unwrap().len(), 2);
    }

    #[test]
    fn tampering_caught_every_way() {
        let work = TempDir::new("tamper");
        let vdir = work.path().join("vault");
        let bdir = work.path().join("backup");
        let seen = work.path().join("seen");
        let pw = Password::new("tamper-pass").unwrap();

        let mut v = make_vault(&vdir, "tamper-pass", Some(seen.clone()));
        let f1 = add_file(&mut v, "secret.bin", &vec![0xab; 100_000]);
        let r1 = backup(&mut v, &bdir, &mut |_| {}).unwrap();
        let _f2 = add_file(&mut v, "second.bin", b"second");
        let r2 = backup(&mut v, &bdir, &mut |_| {}).unwrap();

        let vopts = BackupVerifyOptions {
            deep: false,
            workers: 2,
            seen_dir: Some(&seen),
            enforce_kdf_floor: false,
            allow_older: false,
        };
        assert!(
            verify_backup(&bdir, Unlock::Password(&pw), &vopts, &mut |_, _| {})
                .unwrap()
                .is_ok()
        );

        let gen2 = bdir.join(SNAPSHOTS_DIR).join(r2.counter.to_string());
        let orig_manifest = fs::read(gen2.join(MANIFEST_FILE)).unwrap();
        let orig_sig = fs::read(gen2.join(MANIFEST_SIG_FILE)).unwrap();
        let orig_header = fs::read(gen2.join(HEADER)).unwrap();

        // 1. Changed manifest -> signature fails.
        let mut bad_m = orig_manifest.clone();
        bad_m[20] ^= 1;
        fs::write(gen2.join(MANIFEST_FILE), &bad_m).unwrap();
        assert!(verify_backup(&bdir, Unlock::Password(&pw), &vopts, &mut |_, _| {}).is_err());
        fs::write(gen2.join(MANIFEST_FILE), &orig_manifest).unwrap();

        // 2. Only Ed25519 valid (ML-DSA corrupted) -> refused.
        let mut bad_ml = orig_sig.clone();
        bad_ml[64] ^= 0x80;
        fs::write(gen2.join(MANIFEST_SIG_FILE), &bad_ml).unwrap();
        assert!(matches!(
            verify_backup(&bdir, Unlock::Password(&pw), &vopts, &mut |_, _| {}),
            Err(Error::Crypto(kerosene_crypto::Error::SignatureInvalid))
        ));

        // 3. Only ML-DSA valid (Ed25519 corrupted) -> refused.
        let mut bad_ed = orig_sig.clone();
        bad_ed[0] ^= 0x01;
        fs::write(gen2.join(MANIFEST_SIG_FILE), &bad_ed).unwrap();
        assert!(matches!(
            verify_backup(&bdir, Unlock::Password(&pw), &vopts, &mut |_, _| {}),
            Err(Error::Crypto(kerosene_crypto::Error::SignatureInvalid))
        ));
        fs::write(gen2.join(MANIFEST_SIG_FILE), &orig_sig).unwrap();

        // 3b. Missing signature: on the newest snapshot it reads as waiting
        // for a signature, on an older one it is damage. Both are refused.
        fs::remove_file(gen2.join(MANIFEST_SIG_FILE)).unwrap();
        assert!(matches!(
            verify_backup(&bdir, Unlock::Password(&pw), &vopts, &mut |_, _| {}),
            Err(Error::BackupNotSigned(c)) if c == r2.counter
        ));
        fs::write(gen2.join(MANIFEST_SIG_FILE), &orig_sig).unwrap();
        let gen1 = bdir.join(SNAPSHOTS_DIR).join(r1.counter.to_string());
        let sig1 = fs::read(gen1.join(MANIFEST_SIG_FILE)).unwrap();
        fs::remove_file(gen1.join(MANIFEST_SIG_FILE)).unwrap();
        assert!(matches!(
            verify_backup(&bdir, Unlock::Password(&pw), &vopts, &mut |_, _| {}),
            Err(Error::Corrupt("backup manifest is not signed"))
        ));
        fs::write(gen1.join(MANIFEST_SIG_FILE), &sig1).unwrap();

        // 4. Swapped header (valid header of another vault or modified header).
        let other_dir = work.path().join("other");
        let _other = make_vault(&other_dir, "tamper-pass", None);
        fs::copy(other_dir.join(HEADER), gen2.join(HEADER)).unwrap();
        assert!(verify_backup(&bdir, Unlock::Password(&pw), &vopts, &mut |_, _| {}).is_err());
        fs::write(gen2.join(HEADER), &orig_header).unwrap();

        // 5. Truncated blob -> caught by quick verify.
        let blob_id = v.tree().get(&f1).unwrap().blob.as_ref().unwrap().id;
        let blob_path = BlobStore::new(&bdir).path(&blob_id);
        let orig_blob = fs::read(&blob_path).unwrap();
        fs::write(&blob_path, &orig_blob[..orig_blob.len() - 1]).unwrap();
        let vr = verify_backup(&bdir, Unlock::Password(&pw), &vopts, &mut |_, _| {}).unwrap();
        assert!(!vr.is_ok());
        assert_eq!(vr.damaged, vec![f1]);

        // 6. Corrupted chunk byte -> caught by --deep verify.
        let mut bad_blob = orig_blob.clone();
        let last = bad_blob.len() - 1;
        bad_blob[last] ^= 0x40;
        fs::write(&blob_path, &bad_blob).unwrap();
        let deep_opts = BackupVerifyOptions {
            deep: true,
            ..vopts.clone()
        };
        let vr = verify_backup(&bdir, Unlock::Password(&pw), &deep_opts, &mut |_, _| {}).unwrap();
        assert!(!vr.is_ok());
        assert_eq!(vr.damaged, vec![f1]);

        // 7. Missing blob -> caught by quick verify.
        fs::remove_file(&blob_path).unwrap();
        let vr = verify_backup(&bdir, Unlock::Password(&pw), &vopts, &mut |_, _| {}).unwrap();
        assert!(!vr.is_ok());
        assert_eq!(vr.missing, vec![f1]);
        fs::write(&blob_path, &orig_blob).unwrap();

        // 8. Older generation passed off as newest (delete gen2 so gen1 is newest) -> rollback!
        remove_snapshot_dir(&gen2).unwrap();
        assert_eq!(list_generations(&bdir).unwrap()[0].counter, r1.counter);
        assert!(matches!(
            verify_backup(&bdir, Unlock::Password(&pw), &vopts, &mut |_, _| {}),
            Err(Error::Crypto(kerosene_crypto::Error::Rollback))
        ));
    }

    #[test]
    fn online_backup_during_upload_is_consistent_and_signs_later() {
        let work = TempDir::new("online");
        let vdir = work.path().join("vault");
        let bdir = work.path().join("backup");
        let pw = Password::new("online-pass").unwrap();

        let mut v = make_vault(&vdir, "online-pass", None);
        let _f1 = add_file(&mut v, "initial.txt", b"initial content");
        let keys = v.keys_shared();
        let digest_at_backup = *v.tree().state_digest();
        let seq_at_backup = v.tree().seq();
        let vk = v.header().vault_sign_key().unwrap();
        drop(v);

        // Open Store (as the running server does) and start an in-progress upload.
        let store = Store::open(&vdir, keys.server_key().unwrap().as_slice()).unwrap();
        let up_blob = BlobId::generate(&mut os_rng());
        let up = store
            .create_upload(&up_blob, kerosene_crypto::blob_file_len(4096, true))
            .unwrap();
        let mut writer = store.upload_writer(&up.id).unwrap();
        writer.write(&[0x55; 1024]).unwrap();
        store.checkpoint_upload(&mut writer).unwrap();

        let mutex = Arc::new(Mutex::new(store));
        let rep = backup_store_online(&mutex, &bdir, DEFAULT_KEEP_GENERATIONS, &mut |_| {}).unwrap();
        assert!(!rep.signed);
        assert_eq!(rep.counter, seq_at_backup);

        // Pending manifest exists; unsigned backup is refused by verify until signed.
        let pending = pending_manifests(&bdir).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].state_counter, seq_at_backup);
        let vopts = BackupVerifyOptions {
            deep: true,
            workers: 2,
            seen_dir: None,
            enforce_kdf_floor: false,
            allow_older: false,
        };
        assert!(matches!(
            verify_backup(&bdir, Unlock::Password(&pw), &vopts, &mut |_, _| {}),
            Err(Error::BackupNotSigned(c)) if c == seq_at_backup
        ));

        // Client signs the pending manifest, server verifies & attaches signature.
        let mut to_sign = pending[0].clone();
        to_sign.state_digest = digest_at_backup;
        let kp = keys.vault_sign_keypair(vk.epoch).unwrap();
        let sig = kp.sign_manifest(&to_sign).unwrap();
        sign_pending_generation(&bdir, seq_at_backup, digest_at_backup, &sig, &vk).unwrap();
        assert!(pending_manifests(&bdir).unwrap().is_empty());

        // Now verify_backup --deep passes!
        let vr = verify_backup(&bdir, Unlock::Password(&pw), &vopts, &mut |_, _| {}).unwrap();
        assert!(vr.is_ok());
        assert_eq!(vr.newest_counter, seq_at_backup);
    }
}
