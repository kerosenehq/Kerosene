//! Verification. Opening the vault already checked every record, name tag,
//! blob binding and the sealed state (see [`crate::tree`]). This adds the
//! index's page HMACs and integrity, the tree rules, and every blob,
//! thumbnail and preview: present, the right length, a valid header and, in
//! full mode, every chunk authenticates.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use kerosene_crypto::secret::SecretBuf;
use kerosene_crypto::{BlobId, CHUNK_SIZE, NodeId, VaultKeys, WrappedFileKey};

use crate::blobs::{BlobReader, BlobStore};
use crate::vault::Vault;
use crate::{Error, Result};

/// Verification results. Problems are listed by node ID, never by name.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    /// Problems reported by `cipher_integrity_check` and `integrity_check`.
    pub index_problems: usize,
    /// Broken tree rules, as fixed descriptions.
    pub rule_problems: Vec<&'static str>,
    /// Files checked.
    pub files: u64,
    /// Plaintext bytes authenticated (full mode) or accounted for (quick).
    pub bytes: u64,
    /// Nodes whose blob, thumbnail or preview is missing.
    pub missing: Vec<NodeId>,
    /// Nodes whose blob, thumbnail or preview is the wrong length or fails
    /// authentication.
    pub damaged: Vec<NodeId>,
}

impl VerifyReport {
    /// True when nothing is wrong.
    pub fn is_ok(&self) -> bool {
        self.index_problems == 0
            && self.rule_problems.is_empty()
            && self.missing.is_empty()
            && self.damaged.is_empty()
    }
}

/// One blob to check: the node it belongs to, its ID, key and exact size.
struct Item {
    node: NodeId,
    blob: BlobId,
    key: WrappedFileKey,
    size: u64,
}

/// Verifies the vault. `full` decrypts every chunk; otherwise only headers
/// and lengths are checked. `progress` gets (bytes done, bytes total).
pub fn verify(
    vault: &Vault,
    full: bool,
    workers: usize,
    progress: &mut (dyn FnMut(u64, u64) + Send),
) -> Result<VerifyReport> {
    let mut report = VerifyReport {
        index_problems: vault.store().integrity_problems()?,
        rule_problems: vault.tree().rule_problems(),
        ..Default::default()
    };
    if let Some(roster) = vault.roster()? {
        for e in &roster.entries {
            let has_slot = vault.header().has_device_slot(&e.public.device_id);
            if e.can_unlock && !has_slot {
                report
                    .rule_problems
                    .push("an unlock-capable device in the roster is missing its header slot");
            } else if !e.can_unlock && has_slot {
                report
                    .rule_problems
                    .push("a non-unlock device in the roster still has a header slot");
            }
        }
        for id in vault.header().device_ids() {
            if roster.get(&id).is_none() {
                report
                    .rule_problems
                    .push("a device header slot is missing from the device roster");
            }
        }
    } else if !vault.header().device_ids().is_empty() {
        report
            .rule_problems
            .push("device header slots exist without a device roster");
    }
    let mut files: Vec<Item> = Vec::new();
    let mut file_count = 0;
    for (id, e) in vault.tree().iter() {
        if let Some(b) = &e.blob {
            file_count += 1;
            files.push(Item {
                node: *id,
                blob: b.id,
                key: b.key.clone(),
                size: e.record.size.unwrap_or(0),
            });
        }
        for d in &e.derivatives {
            let size = match d.kind {
                1 => e.record.thumb.map(|t| t.1),
                _ => e.record.preview.map(|p| p.1),
            };
            files.push(Item {
                node: *id,
                blob: d.blob.id,
                key: d.blob.key.clone(),
                size: size.unwrap_or(0),
            });
        }
    }
    let total: u64 = files.iter().map(|f| f.size).sum();
    let next = AtomicUsize::new(0);
    let done_bytes = AtomicU64::new(0);
    let problems = Mutex::new((Vec::new(), Vec::new()));
    let fatal = Mutex::new(None);
    let (store, keys) = (vault.store().blobs(), vault.keys());

    thread::scope(|scope| {
        for _ in 0..workers.max(1) {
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
                    let Some(item) = files.get(i) else { return };
                    match check(store, keys, item, full, &mut chunk) {
                        Ok(()) => {}
                        Err(Error::Corrupt("blob file missing")) => {
                            problems.lock().unwrap().0.push(item.node)
                        }
                        Err(Error::Corrupt(_) | Error::Crypto(_)) => {
                            problems.lock().unwrap().1.push(item.node)
                        }
                        Err(e) => {
                            fatal.lock().unwrap().get_or_insert(e);
                            return;
                        }
                    }
                    done_bytes.fetch_add(item.size, Ordering::Relaxed);
                }
            });
        }
        let mut last = Instant::now();
        while next.load(Ordering::Relaxed) < files.len() + workers.max(1) {
            if fatal.lock().unwrap().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
            if last.elapsed() >= Duration::from_millis(500) {
                progress(done_bytes.load(Ordering::Relaxed), total);
                last = Instant::now();
            }
        }
    });
    if let Some(e) = fatal.into_inner().unwrap() {
        return Err(e);
    }
    progress(done_bytes.load(Ordering::Relaxed), total);
    let (mut missing, mut damaged) = problems.into_inner().unwrap();
    missing.sort_unstable();
    missing.dedup();
    damaged.sort_unstable();
    damaged.dedup();
    report.files = file_count;
    report.bytes = done_bytes.into_inner();
    report.missing = missing;
    report.damaged = damaged;
    Ok(report)
}

fn check(store: &BlobStore, keys: &VaultKeys, item: &Item, full: bool, chunk: &mut SecretBuf) -> Result<()> {
    let mut reader = BlobReader::open(store, keys, &item.blob, &item.key, item.size)?;
    if full {
        for i in 0..reader.layout().chunk_count() {
            reader.read_chunk(i, chunk)?;
        }
        chunk.clear();
    }
    Ok(())
}
