//! Drop box ingestion helpers (FORMAT.md section 16).
//!
//! Shared by the browser WASM worker, the CLI (`Vault` and `remote.rs`), and
//! the Android UniFFI bindings so every client opens sealed drop items and
//! verifies kind-2 locked background uploads with the exact same rules.

use kerosene_crypto::{
    BLOB_HEADER_LEN, BlobId, DROP_VERSION, DeviceRoster, DropKind, DropUpload, LogEntry, LogEvent, NodeId,
    VaultKeys, blob_file_len, check_blob_header, decode_log_entries, drop_reject_reason, open_drop,
    verify_drop_upload_payload,
};
use rand_core::CryptoRng;

use crate::Result;
use crate::media::{Derivative, MediaInfo, MediaUpdate, NewDerivative};
use crate::tree::{Edit, NewFile, OnConflict, Tree};

/// Result of opening a batch of raw drop items fetched from `drop/` or
/// `GET /api/drop` (kind-1 server events and kind-3 panics only).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DropIngest {
    /// Decoded log entries from kind-1 (`ServerEvent`) and kind-3 (`Panic`) items,
    /// sorted chronologically by timestamp.
    pub entries: Vec<LogEntry>,
    /// Item IDs that were successfully decoded and should be deleted from the
    /// drop box once the log write lands.
    pub delete_ids: Vec<BlobId>,
    /// Total failed unlock attempts reported across the ingested items (sum of
    /// `detail` across `LogEvent::FailedUnlocks` entries).
    pub failed_unlocks: u64,
    /// Number of items left untouched (unknown/future kind, unsupported
    /// version, or unauthenticated ciphertext).
    pub skipped: usize,
}

/// One cryptographically verified kind-2 locked background upload waiting for
/// blob-head verification and atomic adoption into Photos (`FORMAT.md` section 16.5).
pub struct VerifiedDropUpload {
    /// Drop item ID in `drop/` (deleted after the Photos write commits).
    pub item_id: BlobId,
    /// Verified payload (holds `FileKey`s in locked memory).
    pub upload: DropUpload,
}

/// Result of opening a full batch of drop items (kind-1 server events, kind-3
/// panics, and kind-2 locked background photo/video uploads).
#[derive(Default)]
pub struct FullDropIngest {
    /// Decoded server/panic log entries plus `DropUploadRejected` entries for
    /// any tampered, forged, or revoked kind-2 items.
    pub entries: Vec<LogEntry>,
    /// Item IDs consumed (kind 1 & 3) or rejected (bad kind 2) and ready to
    /// delete from `drop/`.
    pub delete_ids: Vec<BlobId>,
    /// Drop blob IDs belonging to rejected kind-2 items so the server can free
    /// their quota space.
    pub delete_blobs: Vec<BlobId>,
    /// Verified kind-2 uploads to validate against `drop/blobs/` headers and
    /// ingest one write per item.
    pub uploads: Vec<VerifiedDropUpload>,
    /// Total failed unlock attempts across kind-1 entries.
    pub failed_unlocks: u64,
    /// Non-kind-2 items left untouched (unknown/future version or kind).
    pub skipped: usize,
}

fn coalesce_log_entries(entries: &mut Vec<LogEntry>) {
    entries.sort_by_key(|e| e.time);
    // The server writes the first failed attempt at once and coalesces the
    // rest (FORMAT.md 16.3): failures with nothing else between them are one
    // run of guessing, shown as one entry at the time of the last of them.
    let mut merged: Vec<LogEntry> = Vec::with_capacity(entries.len());
    for e in entries.drain(..) {
        match merged.last_mut() {
            Some(last) if last.event == LogEvent::FailedUnlocks && e.event == LogEvent::FailedUnlocks => {
                last.detail = last.detail.saturating_add(e.detail);
                last.time = e.time;
            }
            _ => merged.push(e),
        }
    }
    *entries = merged;
}

/// Opens every raw drop item in `items` under `keys`.
///
/// Kind-1 (`DropKind::ServerEvent`) and kind-3 (`DropKind::Panic`) items are
/// consumed and marked for deletion; other kinds (`FileUpload`) or items that
/// fail authentication are left in place and counted in [`DropIngest::skipped`].
pub fn open_drop_items(keys: &VaultKeys, items: &[(BlobId, Vec<u8>)]) -> DropIngest {
    let mut out = DropIngest::default();
    for (id, raw) in items {
        let Ok(opened) = open_drop(keys, raw) else {
            out.skipped += 1;
            continue;
        };
        if !matches!(opened.kind, DropKind::ServerEvent | DropKind::Panic) {
            out.skipped += 1;
            continue;
        }
        let Ok(entries) = decode_log_entries(opened.payload.as_slice()) else {
            out.skipped += 1;
            continue;
        };
        for entry in &entries {
            if entry.event == LogEvent::FailedUnlocks {
                out.failed_unlocks = out.failed_unlocks.saturating_add(entry.detail);
            }
        }
        out.entries.extend(entries);
        out.delete_ids.push(*id);
    }
    coalesce_log_entries(&mut out.entries);
    out
}

/// Opens every raw drop item in `items` under `keys`, verifying kind-2 locked
/// background uploads against the verified `roster` (`FORMAT.md` section 16.5).
///
/// Any bad, forged, non-uploader, or revoked kind-2 item is NEVER returned in
/// `uploads`: instead it produces a `LogEvent::DropUploadRejected` entry and is
/// marked for deletion (along with any claimed drop blob IDs).
pub fn open_drop_items_with_roster(
    keys: &VaultKeys,
    roster: Option<&DeviceRoster>,
    items: &[(BlobId, Vec<u8>)],
    now_ms: i64,
) -> FullDropIngest {
    let mut out = FullDropIngest::default();
    for (id, raw) in items {
        let claims_upload = raw.len() >= 2 && raw[0] == DROP_VERSION && raw[1] == DropKind::FileUpload as u8;
        let opened = match open_drop(keys, raw) {
            Ok(o) => o,
            Err(_) => {
                if claims_upload {
                    out.entries.push(LogEntry {
                        time: now_ms,
                        event: LogEvent::DropUploadRejected,
                        device_id: [0; 16],
                        detail: drop_reject_reason::MALFORMED,
                    });
                    out.delete_ids.push(*id);
                } else {
                    out.skipped += 1;
                }
                continue;
            }
        };
        match opened.kind {
            DropKind::ServerEvent | DropKind::Panic => {
                let Ok(entries) = decode_log_entries(opened.payload.as_slice()) else {
                    out.skipped += 1;
                    continue;
                };
                for entry in &entries {
                    if entry.event == LogEvent::FailedUnlocks {
                        out.failed_unlocks = out.failed_unlocks.saturating_add(entry.detail);
                    }
                }
                out.entries.extend(entries);
                out.delete_ids.push(*id);
            }
            DropKind::FileUpload => {
                match verify_drop_upload_payload(keys.vault_id(), roster, opened.payload.as_slice()) {
                    Ok(upload) => out.uploads.push(VerifiedDropUpload { item_id: *id, upload }),
                    Err(rej) => {
                        out.entries.push(LogEntry {
                            time: now_ms,
                            event: LogEvent::DropUploadRejected,
                            device_id: rej.device_id,
                            detail: rej.reason,
                        });
                        out.delete_ids.push(*id);
                        out.delete_blobs.extend(rej.blobs);
                    }
                }
            }
        }
    }
    coalesce_log_entries(&mut out.entries);
    out
}

/// Checks a drop blob's 28-byte STREAM header and file length against its
/// declared `blob` ID and exact plaintext `exact_size` (requiring Padmé
/// padding, `FORMAT.md` sections 11.8 and 16.5).
pub fn verify_drop_blob_head(
    blob: &BlobId,
    exact_size: u64,
    header: &[u8; BLOB_HEADER_LEN],
    actual_len: u64,
) -> bool {
    matches!(check_blob_header(header, blob), Ok(true)) && actual_len == blob_file_len(exact_size, true)
}

/// Returns `true` if `blob` is already referenced by any node in `tree`
/// (idempotency guard when a client crashes between committing a Photos write
/// and deleting the kind-2 drop item).
pub fn tree_has_blob(tree: &Tree, blob: &BlobId) -> bool {
    tree.iter()
        .any(|(_, e)| e.blob.as_ref().is_some_and(|b| b.id == *blob))
}

/// Wraps `upload`'s file key(s) under `keys` and adds the photo/video into
/// `photos_root` (renaming on a name clash) with all verified metadata and
/// optional WebP thumbnail (`FORMAT.md` section 16.5).
pub fn apply_drop_upload_to_edit<R: CryptoRng + ?Sized>(
    keys: &VaultKeys,
    rng: &mut R,
    edit: &mut Edit<'_>,
    photos_root: &NodeId,
    upload: &DropUpload,
) -> Result<NodeId> {
    let wrapped_main = keys.wrap_file_key(rng, &upload.file_key, &upload.blob);
    let (node_id, _) = edit.add_file(
        photos_root,
        &upload.name,
        NewFile {
            size: upload.size,
            modified_ms: upload.modified,
            blob: upload.blob,
            key: wrapped_main,
            padded: true,
        },
        OnConflict::Rename,
    )?;
    let mut derivatives = Vec::new();
    let has_thumb = upload.thumb.is_some();
    if let Some((tb, tk, tsize)) = &upload.thumb {
        derivatives.push(NewDerivative {
            kind: Derivative::Thumb,
            blob: *tb,
            key: keys.wrap_file_key(rng, tk, tb),
            size: *tsize,
        });
    }
    edit.set_media(
        &node_id,
        &MediaUpdate {
            info: MediaInfo {
                kind: Some(upload.media),
                taken: upload.taken,
                taken_fallback: None,
                width: upload.width,
                height: upload.height,
                duration: upload.duration,
                camera: upload.camera.clone(),
                position: upload.position,
                thumbhash: upload.thumbhash.clone(),
            },
            derivatives,
            done: has_thumb,
        },
    )?;
    Ok(node_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kerosene_crypto::{encode_log_entries, seal_drop, testing};

    fn item(keys: &VaultKeys, entries: &[LogEntry]) -> (BlobId, Vec<u8>) {
        item_of(keys, DropKind::ServerEvent, entries)
    }

    fn item_of(keys: &VaultKeys, kind: DropKind, entries: &[LogEntry]) -> (BlobId, Vec<u8>) {
        let mut rng = crate::os_rng();
        let public = keys.drop_public_key(1).unwrap();
        let payload = encode_log_entries(entries).unwrap();
        let sealed = seal_drop(&mut rng, keys.vault_id(), &public, kind, &payload).unwrap();
        (BlobId::generate(&mut rng), sealed.as_bytes().to_vec())
    }

    fn e(time: i64, event: LogEvent, detail: u64) -> LogEntry {
        LogEntry {
            time,
            event,
            device_id: [0; 16],
            detail,
        }
    }

    #[test]
    fn coalesced_failures_read_as_one_run_and_others_stay_apart() {
        let keys = testing::vault_keys([1; 16], &[2; 32]).unwrap();
        let other = testing::vault_keys([1; 16], &[3; 32]).unwrap();
        let items = [
            item(
                &keys,
                &[
                    e(10, LogEvent::ServerStarted, 0),
                    e(20, LogEvent::FailedUnlocks, 1),
                ],
            ),
            item(
                &keys,
                &[
                    e(30, LogEvent::FailedUnlocks, 999),
                    e(30, LogEvent::UnlockPassword, 0),
                ],
            ),
            item(
                &keys,
                &[e(40, LogEvent::Lock, 1), e(50, LogEvent::FailedUnlocks, 2)],
            ),
            item(&other, &[e(60, LogEvent::FailedUnlocks, 7)]),
        ];
        let got = open_drop_items(&keys, &items);
        assert_eq!(got.failed_unlocks, 1002);
        assert_eq!(got.skipped, 1);
        assert_eq!(got.delete_ids, items[..3].iter().map(|i| i.0).collect::<Vec<_>>());
        let seen: Vec<_> = got.entries.iter().map(|x| (x.time, x.event, x.detail)).collect();
        assert_eq!(
            seen,
            vec![
                (10, LogEvent::ServerStarted, 0),
                (30, LogEvent::FailedUnlocks, 1000),
                (30, LogEvent::UnlockPassword, 0),
                (40, LogEvent::Lock, 1),
                (50, LogEvent::FailedUnlocks, 2),
            ]
        );
    }

    #[test]
    fn panic_items_are_read_and_uploads_left_alone() {
        let keys = testing::vault_keys([1; 16], &[2; 32]).unwrap();
        let blocked = LogEntry {
            time: 11,
            event: LogEvent::DeviceBlocked,
            device_id: [9; 16],
            detail: 0,
        };
        let items = [
            item_of(&keys, DropKind::Panic, &[e(10, LogEvent::Panic, 2), blocked]),
            item_of(&keys, DropKind::FileUpload, &[e(20, LogEvent::Lock, 4)]),
        ];
        let got = open_drop_items(&keys, &items);
        assert_eq!(got.skipped, 1);
        assert_eq!(got.delete_ids, vec![items[0].0]);
        assert_eq!(got.entries, vec![e(10, LogEvent::Panic, 2), blocked]);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn kind2_upload_verification_rejection_and_photos_apply() {
        use kerosene_crypto::{
            BlobEncryptor, Ciphertext, DeviceKeyPair, DeviceRole, DeviceRosterEntry, FileKey, MediaKind,
            seal_drop_upload,
        };

        let keys = testing::vault_keys([4; 16], &[5; 32]).unwrap();
        let mut rng = crate::os_rng();
        let dk = keys.drop_public_key(1).unwrap();
        let uploader = DeviceKeyPair::generate(&mut rng).unwrap();
        let client_dev = DeviceKeyPair::generate(&mut rng).unwrap();
        let revoked_dev = DeviceKeyPair::generate(&mut rng).unwrap();

        let mut roster = DeviceRoster::new(1).unwrap();
        roster
            .upsert(DeviceRosterEntry {
                public: uploader.public().clone(),
                role: DeviceRole::Uploader,
                can_unlock: false,
                created: 100,
                name: "Test Phone uploader".into(),
            })
            .unwrap();
        roster
            .upsert(DeviceRosterEntry {
                public: client_dev.public().clone(),
                role: DeviceRole::Client,
                can_unlock: true,
                created: 100,
                name: "Test Phone".into(),
            })
            .unwrap();

        // Build a real padded blob so we can test verify_drop_blob_head too.
        let photo_id = BlobId::generate(&mut rng);
        let photo_key = FileKey::generate(&mut rng).unwrap();
        let mut ct = Ciphertext::new();
        let mut enc = BlobEncryptor::new_padded(&photo_key, &photo_id, 123, &mut ct).unwrap();
        enc.update(&[0x55; 123], &mut ct).unwrap();
        enc.finish(&mut ct).unwrap();
        let hdr: [u8; BLOB_HEADER_LEN] = ct.as_bytes()[..BLOB_HEADER_LEN].try_into().unwrap();
        assert!(verify_drop_blob_head(&photo_id, 123, &hdr, ct.len() as u64));
        assert!(!verify_drop_blob_head(&photo_id, 200, &hdr, ct.len() as u64));
        assert!(!verify_drop_blob_head(&photo_id, 123, &hdr, ct.len() as u64 + 1));
        assert!(!verify_drop_blob_head(
            &BlobId::generate(&mut rng),
            123,
            &hdr,
            ct.len() as u64
        ));

        // 1. Valid kind-2 upload.
        let valid_up = DropUpload {
            device_id: uploader.device_id(),
            blob: photo_id,
            file_key: photo_key,
            thumb: None,
            name: "IMG_001.jpg".into(),
            size: 123,
            modified: 1_764_300_000_000,
            media: MediaKind::Photo,
            taken: Some(1_764_299_000_000),
            width: Some(800),
            height: Some(600),
            duration: None,
            camera: Some("Test Phone".into()),
            position: None,
            thumbhash: None,
            mime: Some("image/jpeg".into()),
        };
        let valid_item = (
            BlobId::generate(&mut rng),
            seal_drop_upload(&mut rng, keys.vault_id(), &dk, &uploader, &valid_up)
                .unwrap()
                .as_bytes()
                .to_vec(),
        );

        // 2. Revoked uploader item.
        let rev_up = DropUpload {
            device_id: revoked_dev.device_id(),
            blob: BlobId::generate(&mut rng),
            file_key: FileKey::generate(&mut rng).unwrap(),
            thumb: None,
            name: "revoked.jpg".into(),
            size: 10,
            modified: 1,
            media: MediaKind::Photo,
            taken: None,
            width: None,
            height: None,
            duration: None,
            camera: None,
            position: None,
            thumbhash: None,
            mime: None,
        };
        let rev_blob = rev_up.blob;
        let rev_item = (
            BlobId::generate(&mut rng),
            seal_drop_upload(&mut rng, keys.vault_id(), &dk, &revoked_dev, &rev_up)
                .unwrap()
                .as_bytes()
                .to_vec(),
        );

        // 3. Tampered (corrupt ciphertext) kind-2 item.
        let mut bad_ct = valid_item.1.clone();
        *bad_ct.last_mut().unwrap() ^= 0xff;
        let bad_item = (BlobId::generate(&mut rng), bad_ct);

        let full = open_drop_items_with_roster(
            &keys,
            Some(&roster),
            &[valid_item.clone(), rev_item.clone(), bad_item.clone()],
            999,
        );
        assert_eq!(full.uploads.len(), 1);
        assert_eq!(full.uploads[0].item_id, valid_item.0);
        assert_eq!(full.delete_ids, vec![rev_item.0, bad_item.0]);
        assert_eq!(full.delete_blobs, vec![rev_blob]);
        assert_eq!(full.entries.len(), 2);
        assert!(
            full.entries
                .iter()
                .all(|e| e.event == LogEvent::DropUploadRejected)
        );
        assert_eq!(full.entries[0].detail, drop_reject_reason::UNKNOWN_OR_REVOKED);
        assert_eq!(full.entries[1].detail, drop_reject_reason::MALFORMED);

        // Apply the verified upload to a Tree twice: second time gets renamed on name clash,
        // and tree_has_blob detects the duplicate blob ID.
        let mut tree = Tree::empty();
        let init_prep = {
            let mut edit = tree.edit(1);
            edit.create_roots().unwrap();
            edit.finish(&keys, &mut rng).unwrap()
        };
        tree.commit(init_prep, 1).unwrap();
        let photos = tree.photos_root();
        assert!(!tree_has_blob(&tree, &photo_id));
        let prep = {
            let mut edit = tree.edit(2);
            apply_drop_upload_to_edit(&keys, &mut rng, &mut edit, &photos, &full.uploads[0].upload).unwrap();
            edit.finish(&keys, &mut rng).unwrap()
        };
        tree.commit(prep, 2).unwrap();
        assert!(tree_has_blob(&tree, &photo_id));
    }
}
