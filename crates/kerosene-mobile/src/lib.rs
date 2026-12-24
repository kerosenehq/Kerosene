//! Kerosene native mobile core (UniFFI).
//!
//! Owns all cryptography, post-quantum TLS 1.3 (`X25519MLKEM768`) with strict
//! in-app CA pinning, first-contact rollback anchoring, E2EE tree verification,
//! PQ device keys (`FORMAT.md` section 13), random-access STREAM decryption, and
//! chunked padded uploads.
//!
//! Raw vault keys and decrypted plaintext never persist to flash; Kotlin is a
//! thin UI layer over this crate.

#![warn(missing_docs)]

mod error;
mod http;
mod pairing;
mod store;

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{Read, Write as IoWrite};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use kerosene_client::media::{Derivative, MediaInfo, MediaType, MediaUpdate, NewDerivative, media_type};
use kerosene_client::zip::ZipWriter;
use kerosene_client::{
    BlobRef, Edit, Entry, NewFile, OnConflict, Tree, apply_drop_upload_to_edit, feed, mime,
    open_drop_items_with_roster, photos, search, time, tree_has_blob, verify_drop_blob_head,
};
use kerosene_crypto::secret::{LockPolicy, SecretBuf, set_lock_policy};
use kerosene_crypto::{
    BLOB_HEADER_LEN, BlobDecryptor, BlobEncryptor, BlobId, CHUNK_SIZE, Ciphertext, DEVICE_SEEDS_LEN,
    DeviceId, DeviceKeyPair, DevicePublicKey, DeviceRole, DeviceRoster, DeviceRosterEntry, DropPublicKey,
    DropUpload, FileKey, LogEntry, LogEvent, MediaKind, NodeId, NodeKind, PanicAction, Password,
    PublicParams, RecoveryKey, VaultHeader, VaultKeys, WrappedFileKey, blob_file_len, check_device_name,
    drop_reject_reason, seal_drop_upload,
};
use rand_core::Rng;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub use crate::error::{MobileError, Result};
pub use crate::pairing::{AnchorInfo, PairingInfo};
pub use crate::store::PairedServer;

use crate::http::{HttpClient, PairingFetchError, fetch_and_verify_ca};
use crate::pairing::{MAX_FALLBACK_URLS, hex, parse_hex16, validate_fallback_url};
use crate::store::{
    PinnedDropTarget, SeenFile, clear_drop_target, clear_paired, load_dedup_hashes, load_drop_target,
    load_paired, mark_dedup_hash, pin_anchor, save_drop_target, save_paired,
};

uniffi::setup_scaffolding!();

static INIT_POLICY: Once = Once::new();

fn init_platform() {
    INIT_POLICY.call_once(|| {
        // Android apps run with a small default RLIMIT_MEMLOCK (typically 64 KiB).
        // BestEffort still locks small key slots while allowing Argon2id's 256 MiB
        // working buffer to get MADV_DONTDUMP + MADV_WIPEONFORK + wipe-on-drop.
        #[cfg(target_os = "android")]
        set_lock_policy(LockPolicy::BestEffort);
        #[cfg(not(target_os = "android"))]
        {
            let _ = (LockPolicy::BestEffort, set_lock_policy);
        }
    });
}

/// Newly generated post-quantum device identity.
///
/// The caller MUST immediately wrap `seeds_160` inside Android Keystore /
/// StrongBox and zeroize its copy of `seeds_160` in a `finally` block.
#[derive(Debug, Clone, uniffi::Record)]
pub struct GeneratedDevice {
    /// 32-char lowercase hex device identifier.
    pub device_id: String,
    /// Short out-of-band confirmation fingerprint (`XXXX-XXXX-...`).
    pub fingerprint_short: String,
    /// 3,218-byte wire public key bundle (`FORMAT.md` section 13.2).
    pub public_bundle: Vec<u8>,
    /// 160-byte canonical private seeds (`sk_x || seed_ml || seed_ed || seed_mldsa`).
    pub seeds_160: Vec<u8>,
}

/// Public server status returned by `/api/status` over the pinned CA.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ServerStatus {
    /// Paired server URL.
    pub url: String,
    /// Pinned CA SHA-256 fingerprint (64 hex chars).
    pub ca_fingerprint: String,
    /// Server software version string.
    pub server_version: String,
    /// Whether the server currently holds an unlocked index.
    pub unlocked_on_server: bool,
    /// Whether end-to-end encryption is active.
    pub e2ee: bool,
}

/// Root folder identifiers of the unlocked vault.
#[derive(Debug, Clone, uniffi::Record)]
pub struct VaultRoots {
    /// Files root node ID (32 hex chars).
    pub files_root_id: String,
    /// Photos root node ID (32 hex chars).
    pub photos_root_id: String,
}

/// One breadcrumb segment from a root down to a folder.
#[derive(Debug, Clone, uniffi::Record)]
pub struct Breadcrumb {
    /// Folder node ID (32 hex chars).
    pub id: String,
    /// Display name.
    pub name: String,
}

/// A decrypted folder or file node for UI rendering.
#[derive(Debug, Clone, uniffi::Record)]
pub struct NodeItem {
    /// Node ID (32 hex chars).
    pub id: String,
    /// Parent folder node ID (None for roots).
    pub parent_id: Option<String>,
    /// UTF-8 file or folder name.
    pub name: String,
    /// True if folder, false if file.
    pub is_folder: bool,
    /// Exact plaintext size in bytes (0 for folders).
    pub size: u64,
    /// Creation timestamp (Unix ms).
    pub created_ms: i64,
    /// Modification timestamp (Unix ms).
    pub modified_ms: i64,
    /// Trash timestamp (Unix ms) if trashed.
    pub trashed_ms: Option<i64>,
    /// Guessed or stored MIME type.
    pub mime: String,
    /// 0 = none, 1 = photo, 2 = video.
    pub media_kind: u8,
    /// EXIF / media capture time (Unix ms).
    pub taken_ms: Option<i64>,
    /// Display width in pixels.
    pub width: Option<u64>,
    /// Display height in pixels.
    pub height: Option<u64>,
    /// Video/audio duration in milliseconds.
    pub duration_ms: Option<u64>,
    /// Camera make and model.
    pub camera: Option<String>,
    /// Latitude in units of 10^-7 degrees.
    pub lat_e7: Option<i64>,
    /// Longitude in units of 10^-7 degrees.
    pub lon_e7: Option<i64>,
    /// ThumbHash placeholder bytes (if available).
    pub thumbhash: Option<Vec<u8>>,
    /// True if a 320 px thumbnail blob is attached.
    pub has_thumb: bool,
    /// True if a 1920 px preview blob is attached.
    pub has_preview: bool,
    /// Human-readable relative path (e.g. `Documents/Work` or `Photos`).
    pub path_display: String,
    /// Marked as a favorite (FORMAT.md 15).
    pub favorite: bool,
}

/// A photo album (FORMAT.md 15) for the album grid.
#[derive(Debug, Clone, uniffi::Record)]
pub struct AlbumInfo {
    /// Album node ID (32 hex chars).
    pub id: String,
    /// Album name.
    pub name: String,
    /// Live photos and videos in it.
    pub count: u32,
    /// The photo shown as cover: the chosen one if still in the album,
    /// else the newest.
    pub cover_id: Option<String>,
    /// The cover's ThumbHash placeholder.
    pub cover_thumbhash: Option<Vec<u8>>,
    /// The cover has a thumbnail blob.
    pub cover_has_thumb: bool,
    /// The cover the user picked, if any.
    pub chosen_cover_id: Option<String>,
    /// Capture time of the newest item (Unix ms).
    pub newest_ms: Option<i64>,
    /// Capture time of the oldest item (Unix ms).
    pub oldest_ms: Option<i64>,
}

/// One month bucket in the Photos timeline (`YYYY-MM`).
#[derive(Debug, Clone, uniffi::Record)]
pub struct PhotoBucket {
    /// `YYYY-MM` UTC month label.
    pub month: String,
    /// Number of photos and videos in this month.
    pub count: u32,
}

/// Vault storage summary computed from verified client records.
#[derive(Debug, Clone, uniffi::Record)]
pub struct StorageSummary {
    /// Total plaintext bytes in live files.
    pub live_bytes: u64,
    /// Total plaintext bytes in trashed files.
    pub trash_bytes: u64,
    /// Count of live files.
    pub file_count: u64,
    /// Count of live folders (excluding roots).
    pub folder_count: u64,
    /// Count of live photos.
    pub photo_count: u64,
    /// Count of live videos.
    pub video_count: u64,
}

/// One enrolled PQ device from the verified `vault.roster`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct DeviceInfo {
    /// 32-char lowercase hex device ID.
    pub device_id: String,
    /// Human-readable device name.
    pub name: String,
    /// Short confirmation fingerprint (`XXXX-XXXX-...`).
    pub fingerprint_short: String,
    /// Role label (`"client"` or `"sync"`).
    pub role: String,
    /// Whether this device holds a slot 4 unlock key.
    pub can_unlock: bool,
    /// Enrollment timestamp (Unix ms).
    pub created_ms: i64,
}

/// One entry of the sealed activity log (FORMAT.md section 16.4), newest first.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ActivityEntry {
    /// Position in the log (oldest = 0); stable across reloads for a page set.
    pub seq: u64,
    /// Event time, milliseconds since the Unix epoch.
    pub time_ms: i64,
    /// `LogEvent` code (1..=14).
    pub event: u8,
    /// Hex device ID the event concerns, when any.
    pub device_id: Option<String>,
    /// That device's roster name, when it is (still) enrolled.
    pub device_name: Option<String>,
    /// Event-specific number (failed attempts, lock reason, role, ...).
    pub detail: u64,
}

/// Native media metadata and optional thumbnails produced on-device before upload.
#[derive(Debug, Clone, uniffi::Record)]
pub struct UploadMedia {
    /// 1 = photo, 2 = video.
    pub media_kind: u8,
    /// Capture timestamp (Unix ms).
    pub taken_ms: Option<i64>,
    /// Display width in pixels.
    pub width: Option<u64>,
    /// Display height in pixels.
    pub height: Option<u64>,
    /// Duration in milliseconds (videos).
    pub duration_ms: Option<u64>,
    /// Camera make and model.
    pub camera: Option<String>,
    /// Latitude in units of 10^-7 degrees.
    pub lat_e7: Option<i64>,
    /// Longitude in units of 10^-7 degrees.
    pub lon_e7: Option<i64>,
    /// ThumbHash placeholder bytes.
    pub thumbhash: Option<Vec<u8>>,
    /// Encoded 320 px WebP/JPEG thumbnail bytes (encrypted before upload).
    pub thumb_bytes: Option<Vec<u8>>,
    /// Encoded 1920 px WebP/JPEG preview bytes (encrypted before upload).
    pub preview_bytes: Option<Vec<u8>>,
}

// ---------------------------------------------------------------------------
// Free functions exposed to Kotlin/Swift

/// Parses a scanned `Add a device` QR code URL (`https://host:port/setup#fp=...`).
#[uniffi::export]
pub fn parse_pairing_qr(raw: String) -> Result<PairingInfo> {
    crate::pairing::parse_pairing_qr(&raw)
}

/// Pairs with a Kerosene server by downloading `/ca.crt`, verifying its SHA-256
/// fingerprint in constant time, verifying a strict TLS 1.3 handshake to
/// `/api/status`, persisting the CA locally, and pinning any first-contact
/// rollback anchor from the QR code.
///
/// When `fallback_urls` is non-empty (from a QR code's `&fb=` parameters),
/// each entry is re-validated to be a literal `https://<private-ip>:<port>`
/// (at most 2 kept; invalid entries dropped). Fallbacks are attempted ONLY
/// when the primary URL fails to resolve or connect before any TLS bytes are
/// verified. Any TLS, certificate or fingerprint error aborts immediately.
#[uniffi::export]
pub fn pair_server(
    state_dir: String,
    url: String,
    ca_fingerprint: String,
    anchor: Option<AnchorInfo>,
    fallback_urls: Vec<String>,
) -> Result<PairedServer> {
    init_platform();
    let clean_url = url.trim().trim_end_matches('/').to_owned();
    let mut validated_fallbacks = Vec::new();
    for raw in fallback_urls {
        if validated_fallbacks.len() >= MAX_FALLBACK_URLS {
            break;
        }
        if let Some(valid) = validate_fallback_url(&raw)
            && valid != clean_url
            && !validated_fallbacks.contains(&valid)
        {
            validated_fallbacks.push(valid);
        }
    }
    pair_server_candidates(
        &state_dir,
        &clean_url,
        &ca_fingerprint,
        anchor,
        &validated_fallbacks,
    )
}

fn pair_server_candidates(
    state_dir: &str,
    primary_url: &str,
    ca_fingerprint: &str,
    anchor: Option<AnchorInfo>,
    fallback_urls: &[String],
) -> Result<PairedServer> {
    let clean_fp: String = ca_fingerprint
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if clean_fp.len() != 64 {
        return Err(MobileError::InvalidInput {
            detail: "CA fingerprint must be 64 hex characters".into(),
        });
    }
    let clean_primary = primary_url.trim().trim_end_matches('/').to_owned();
    let mut candidates: Vec<String> = Vec::with_capacity(1 + fallback_urls.len());
    candidates.push(clean_primary);
    for fb in fallback_urls {
        let c = fb.trim().trim_end_matches('/').to_owned();
        if !candidates.contains(&c) {
            candidates.push(c);
        }
    }

    let mut failures: Vec<(String, String)> = Vec::new();
    let mut succeeded: Option<(String, String)> = None;
    for candidate in &candidates {
        match fetch_and_verify_ca(candidate, &clean_fp) {
            Ok(pem) => {
                succeeded = Some((candidate.clone(), pem));
                break;
            }
            Err(PairingFetchError::Connect(reason)) => {
                failures.push((candidate.clone(), reason));
            }
            Err(PairingFetchError::Fatal(err)) => {
                // Never fall back on TLS failure, untrusted cert, fingerprint
                // mismatch, or HTTP error.
                return Err(err);
            }
        }
    }
    let Some((matched_url, pem)) = succeeded else {
        let summary = failures
            .iter()
            .map(|(u, why)| format!("{u}: {why}"))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(MobileError::Network {
            detail: format!("could not reach server (tried {summary})"),
        });
    };

    let server = PairedServer {
        url: matched_url,
        ca_fingerprint: clean_fp,
    };
    let dir = Path::new(state_dir);
    save_paired(dir, &server, &pem)?;
    if let Some(a) = anchor {
        pin_anchor(dir, &a)?;
    }
    Ok(server)
}

/// Loads the currently paired server, if any.
#[uniffi::export]
pub fn load_paired_server(state_dir: String) -> Result<Option<PairedServer>> {
    Ok(load_paired(Path::new(&state_dir))?.map(|(s, _)| s))
}

/// Removes the paired server and pinned CA from local state.
#[uniffi::export]
pub fn unpair_server(state_dir: String) -> Result<()> {
    let dir = Path::new(&state_dir);
    let _ = std::fs::remove_file(dir.join(PANIC_TARGETS));
    clear_paired(dir)
}

/// A device the panic screen can block, from the roster this phone last saw.
#[derive(uniffi::Record, Debug, Clone)]
pub struct PanicTarget {
    /// 32-char lowercase hex device ID.
    pub device_id: String,
    /// Its roster name (empty if unknown).
    pub name: String,
}

const PANIC_TARGETS: &str = "panic-targets.json";

/// The roster's device IDs and names as of this phone's last unlock, so a
/// locked phone can pick a device to block. App-private storage; names only,
/// no keys.
fn save_panic_targets(state_dir: &Path, roster: &DeviceRoster) -> Result<()> {
    let list: Vec<serde_json::Value> = roster
        .entries
        .iter()
        .filter(|e| e.can_unlock || e.role == DeviceRole::Uploader)
        .map(|e| serde_json::json!({ "id": e.public.device_id.to_string(), "name": e.name }))
        .collect();
    std::fs::create_dir_all(state_dir).map_err(|e| MobileError::Internal {
        detail: format!("create state dir: {e}"),
    })?;
    let tmp = state_dir.join(format!("{PANIC_TARGETS}.tmp"));
    std::fs::write(&tmp, serde_json::Value::Array(list).to_string()).map_err(|e| MobileError::Internal {
        detail: format!("write panic targets: {e}"),
    })?;
    std::fs::rename(&tmp, state_dir.join(PANIC_TARGETS)).map_err(|e| MobileError::Internal {
        detail: format!("write panic targets: {e}"),
    })?;
    Ok(())
}

/// Devices the panic screen offers to block (all but `own_device_id`).
#[uniffi::export]
pub fn panic_targets(state_dir: String, own_device_id: String) -> Vec<PanicTarget> {
    let Ok(text) = std::fs::read_to_string(Path::new(&state_dir).join(PANIC_TARGETS)) else {
        return Vec::new();
    };
    let Ok(serde_json::Value::Array(list)) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|v| {
            let id = v["id"].as_str()?;
            DeviceId::from_hex(id).ok()?;
            (id != own_device_id).then(|| PanicTarget {
                device_id: id.to_owned(),
                name: v["name"].as_str().unwrap_or_default().to_owned(),
            })
        })
        .collect()
}

/// Generates a fresh post-quantum hybrid device identity (X25519 + ML-KEM-768 +
/// Ed25519 + ML-DSA-65). Returns the 160-byte canonical seeds for immediate
/// hardware wrapping in Android Keystore / StrongBox.
#[uniffi::export]
pub fn generate_device_identity() -> Result<GeneratedDevice> {
    init_platform();
    let mut rng = kerosene_client::os_rng();
    let device_id = DeviceId::generate(&mut rng);
    let mut raw_seeds = vec![0u8; DEVICE_SEEDS_LEN];
    rng.fill_bytes(&mut raw_seeds);
    let secret = SecretBuf::from_slice(&raw_seeds)?;
    let pair = DeviceKeyPair::from_seeds(device_id, secret)?;
    let pub_key = pair.public();
    Ok(GeneratedDevice {
        device_id: device_id.to_string(),
        fingerprint_short: pub_key.fingerprint_short(),
        public_bundle: pub_key.to_bytes(),
        seeds_160: raw_seeds,
    })
}

/// True if `name` has a supported photo or video extension.
#[uniffi::export]
pub fn is_media_name(name: String) -> bool {
    media_type(&name).is_some()
}

/// Guesses a safe MIME type for a filename.
#[uniffi::export]
pub fn guess_mime(name: String) -> String {
    mime::guess(&name).to_owned()
}

/// Generates a random Diceware passphrase of `words` words (default 6).
#[uniffi::export]
pub fn generate_passphrase(words: u32) -> Result<String> {
    let n = (words as usize).clamp(4, 16);
    let mut rng = kerosene_client::os_rng();
    let secret = kerosene_crypto::generate_passphrase(&mut rng, n)?;
    let s = std::str::from_utf8(secret.as_slice())
        .map_err(|_| MobileError::Internal {
            detail: "passphrase UTF-8 error".into(),
        })?
        .to_owned();
    Ok(s)
}

/// Estimates password strength in bits.
#[uniffi::export]
pub fn password_bits(password: String) -> u32 {
    kerosene_crypto::estimate_bits(&password)
}

// ---------------------------------------------------------------------------
// Unlocked vault session & STREAM reader pool

const STREAM_PART_SIZE: usize = 4 * 1024 * 1024; // 4 MiB upload parts
const STREAM_READ_GROUP: u64 = 16; // 1 MiB plaintext per Range request
const MAX_CACHED_READERS: usize = 4;

struct StreamReader {
    node_id: NodeId,
    blob: BlobId,
    dec: BlobDecryptor,
    chunk: SecretBuf,
    cached: Option<(u64, Vec<u8>)>,
    http: HttpClient,
}

impl StreamReader {
    fn open(
        mut http: HttpClient,
        keys: &VaultKeys,
        node_id: NodeId,
        blob: &BlobRef,
        size: u64,
    ) -> Result<Self> {
        let fk = keys.unwrap_file_key(&blob.key, &blob.id)?;
        let header = fetch_blob_range(&mut http, &blob.id, 0, BLOB_HEADER_LEN as u64)?;
        let dec = BlobDecryptor::with_exact_len(&fk, &blob.id, &header, blob.len, size)?;
        Ok(StreamReader {
            node_id,
            blob: blob.id,
            dec,
            chunk: SecretBuf::new(CHUNK_SIZE)?,
            cached: None,
            http,
        })
    }

    fn size(&self) -> u64 {
        self.dec.exact_len()
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> Result<usize> {
        let mut done = 0usize;
        while done < out.len() {
            let at = offset + done as u64;
            if at >= self.size() {
                break;
            }
            let hit = self
                .cached
                .as_ref()
                .filter(|(start, b)| at >= *start && at < start + b.len() as u64);
            if hit.is_none() {
                self.fill(at)?;
            }
            let (start, bytes) = self.cached.as_ref().expect("just filled");
            let from = (at - start) as usize;
            let n = (bytes.len() - from).min(out.len() - done);
            out[done..done + n].copy_from_slice(&bytes[from..from + n]);
            done += n;
        }
        Ok(done)
    }

    fn fill(&mut self, at: u64) -> Result<()> {
        let l = self.dec.layout();
        let first = l.chunk_for_offset(at);
        let last = (first + STREAM_READ_GROUP - 1).min(l.chunk_count().saturating_sub(1));
        let (start, _) = l.chunk_range(first);
        let (off, len) = l.chunk_range(last);
        let sealed = fetch_blob_range(&mut self.http, &self.blob, start, off + len as u64)?;
        if let Some((_, old)) = self.cached.as_mut() {
            old.zeroize();
        }
        let mut out = Vec::with_capacity(((last - first + 1) * CHUNK_SIZE as u64) as usize);
        let mut pos = 0usize;
        for i in first..=last {
            let (_, n) = l.chunk_range(i);
            self.dec.open_chunk(i, &sealed[pos..pos + n], &mut self.chunk)?;
            out.extend_from_slice(self.chunk.as_slice());
            pos += n;
        }
        self.chunk.clear();
        let base = first * CHUNK_SIZE as u64;
        out.truncate((self.size() - base).min(out.len() as u64) as usize);
        self.cached = Some((base, out));
        Ok(())
    }
}

impl Drop for StreamReader {
    fn drop(&mut self) {
        if let Some((_, b)) = self.cached.as_mut() {
            b.zeroize();
        }
    }
}

fn fetch_blob_range(http: &mut HttpClient, blob: &BlobId, start: u64, end: u64) -> Result<Vec<u8>> {
    if end <= start {
        return Ok(Vec::new());
    }
    let range = format!("bytes={start}-{}", end - 1);
    let b = http.request(
        "GET",
        &format!("/api/blobs/{blob}"),
        &[],
        None,
        &[("Range", &range)],
    )?;
    if b.len() as u64 != end - start {
        return Err(MobileError::Network {
            detail: "short blob range read".into(),
        });
    }
    Ok(b)
}

fn upload_small_padded_blob(
    http: &mut HttpClient,
    keys: &VaultKeys,
    data: &[u8],
) -> Result<(BlobId, WrappedFileKey)> {
    let mut rng = kerosene_client::os_rng();
    let blob = BlobId::generate(&mut rng);
    let fk = FileKey::generate(&mut rng)?;
    let mut ct = Ciphertext::new();
    let mut enc = BlobEncryptor::new_padded(&fk, &blob, data.len() as u64, &mut ct)?;
    enc.update(data, &mut ct)?;
    enc.finish(&mut ct)?;
    let v = http.json(
        "POST",
        "/api/uploads",
        &serde_json::json!({ "blob": blob.to_string(), "length": ct.len() }).to_string(),
    )?;
    let upload_id = v["id"]
        .as_str()
        .ok_or_else(|| MobileError::Network {
            detail: "server returned no upload id".into(),
        })?
        .to_owned();
    let bytes = ct.as_bytes();
    let mut off = 0usize;
    while off < bytes.len() {
        let end = (off + STREAM_PART_SIZE).min(bytes.len());
        let off_str = off.to_string();
        http.request(
            "PATCH",
            &format!("/api/uploads/{upload_id}"),
            &bytes[off..end],
            Some("application/octet-stream"),
            &[("Upload-Offset", &off_str)],
        )?;
        off = end;
    }
    let wrapped = keys.wrap_file_key(&mut rng, &fk, &blob);
    Ok((blob, wrapped))
}

fn log_now(event: LogEvent, device_id: [u8; 16], detail: u64) -> LogEntry {
    LogEntry {
        time: now_ms(),
        event,
        device_id,
        detail,
    }
}

struct UnlockedSession {
    http: HttpClient,
    keys: Arc<VaultKeys>,
    tree: Tree,
    header: VaultHeader,
    roster: Option<DeviceRoster>,
    seen: SeenFile,
}

impl UnlockedSession {
    fn refresh(&mut self) -> Result<()> {
        let path = format!("/api/records.bin?since={}", self.tree.seq());
        let delta = self.http.request("GET", &path, &[], None, &[])?;
        self.tree.apply_delta(&self.keys, feed::decode(&delta)?)?;
        self.seen.raise_all(
            self.tree.seq(),
            None,
            self.header.roster_digest().map_or(0, |d| d.version),
            Some(*self.tree.state_digest()),
        )?;
        Ok(())
    }

    fn change<F>(&mut self, mut f: F) -> Result<()>
    where
        F: FnMut(&mut Edit<'_>) -> kerosene_client::Result<()>,
    {
        for _ in 0..8 {
            let prepared = {
                let mut edit = self.tree.edit(now_ms());
                f(&mut edit)?;
                if edit.is_empty() {
                    return Ok(());
                }
                edit.finish(&self.keys, &mut kerosene_client::os_rng())?
            };
            match self.http.json("POST", "/api/write", &prepared.write.to_json()) {
                Ok(v) => {
                    let seq = v["seq"].as_u64().ok_or_else(|| MobileError::Network {
                        detail: "write response missing seq".into(),
                    })?;
                    self.tree.commit(prepared, seq)?;
                    self.seen
                        .raise_all(seq, None, 0, Some(*self.tree.state_digest()))?;
                    return Ok(());
                }
                Err(MobileError::Conflict { .. }) => self.refresh()?,
                Err(e) => return Err(e),
            }
        }
        Err(MobileError::Conflict {
            detail: "vault kept changing; please retry".into(),
        })
    }

    fn push_devices(
        &mut self,
        header: &VaultHeader,
        sealed_roster: &[u8],
        roster: &DeviceRoster,
        auth_proof: &[u8],
    ) -> Result<()> {
        let auth: Vec<serde_json::Value> = roster
            .entries
            .iter()
            .filter(|e| e.can_unlock || e.role == DeviceRole::Uploader)
            .map(|e| {
                serde_json::json!({
                    "device_id": e.public.device_id.to_string(),
                    "role": e.role as u8,
                    "pk_ed": B64.encode(e.public.pk_ed),
                    "pk_mldsa": B64.encode(&e.public.pk_mldsa[..]),
                })
            })
            .collect();
        let body = serde_json::json!({
            "header": B64.encode(header.to_bytes().as_bytes()),
            "roster": B64.encode(sealed_roster),
            "auth": auth,
            "target": "password",
            "auth_proof": B64.encode(auth_proof),
        })
        .to_string();
        self.http.json("PUT", "/api/devices/roster", &body)?;
        Ok(())
    }
}

/// Main vault controller held as a singleton by the Android app.
#[derive(uniffi::Object)]
pub struct MobileVault {
    state_dir: PathBuf,
    session: Mutex<Option<UnlockedSession>>,
    readers: Mutex<Vec<StreamReader>>,
}

#[uniffi::export]
impl MobileVault {
    /// Creates a new vault handle backed by app-private `state_dir`.
    #[uniffi::constructor]
    pub fn new(state_dir: String) -> Arc<Self> {
        init_platform();
        Arc::new(MobileVault {
            state_dir: PathBuf::from(state_dir),
            session: Mutex::new(None),
            readers: Mutex::new(Vec::new()),
        })
    }

    /// Queries `/api/status` over the pinned CA without unlocking.
    pub fn server_status(&self) -> Result<ServerStatus> {
        let (srv, ca_pem) = load_paired(&self.state_dir)?.ok_or(MobileError::NotPaired)?;
        let mut http = HttpClient::new(&srv.url, &ca_pem)?;
        let v = http.json("GET", "/api/status", "")?;
        Ok(ServerStatus {
            url: srv.url,
            ca_fingerprint: srv.ca_fingerprint,
            server_version: v["version"].as_str().unwrap_or("unknown").to_owned(),
            unlocked_on_server: v["unlocked"].as_bool().unwrap_or(false),
            e2ee: v["e2ee"].as_bool().unwrap_or(false),
        })
    }

    /// Returns true if the vault is currently unlocked in memory.
    pub fn is_unlocked(&self) -> bool {
        self.session.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    /// Drops the session, wipes all vault keys and cached STREAM readers from
    /// memory (local lock; does not kick off other clients on the server).
    pub fn lock(&self) {
        {
            let mut readers = self.readers.lock().unwrap_or_else(|e| e.into_inner());
            readers.clear();
        }
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut s) = guard.take() {
            s.http.clear_session();
        }
    }

    /// Asks the server to lock the vault (`POST /api/lock`, wiping `K_server`
    /// and ending all unlock sessions) and then wipes the local session.
    /// Unlike panic lock-all, normal server lock still permits enrolled
    /// role-3 uploaders to submit locked drop uploads.
    pub fn lock_server(&self) -> Result<()> {
        let mut http = {
            let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
            let sess = guard.as_ref().ok_or(MobileError::Locked)?;
            sess.http.clone()
        };
        http.request("POST", "/api/lock", b"", None, &[])?;
        self.lock();
        Ok(())
    }

    /// Unlocks the vault using the vault password (FORMAT.md section 11.3).
    pub fn unlock_with_password(&self, mut password: String) -> Result<VaultRoots> {
        let pw = Password::new(&password);
        password.zeroize();
        let pw = pw?;

        let (srv, ca_pem) = load_paired(&self.state_dir)?.ok_or(MobileError::NotPaired)?;
        let mut http = HttpClient::new(&srv.url, &ca_pem)?;
        let status = http.json("GET", "/api/status", "")?;
        let params_b64 = status["params"].as_str().ok_or_else(|| MobileError::Tampered {
            detail: "server has no vault public parameters".into(),
        })?;
        let params_raw = B64.decode(params_b64).map_err(|_| MobileError::Tampered {
            detail: "bad base64 public params".into(),
        })?;
        let public = PublicParams::from_bytes(&params_raw)?;
        let seen = SeenFile::new(&self.state_dir, public.vault_id());
        let floor = seen.kdf_floor()?;
        public.check_floor(floor)?;

        let pk = public.derive(&pw)?;
        let hdr_raw = http.request(
            "POST",
            "/api/unlock/proof?target=password",
            pk.auth_key()?.as_slice(),
            Some("application/octet-stream"),
            &[],
        )?;
        let header = VaultHeader::parse(&hdr_raw)?;
        if header.vault_id() != *public.vault_id() {
            return Err(MobileError::Tampered {
                detail: "server sent another vault's header".into(),
            });
        }
        let keys = header.unlock_with_password_keys(&pk)?;
        let roster_version = header.roster_digest().map_or(0, |d| d.version);
        seen.check_roster_version(roster_version)?;

        http.request(
            "POST",
            "/api/unlock/key",
            keys.server_key()?.as_slice(),
            Some("application/octet-stream"),
            &[],
        )?;

        let roster = if let Some(digest) = header.roster_digest() {
            let v = http.json("GET", "/api/devices/roster", "")?;
            let raw = B64
                .decode(v["roster"].as_str().ok_or_else(|| MobileError::Tampered {
                    detail: "server returned no device roster".into(),
                })?)
                .map_err(|_| MobileError::Tampered {
                    detail: "bad device roster base64".into(),
                })?;
            Some(keys.open_roster(&raw, &digest)?)
        } else {
            None
        };

        let highest = seen.load()?.map(|s| s.counter);
        let feed_bytes = http.request("GET", "/api/records.bin?since=0", &[], None, &[])?;
        let tree = Tree::load(&keys, feed::decode(&feed_bytes)?, highest)?;
        seen.check_same_counter_digest(tree.seq(), tree.state_digest())?;
        seen.raise_all(
            tree.seq(),
            Some(public.kdf()),
            roster_version,
            Some(*tree.state_digest()),
        )?;

        let roots = VaultRoots {
            files_root_id: hex(tree.files_root().as_bytes()),
            photos_root_id: hex(tree.photos_root().as_bytes()),
        };
        let sess = UnlockedSession {
            http,
            keys: Arc::new(keys),
            tree,
            header,
            roster,
            seen,
        };
        self.install_session(sess);
        Ok(roots)
    }

    /// Unlocks the vault using the 24-word recovery phrase (FORMAT.md section 11.3).
    pub fn unlock_with_recovery(&self, mut phrase: String) -> Result<VaultRoots> {
        let rk = RecoveryKey::from_phrase(&phrase);
        phrase.zeroize();
        let rk = rk?;

        let (srv, ca_pem) = load_paired(&self.state_dir)?.ok_or(MobileError::NotPaired)?;
        let mut http = HttpClient::new(&srv.url, &ca_pem)?;
        let status = http.json("GET", "/api/status", "")?;
        let params_b64 = status["params"].as_str().ok_or_else(|| MobileError::Tampered {
            detail: "server has no vault public parameters".into(),
        })?;
        let params_raw = B64.decode(params_b64).map_err(|_| MobileError::Tampered {
            detail: "bad base64 public params".into(),
        })?;
        let public = PublicParams::from_bytes(&params_raw)?;
        let seen = SeenFile::new(&self.state_dir, public.vault_id());

        let auth = rk.auth_key(public.vault_id())?;
        let hdr_raw = http.request(
            "POST",
            "/api/unlock/proof?target=recovery",
            auth.as_slice(),
            Some("application/octet-stream"),
            &[],
        )?;
        let header = VaultHeader::parse(&hdr_raw)?;
        if header.vault_id() != *public.vault_id() {
            return Err(MobileError::Tampered {
                detail: "server sent another vault's header".into(),
            });
        }
        let keys = header.unlock_with_recovery(&rk)?;
        let roster_version = header.roster_digest().map_or(0, |d| d.version);
        seen.check_roster_version(roster_version)?;

        http.request(
            "POST",
            "/api/unlock/key",
            keys.server_key()?.as_slice(),
            Some("application/octet-stream"),
            &[],
        )?;

        let roster = if let Some(digest) = header.roster_digest() {
            let v = http.json("GET", "/api/devices/roster", "")?;
            let raw = B64
                .decode(v["roster"].as_str().ok_or_else(|| MobileError::Tampered {
                    detail: "server returned no device roster".into(),
                })?)
                .map_err(|_| MobileError::Tampered {
                    detail: "bad device roster base64".into(),
                })?;
            Some(keys.open_roster(&raw, &digest)?)
        } else {
            None
        };

        let highest = seen.load()?.map(|s| s.counter);
        let feed_bytes = http.request("GET", "/api/records.bin?since=0", &[], None, &[])?;
        let tree = Tree::load(&keys, feed::decode(&feed_bytes)?, highest)?;
        seen.check_same_counter_digest(tree.seq(), tree.state_digest())?;
        seen.raise_all(
            tree.seq(),
            header.public_params().map(|p| p.kdf()),
            roster_version,
            Some(*tree.state_digest()),
        )?;

        let roots = VaultRoots {
            files_root_id: hex(tree.files_root().as_bytes()),
            photos_root_id: hex(tree.photos_root().as_bytes()),
        };
        let sess = UnlockedSession {
            http,
            keys: Arc::new(keys),
            tree,
            header,
            roster,
            seen,
        };
        self.install_session(sess);
        Ok(roots)
    }

    /// Panic lock (FORMAT.md section 13.6) with this phone's hardware-unwrapped
    /// device seeds: locks the server, even a locked one, and with `block`
    /// (32 hex) also blocks that device. Needs no password. Drops this
    /// phone's own session too.
    pub fn panic_with_device_seeds(
        &self,
        device_id: String,
        mut seeds_160: Vec<u8>,
        block: Option<String>,
    ) -> Result<()> {
        let secret = SecretBuf::from_slice(&seeds_160);
        seeds_160.zeroize();
        let secret = secret?;
        let dev_id = DeviceId::from_hex(&device_id)?;
        let device = DeviceKeyPair::from_seeds(dev_id, secret)?;
        let (action, target) = match block.as_deref() {
            Some(t) if !t.is_empty() => (PanicAction::LockAndBlock, DeviceId::from_hex(t)?),
            _ => (PanicAction::Lock, DeviceId::from_bytes([0; 16])),
        };
        let (srv, ca_pem) = load_paired(&self.state_dir)?.ok_or(MobileError::NotPaired)?;
        let mut http = HttpClient::new(&srv.url, &ca_pem)?;
        let ch = http.json(
            "POST",
            "/api/panic/challenge",
            &serde_json::json!({ "device_id": dev_id.to_string() }).to_string(),
        )?;
        let challenge: [u8; 32] = ch["challenge"]
            .as_str()
            .and_then(|c| B64.decode(c).ok())
            .and_then(|c| c.try_into().ok())
            .ok_or_else(|| MobileError::Tampered {
                detail: "bad panic challenge".into(),
            })?;
        let vault_id =
            ch["vault_id"]
                .as_str()
                .and_then(parse_hex16)
                .ok_or_else(|| MobileError::Tampered {
                    detail: "bad vault_id".into(),
                })?;
        let sig = device.sign_panic(&vault_id, &challenge, action, &target)?;
        drop(device);
        let mut body = serde_json::json!({
            "device_id": dev_id.to_string(),
            "challenge": B64.encode(challenge),
            "action": action as u8,
            "signature": B64.encode(sig.to_bytes()),
        });
        if action == PanicAction::LockAndBlock {
            body["target"] = serde_json::json!(target.to_string());
        }
        http.json("POST", "/api/panic", &body.to_string())?;
        self.lock();
        Ok(())
    }

    /// Devices a panic blocked on the server (needs an unlocked session).
    pub fn blocked_devices(&self) -> Result<Vec<PanicTarget>> {
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        let v = sess.http.json("GET", "/api/devices/blocked", "")?;
        let ids = v["blocked"].as_array().cloned().unwrap_or_default();
        Ok(ids
            .iter()
            .filter_map(|x| x.as_str())
            .map(|id| {
                let name = DeviceId::from_hex(id).ok().and_then(|d| {
                    sess.roster
                        .as_ref()
                        .and_then(|r| r.get(&d))
                        .map(|e| e.name.clone())
                });
                PanicTarget {
                    device_id: id.to_owned(),
                    name: name.unwrap_or_default(),
                }
            })
            .collect())
    }

    /// Keeps a blocked device: lifts the block without revoking it.
    pub fn keep_device(&self, device_id: String) -> Result<()> {
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        DeviceId::from_hex(&device_id)?;
        sess.http.json(
            "POST",
            "/api/devices/unblock",
            &serde_json::json!({ "device_id": device_id }).to_string(),
        )?;
        Ok(())
    }

    /// Unlocks the vault using a hardware-unwrapped PQ device keypair's 160-byte
    /// canonical seeds (FORMAT.md sections 13.4–13.6).
    pub fn unlock_with_device_seeds(&self, device_id: String, mut seeds_160: Vec<u8>) -> Result<VaultRoots> {
        let secret = SecretBuf::from_slice(&seeds_160);
        seeds_160.zeroize();
        let secret = secret?;
        let dev_id = DeviceId::from_hex(&device_id)?;
        let device = DeviceKeyPair::from_seeds(dev_id, secret)?;

        let (srv, ca_pem) = load_paired(&self.state_dir)?.ok_or(MobileError::NotPaired)?;
        let mut http = HttpClient::new(&srv.url, &ca_pem)?;
        let ch = http.json(
            "POST",
            "/api/unlock/device/challenge",
            &serde_json::json!({ "device_id": dev_id.to_string() }).to_string(),
        )?;
        let challenge_raw = B64
            .decode(ch["challenge"].as_str().ok_or_else(|| MobileError::Tampered {
                detail: "server returned no device challenge".into(),
            })?)
            .map_err(|_| MobileError::Tampered {
                detail: "bad challenge base64".into(),
            })?;
        let challenge: [u8; 32] = challenge_raw.try_into().map_err(|_| MobileError::Tampered {
            detail: "bad challenge length".into(),
        })?;
        let vault_id_hex = ch["vault_id"].as_str().ok_or_else(|| MobileError::Tampered {
            detail: "server returned no vault_id".into(),
        })?;
        let vault_id = parse_hex16(vault_id_hex).ok_or_else(|| MobileError::Tampered {
            detail: "bad vault_id".into(),
        })?;
        let sig = device.sign_unlock_challenge(&vault_id, &challenge)?;
        let prove = http.json(
            "POST",
            "/api/unlock/device",
            &serde_json::json!({
                "device_id": dev_id.to_string(),
                "challenge": B64.encode(challenge),
                "signature": B64.encode(sig.to_bytes()),
            })
            .to_string(),
        )?;
        let hdr_bytes = B64
            .decode(prove["header"].as_str().ok_or_else(|| MobileError::Tampered {
                detail: "server returned no header".into(),
            })?)
            .map_err(|_| MobileError::Tampered {
                detail: "bad header base64".into(),
            })?;
        let header = VaultHeader::parse(&hdr_bytes)?;
        if header.vault_id() != vault_id {
            return Err(MobileError::Tampered {
                detail: "server sent another vault's header".into(),
            });
        }
        let public = header.public_params().ok_or_else(|| MobileError::Tampered {
            detail: "header has no password slot".into(),
        })?;
        let seen = SeenFile::new(&self.state_dir, &vault_id);
        let floor = seen.kdf_floor()?;
        public.check_floor(floor)?;
        let keys = header.unlock_with_device(&device)?;
        drop(device);

        let roster_version = header.roster_digest().map_or(0, |d| d.version);
        seen.check_roster_version(roster_version)?;
        let roster = if let Some(digest) = header.roster_digest() {
            let raw = B64
                .decode(prove["roster"].as_str().ok_or_else(|| MobileError::Tampered {
                    detail: "server returned no device roster".into(),
                })?)
                .map_err(|_| MobileError::Tampered {
                    detail: "bad device roster base64".into(),
                })?;
            Some(keys.open_roster(&raw, &digest)?)
        } else {
            None
        };

        http.request(
            "POST",
            "/api/unlock/key",
            keys.server_key()?.as_slice(),
            Some("application/octet-stream"),
            &[],
        )?;

        let highest = seen.load()?.map(|s| s.counter);
        let feed_bytes = http.request("GET", "/api/records.bin?since=0", &[], None, &[])?;
        let tree = Tree::load(&keys, feed::decode(&feed_bytes)?, highest)?;
        seen.check_same_counter_digest(tree.seq(), tree.state_digest())?;
        seen.raise_all(
            tree.seq(),
            Some(public.kdf()),
            roster_version,
            Some(*tree.state_digest()),
        )?;

        let roots = VaultRoots {
            files_root_id: hex(tree.files_root().as_bytes()),
            photos_root_id: hex(tree.photos_root().as_bytes()),
        };
        let sess = UnlockedSession {
            http,
            keys: Arc::new(keys),
            tree,
            header,
            roster,
            seen,
        };
        self.install_session(sess);
        Ok(roots)
    }

    /// Pulls incremental updates from the server since the last verified counter.
    pub fn refresh(&self) -> Result<()> {
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        sess.refresh()
    }

    /// Returns the vault's two root folder IDs.
    pub fn roots(&self) -> Result<VaultRoots> {
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_ref().ok_or(MobileError::Locked)?;
        Ok(VaultRoots {
            files_root_id: hex(sess.tree.files_root().as_bytes()),
            photos_root_id: hex(sess.tree.photos_root().as_bytes()),
        })
    }

    /// Returns the current first-contact anchor of this unlocked vault.
    pub fn current_anchor(&self) -> Result<AnchorInfo> {
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_ref().ok_or(MobileError::Locked)?;
        let params = sess.header.public_params().ok_or_else(|| MobileError::Internal {
            detail: "header missing public params".into(),
        })?;
        Ok(AnchorInfo {
            vault_id: hex(params.vault_id()),
            counter: sess.tree.seq(),
            digest: hex(sess.tree.state_digest()),
            roster_version: sess.header.roster_digest().map_or(0, |d| d.version),
            m_cost_kib: params.kdf().m_cost_kib(),
            t_cost: params.kdf().t_cost(),
        })
    }

    /// Computes live/trash storage totals from verified client records.
    pub fn storage_summary(&self) -> Result<StorageSummary> {
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_ref().ok_or(MobileError::Locked)?;
        let mut out = StorageSummary {
            live_bytes: 0,
            trash_bytes: 0,
            file_count: 0,
            folder_count: 0,
            photo_count: 0,
            video_count: 0,
        };
        for (_, e) in sess.tree.iter() {
            if e.record.role.is_some() {
                continue;
            }
            if e.is_live() {
                if e.is_folder() {
                    out.folder_count += 1;
                } else {
                    out.file_count += 1;
                    out.live_bytes = out.live_bytes.saturating_add(e.record.size.unwrap_or(0));
                    match e.record.media.or_else(|| {
                        media_type(e.name()).map(|m| match m {
                            MediaType::Photo => MediaKind::Photo,
                            MediaType::Video => MediaKind::Video,
                        })
                    }) {
                        Some(MediaKind::Photo) => out.photo_count += 1,
                        Some(MediaKind::Video) => out.video_count += 1,
                        None => {}
                    }
                }
            } else if !e.is_folder() {
                out.trash_bytes = out.trash_bytes.saturating_add(e.record.size.unwrap_or(0));
            }
        }
        Ok(out)
    }

    // --- Device enrollment & management (FORMAT.md section 13) --------------------

    /// Enrolls a device's public bundle on the server (requires the vault
    /// password to authorize replacing `vault.header`).
    pub fn enroll_device(
        &self,
        mut password: String,
        name: String,
        public_bundle: Vec<u8>,
        can_unlock: bool,
    ) -> Result<Vec<DeviceInfo>> {
        let pw = Password::new(&password);
        password.zeroize();
        let pw = pw?;
        check_device_name(&name)?;
        let public = DevicePublicKey::from_bytes(&public_bundle)?;

        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        let params = sess.header.public_params().ok_or_else(|| MobileError::Tampered {
            detail: "header has no password slot".into(),
        })?;
        let pk = params.derive(&pw)?;
        let cur_hdr_bytes = sess.http.request(
            "POST",
            "/api/header/current",
            pk.auth_key()?.as_slice(),
            Some("application/octet-stream"),
            &[],
        )?;
        let mut header = VaultHeader::parse(&cur_hdr_bytes)?;
        let mut roster = if let Some(digest) = header.roster_digest() {
            let v = sess.http.json("GET", "/api/devices/roster", "")?;
            let raw = B64
                .decode(v["roster"].as_str().ok_or_else(|| MobileError::Tampered {
                    detail: "server returned no device roster".into(),
                })?)
                .map_err(|_| MobileError::Tampered {
                    detail: "bad device roster base64".into(),
                })?;
            let mut r = sess.keys.open_roster(&raw, &digest)?;
            r.version = r.version.checked_add(1).ok_or_else(|| MobileError::Internal {
                detail: "roster version overflow".into(),
            })?;
            r
        } else {
            DeviceRoster::new(1)?
        };
        let device_id = public.device_id;
        roster.upsert(DeviceRosterEntry {
            public: public.clone(),
            role: DeviceRole::Client,
            can_unlock,
            created: now_ms(),
            name,
        })?;
        let mut rng = kerosene_client::os_rng();
        let (sealed_roster, digest) = sess.keys.seal_roster(&mut rng, &roster)?;
        if can_unlock {
            header.put_device_slot(&mut rng, &sess.keys, &public)?;
        } else {
            header.remove_device_slot(&sess.keys, &device_id)?;
        }
        header.set_roster_digest(&sess.keys, digest)?;
        sess.push_devices(
            &header,
            sealed_roster.as_bytes(),
            &roster,
            pk.auth_key()?.as_slice(),
        )?;
        sess.header = header;
        sess.roster = Some(roster.clone());
        let _ = save_panic_targets(&self.state_dir, &roster);
        sess.seen.raise_all(sess.tree.seq(), None, digest.version, None)?;
        let entry = log_now(
            LogEvent::DeviceEnrolled,
            *device_id.as_bytes(),
            DeviceRole::Client as u64,
        );
        let _ = sess.change(|e| e.append_log_entries(std::slice::from_ref(&entry)));
        Ok(roster_to_infos(&roster))
    }

    /// Enrolls a `role = 3` (`Uploader`, `can_unlock = false`) device keypair
    /// for locked background camera-roll uploads (`FORMAT.md` section 16.5).
    ///
    /// Ensures header slot 7 (drop public key) is installed, pins the verified
    /// `(vault_id, drop_public_key)` locally so background work never trusts an
    /// unverified drop key from a locked server, and writes NO type-4 unlock slot.
    pub fn enroll_uploader(
        &self,
        mut password: String,
        name: String,
        public_bundle: Vec<u8>,
    ) -> Result<Vec<DeviceInfo>> {
        let pw = Password::new(&password);
        password.zeroize();
        let pw = pw?;
        check_device_name(&name)?;
        let public = DevicePublicKey::from_bytes(&public_bundle)?;

        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        let params = sess.header.public_params().ok_or_else(|| MobileError::Tampered {
            detail: "header has no password slot".into(),
        })?;
        let pk = params.derive(&pw)?;
        let cur_hdr_bytes = sess.http.request(
            "POST",
            "/api/header/current",
            pk.auth_key()?.as_slice(),
            Some("application/octet-stream"),
            &[],
        )?;
        let mut header = VaultHeader::parse(&cur_hdr_bytes)?;
        let drop_pk = match header.drop_key() {
            Some(dk) => {
                let derived = sess.keys.drop_public_key(dk.epoch)?;
                if !dk.ct_eq(&derived) {
                    return Err(MobileError::Tampered {
                        detail: "server header drop key does not match master key".into(),
                    });
                }
                dk
            }
            None => header.set_drop_key(&sess.keys, 1)?,
        };
        let mut roster = if let Some(digest) = header.roster_digest() {
            let v = sess.http.json("GET", "/api/devices/roster", "")?;
            let raw = B64
                .decode(v["roster"].as_str().ok_or_else(|| MobileError::Tampered {
                    detail: "server returned no device roster".into(),
                })?)
                .map_err(|_| MobileError::Tampered {
                    detail: "bad device roster base64".into(),
                })?;
            let mut r = sess.keys.open_roster(&raw, &digest)?;
            r.version = r.version.checked_add(1).ok_or_else(|| MobileError::Internal {
                detail: "roster version overflow".into(),
            })?;
            r
        } else {
            DeviceRoster::new(1)?
        };
        let device_id = public.device_id;
        roster.upsert(DeviceRosterEntry {
            public: public.clone(),
            role: DeviceRole::Uploader,
            can_unlock: false,
            created: now_ms(),
            name,
        })?;
        let mut rng = kerosene_client::os_rng();
        let (sealed_roster, digest) = sess.keys.seal_roster(&mut rng, &roster)?;
        // Uploaders MUST NOT have a type-4 unlock slot.
        header.remove_device_slot(&sess.keys, &device_id)?;
        header.set_roster_digest(&sess.keys, digest)?;
        sess.push_devices(
            &header,
            sealed_roster.as_bytes(),
            &roster,
            pk.auth_key()?.as_slice(),
        )?;
        save_drop_target(
            &self.state_dir,
            &PinnedDropTarget {
                vault_id_hex: hex(&header.vault_id()),
                drop_key_b64: B64.encode(drop_pk.to_bytes()),
            },
        )?;
        sess.header = header;
        sess.roster = Some(roster.clone());
        let _ = save_panic_targets(&self.state_dir, &roster);
        sess.seen.raise_all(sess.tree.seq(), None, digest.version, None)?;
        let entry = log_now(
            LogEvent::DeviceEnrolled,
            *device_id.as_bytes(),
            DeviceRole::Uploader as u64,
        );
        let _ = sess.change(|e| e.append_log_entries(std::slice::from_ref(&entry)));
        Ok(roster_to_infos(&roster))
    }

    /// True if a verified `(vault_id, drop_public_key)` target is pinned locally
    /// for locked background camera-roll uploads.
    pub fn has_pinned_drop_target(&self) -> bool {
        load_drop_target(&self.state_dir).ok().flatten().is_some()
    }

    /// Clears the locally pinned drop target (e.g. when turning off or revoking
    /// this phone's background uploader).
    pub fn clear_pinned_drop_target(&self) {
        let _ = clear_drop_target(&self.state_dir);
    }

    /// Quick LAN reachability probe (`GET /api/status` over the pinned CA).
    /// Safe to call while the vault is locked.
    pub fn is_server_reachable(&self) -> bool {
        let Ok(Some((srv, ca))) = load_paired(&self.state_dir) else {
            return false;
        };
        let Ok(mut http) = HttpClient::new(&srv.url, &ca) else {
            return false;
        };
        http.json("GET", "/api/status", "").is_ok()
    }

    /// Opens a locked background drop-upload session (`POST /api/drop/challenge`
    /// -> `POST /api/drop/session`) using the phone's `role = 3` uploader seeds
    /// (unwrapped from StrongBox without biometric presence). Works while the
    /// vault is completely locked everywhere (`FORMAT.md` section 16.5).
    ///
    /// Copies `seeds_160` into locked memory and zeroes the caller's vector.
    pub fn open_drop_session(
        &self,
        device_id: String,
        mut seeds_160: Vec<u8>,
    ) -> Result<Arc<MobileDropSession>> {
        if seeds_160.len() != DEVICE_SEEDS_LEN {
            seeds_160.zeroize();
            return Err(MobileError::InvalidInput {
                detail: "device seeds must be 160 bytes".into(),
            });
        }
        let dev_id = match DeviceId::from_hex(&device_id) {
            Ok(id) => id,
            Err(e) => {
                seeds_160.zeroize();
                return Err(e.into());
            }
        };
        let mut secret_seeds = SecretBuf::new(DEVICE_SEEDS_LEN)?;
        let copy_res = secret_seeds.extend_from_slice(&seeds_160);
        seeds_160.zeroize();
        copy_res?;
        let uploader = DeviceKeyPair::from_seeds(dev_id, secret_seeds)?;

        let Some((srv, ca)) = load_paired(&self.state_dir)? else {
            return Err(MobileError::NotPaired);
        };
        let Some(pinned) = load_drop_target(&self.state_dir)? else {
            return Err(MobileError::InvalidInput {
                detail: "background uploader not enrolled yet".into(),
            });
        };
        let pinned_vault_id = parse_hex16(&pinned.vault_id_hex).ok_or_else(|| MobileError::Internal {
            detail: "corrupt pinned vault_id".into(),
        })?;
        let drop_key_raw = B64
            .decode(&pinned.drop_key_b64)
            .map_err(|_| MobileError::Internal {
                detail: "corrupt pinned drop_key".into(),
            })?;
        let drop_pk = DropPublicKey::from_bytes(&drop_key_raw)?;

        let mut http = HttpClient::new(&srv.url, &ca)?;
        let ch_resp = http.json(
            "POST",
            "/api/drop/challenge",
            &serde_json::json!({ "device_id": dev_id.to_string() }).to_string(),
        )?;
        let srv_vid_hex = ch_resp["vault_id"]
            .as_str()
            .ok_or_else(|| MobileError::Tampered {
                detail: "drop challenge missing vault_id".into(),
            })?;
        let srv_vid = parse_hex16(srv_vid_hex).ok_or_else(|| MobileError::Tampered {
            detail: "bad vault_id in drop challenge".into(),
        })?;
        if srv_vid != pinned_vault_id {
            return Err(MobileError::Tampered {
                detail: "server vault_id does not match pinned uploader target".into(),
            });
        }
        let ch_bytes = B64
            .decode(
                ch_resp["challenge"]
                    .as_str()
                    .ok_or_else(|| MobileError::Tampered {
                        detail: "drop challenge missing challenge".into(),
                    })?,
            )
            .map_err(|_| MobileError::Tampered {
                detail: "bad drop challenge base64".into(),
            })?;
        let challenge: [u8; 32] = ch_bytes.try_into().map_err(|_| MobileError::Tampered {
            detail: "drop challenge must be 32 bytes".into(),
        })?;
        let sig = uploader.sign_drop_auth(&pinned_vault_id, &challenge)?;
        let sess_resp = http.json(
            "POST",
            "/api/drop/session",
            &serde_json::json!({
                "device_id": dev_id.to_string(),
                "challenge": B64.encode(challenge),
                "signature": B64.encode(sig.to_bytes()),
            })
            .to_string(),
        )?;
        let token = sess_resp["token"]
            .as_str()
            .ok_or_else(|| MobileError::Tampered {
                detail: "drop session response missing token".into(),
            })?
            .to_owned();
        http.set_drop_token(token);

        Ok(Arc::new(MobileDropSession {
            inner: Arc::new(DropSessionInner {
                http: Mutex::new(http),
                uploader,
                vault_id: pinned_vault_id,
                drop_pk,
            }),
        }))
    }

    /// Lists enrolled devices from the verified `vault.roster`.
    pub fn list_devices(&self) -> Result<Vec<DeviceInfo>> {
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_ref().ok_or(MobileError::Locked)?;
        Ok(sess.roster.as_ref().map(roster_to_infos).unwrap_or_default())
    }

    /// Revokes an enrolled device (requires the vault password).
    pub fn revoke_device(&self, mut password: String, device_id: String) -> Result<Vec<DeviceInfo>> {
        let pw = Password::new(&password);
        password.zeroize();
        let pw = pw?;
        let target_id = DeviceId::from_hex(&device_id)?;

        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        let params = sess.header.public_params().ok_or_else(|| MobileError::Tampered {
            detail: "header has no password slot".into(),
        })?;
        let pk = params.derive(&pw)?;
        let cur_hdr_bytes = sess.http.request(
            "POST",
            "/api/header/current",
            pk.auth_key()?.as_slice(),
            Some("application/octet-stream"),
            &[],
        )?;
        let mut header = VaultHeader::parse(&cur_hdr_bytes)?;
        let Some(old_digest) = header.roster_digest() else {
            return Ok(Vec::new());
        };
        let v = sess.http.json("GET", "/api/devices/roster", "")?;
        let raw = B64
            .decode(v["roster"].as_str().ok_or_else(|| MobileError::Tampered {
                detail: "server returned no device roster".into(),
            })?)
            .map_err(|_| MobileError::Tampered {
                detail: "bad device roster base64".into(),
            })?;
        let mut roster = sess.keys.open_roster(&raw, &old_digest)?;
        if !roster.remove(&target_id) {
            return Err(MobileError::NotFound);
        }
        roster.version = roster
            .version
            .checked_add(1)
            .ok_or_else(|| MobileError::Internal {
                detail: "roster version overflow".into(),
            })?;
        let mut rng = kerosene_client::os_rng();
        let (sealed_roster, digest) = sess.keys.seal_roster(&mut rng, &roster)?;
        header.remove_device_slot(&sess.keys, &target_id)?;
        header.set_roster_digest(&sess.keys, digest)?;
        sess.push_devices(
            &header,
            sealed_roster.as_bytes(),
            &roster,
            pk.auth_key()?.as_slice(),
        )?;
        sess.header = header;
        sess.roster = Some(roster.clone());
        let _ = save_panic_targets(&self.state_dir, &roster);
        sess.seen.raise_all(sess.tree.seq(), None, digest.version, None)?;
        let entry = log_now(LogEvent::DeviceRevoked, *target_id.as_bytes(), 0);
        let _ = sess.change(|e| e.append_log_entries(std::slice::from_ref(&entry)));
        Ok(roster_to_infos(&roster))
    }

    /// Generates a new 24-word recovery phrase, rewrites the recovery slot and
    /// its type-3 verifier client-side, and uploads the new header with
    /// `base = SHA-256(current_header)`. Retries once on 409 Conflict.
    ///
    /// Returns the 24 words; the caller should display them on a `FLAG_SECURE`
    /// screen without a copy button, verify 3 words, and clear them on close.
    pub fn rotate_recovery(&self, mut password: String) -> Result<Vec<String>> {
        let pw = Password::new(&password);
        password.zeroize();
        let pw = pw?;

        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        let params = sess.header.public_params().ok_or_else(|| MobileError::Tampered {
            detail: "header has no password slot".into(),
        })?;
        let pk = params.derive(&pw)?;
        let auth = pk.auth_key()?;
        let mut rng = kerosene_client::os_rng();

        for attempt in 0..2 {
            let cur_hdr_bytes = sess.http.request(
                "POST",
                "/api/header/current",
                auth.as_slice(),
                Some("application/octet-stream"),
                &[],
            )?;
            let base: [u8; 32] = Sha256::digest(&cur_hdr_bytes).into();
            let mut header = VaultHeader::parse(&cur_hdr_bytes)?;
            let opened = header
                .unlock_with_password_keys(&pk)
                .map_err(|_| MobileError::Tampered {
                    detail: "server header failed credential check".into(),
                })?;
            if opened.server_key()?.as_slice() != sess.keys.server_key()?.as_slice() {
                return Err(MobileError::Tampered {
                    detail: "server header does not match this vault's keys".into(),
                });
            }
            let recovery = header.rotate_recovery(&mut rng, &sess.keys)?;
            let body = serde_json::json!({
                "header": B64.encode(header.to_bytes().as_bytes()),
                "base": B64.encode(base),
                "target": "password",
                "auth": B64.encode(auth.as_slice()),
            })
            .to_string();
            match sess.http.json("PUT", "/api/header", &body) {
                Ok(_) => {
                    sess.header = header;
                    let entry = log_now(LogEvent::RecoveryRotated, [0; 16], 0);
                    let _ = sess.change(|e| e.append_log_entries(std::slice::from_ref(&entry)));
                    let phrase = recovery.phrase()?;
                    let mut word_buf = SecretBuf::new(32)?;
                    let mut out = Vec::with_capacity(24);
                    for w in phrase.words() {
                        word_buf.resize(0)?;
                        word_buf.extend_from_slice(w.as_bytes())?;
                        let s =
                            core::str::from_utf8(word_buf.as_slice()).map_err(|_| MobileError::Internal {
                                detail: "recovery word utf-8".into(),
                            })?;
                        out.push(s.to_owned());
                    }
                    return Ok(out);
                }
                Err(MobileError::Conflict { .. }) if attempt == 0 => continue,
                Err(e) => return Err(e),
            }
        }
        Err(MobileError::Conflict {
            detail: "the vault changed, try again".into(),
        })
    }

    // --- Drop box & activity log (FORMAT.md section 16) ---------------------------

    /// Fetches pending drop items, opens server events under the vault's drop
    /// key, appends them to the sealed activity log and deletes the consumed
    /// items. Returns the number of failed unlock attempts they reported.
    pub fn ingest_drop(&self) -> Result<u64> {
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        let listed = sess.http.json("GET", "/api/drop", "")?;
        let Some(arr) = listed["items"].as_array() else {
            return Ok(0);
        };
        let mut raw = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(id_str) = item["id"].as_str() else {
                continue;
            };
            let Ok(id) = BlobId::from_hex(id_str) else {
                continue;
            };
            match sess
                .http
                .request("GET", &format!("/api/drop/{id_str}"), &[], None, &[])
            {
                Ok(bytes) => raw.push((id, bytes)),
                Err(MobileError::NotFound) => continue,
                Err(e) => return Err(e),
            }
        }
        if raw.is_empty() {
            return Ok(0);
        }
        let mut full = open_drop_items_with_roster(&sess.keys, sess.roster.as_ref(), &raw, now_ms());
        let mut extra_entries = Vec::new();
        let mut ingested_by: std::collections::HashMap<[u8; 16], u64> = std::collections::HashMap::new();
        for item in full.uploads {
            let up = &item.upload;
            if tree_has_blob(&sess.tree, &up.blob) {
                full.delete_ids.push(item.item_id);
                continue;
            }
            let check_blob = |http: &mut HttpClient, blob: &BlobId, exact_size: u64| -> bool {
                let Ok(v) = http.json("GET", &format!("/api/drop/blobs/{blob}/head"), "") else {
                    return false;
                };
                let Some(len) = v["length"].as_u64() else {
                    return false;
                };
                let Some(hdr_b64) = v["header"].as_str() else {
                    return false;
                };
                let Ok(hdr_vec) = B64.decode(hdr_b64) else {
                    return false;
                };
                let Ok(hdr): std::result::Result<[u8; BLOB_HEADER_LEN], _> = hdr_vec.try_into() else {
                    return false;
                };
                verify_drop_blob_head(blob, exact_size, &hdr, len)
            };
            let main_ok = check_blob(&mut sess.http, &up.blob, up.size);
            let thumb_ok = match &up.thumb {
                Some((tb, _, tsize)) => check_blob(&mut sess.http, tb, *tsize),
                None => true,
            };
            if !main_ok || !thumb_ok {
                extra_entries.push(LogEntry {
                    time: now_ms(),
                    event: LogEvent::DropUploadRejected,
                    device_id: *up.device_id.as_bytes(),
                    detail: drop_reject_reason::BAD_BLOB,
                });
                full.delete_ids.push(item.item_id);
                full.delete_blobs.extend(up.blob_ids());
                continue;
            }
            let photos_root = sess.tree.photos_root();
            let keys = Arc::clone(&sess.keys);
            let res = sess.change(|e| {
                apply_drop_upload_to_edit(&keys, &mut kerosene_client::os_rng(), e, &photos_root, up)
                    .map(|_| ())
            });
            match res {
                Ok(()) => {
                    let _ = sess.http.json(
                        "POST",
                        "/api/drop/delete",
                        &serde_json::json!({ "ids": [item.item_id.to_string()] }).to_string(),
                    );
                    *ingested_by.entry(*up.device_id.as_bytes()).or_insert(0) += 1;
                }
                Err(_) => {
                    extra_entries.push(LogEntry {
                        time: now_ms(),
                        event: LogEvent::DropUploadRejected,
                        device_id: *up.device_id.as_bytes(),
                        detail: drop_reject_reason::BAD_BLOB,
                    });
                    full.delete_ids.push(item.item_id);
                    full.delete_blobs.extend(up.blob_ids());
                }
            }
        }
        for (dev, count) in ingested_by {
            extra_entries.push(LogEntry {
                time: now_ms(),
                event: LogEvent::DropUploadIngested,
                device_id: dev,
                detail: count,
            });
        }
        full.entries.extend(extra_entries);
        if !full.entries.is_empty() {
            let entries = full.entries.clone();
            sess.change(|e| e.append_log_entries(&entries))?;
        }
        if !full.delete_ids.is_empty() || !full.delete_blobs.is_empty() {
            let ids: Vec<String> = full.delete_ids.iter().map(ToString::to_string).collect();
            let blobs: Vec<String> = full.delete_blobs.iter().map(ToString::to_string).collect();
            sess.http.json(
                "POST",
                "/api/drop/delete",
                &serde_json::json!({ "ids": ids, "blobs": blobs }).to_string(),
            )?;
        }
        Ok(full.failed_unlocks)
    }

    /// Returns up to `limit` activity log entries (0 = all), newest first,
    /// with device names from the verified roster.
    pub fn activity_log(&self, limit: u32) -> Result<Vec<ActivityEntry>> {
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_ref().ok_or(MobileError::Locked)?;
        Ok(sess
            .tree
            .log_entries_newest_first(limit as usize)
            .into_iter()
            .map(|(seq, e)| {
                let has_dev = e.device_id != [0u8; 16];
                let device_name = has_dev
                    .then(|| {
                        sess.roster
                            .as_ref()
                            .and_then(|r| r.get(&DeviceId::from_bytes(e.device_id)).map(|d| d.name.clone()))
                    })
                    .flatten();
                ActivityEntry {
                    seq,
                    time_ms: e.time,
                    event: e.event as u8,
                    device_id: has_dev.then(|| hex(&e.device_id)),
                    device_name,
                    detail: e.detail,
                }
            })
            .collect())
    }

    // --- Browsing, search, Photos & tree mutations -------------------------

    /// Lists live children of `folder_id`, folders first then files.
    pub fn list_folder(&self, folder_id: String) -> Result<Vec<NodeItem>> {
        let id = parse_node_id(&folder_id)?;
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_ref().ok_or(MobileError::Locked)?;
        let mut items: Vec<NodeItem> = sess
            .tree
            .children(&id)
            .into_iter()
            .map(|(cid, e)| entry_to_item(&sess.tree, cid, e))
            .collect();
        items.sort_by(|a, b| {
            b.is_folder
                .cmp(&a.is_folder)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(items)
    }

    /// Returns breadcrumbs from root down to `folder_id`.
    pub fn breadcrumbs(&self, folder_id: String) -> Result<Vec<Breadcrumb>> {
        let mut cur = parse_node_id(&folder_id)?;
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_ref().ok_or(MobileError::Locked)?;
        let mut out = Vec::new();
        let mut steps = 0usize;
        while let Some(e) = sess.tree.get(&cur) {
            let label = match e.record.role {
                Some(kerosene_crypto::Role::Files) => "Files".to_owned(),
                Some(kerosene_crypto::Role::Photos) => "Photos".to_owned(),
                None => e.name().to_owned(),
            };
            out.push(Breadcrumb {
                id: hex(cur.as_bytes()),
                name: label,
            });
            match e.record.parent {
                Some(p) => cur = p,
                None => break,
            }
            steps += 1;
            if steps > sess.tree.len() {
                break;
            }
        }
        out.reverse();
        Ok(out)
    }

    /// Returns details for a single node.
    pub fn node_detail(&self, node_id: String) -> Result<NodeItem> {
        let id = parse_node_id(&node_id)?;
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_ref().ok_or(MobileError::Locked)?;
        let e = sess.tree.get(&id).ok_or(MobileError::NotFound)?;
        Ok(entry_to_item(&sess.tree, id, e))
    }

    /// Lists top-level trashed items (newest trashed first).
    pub fn list_trash(&self) -> Result<Vec<NodeItem>> {
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_ref().ok_or(MobileError::Locked)?;
        Ok(sess
            .tree
            .trash()
            .into_iter()
            .filter_map(|id| sess.tree.get(&id).map(|e| entry_to_item(&sess.tree, id, e)))
            .collect())
    }

    /// Client-side case- and diacritic-insensitive substring search across all live items.
    pub fn search(&self, query: String, limit: u32) -> Result<Vec<NodeItem>> {
        let q = search::fold(query.trim());
        if q.is_empty() {
            return Ok(Vec::new());
        }
        let max = (limit as usize).clamp(1, 500);
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_ref().ok_or(MobileError::Locked)?;
        let mut hits: Vec<NodeItem> = sess
            .tree
            .iter()
            .filter(|(_, e)| e.is_live() && e.record.role.is_none())
            .filter(|(_, e)| search::matches(&search::fold(e.name()), &q))
            .map(|(id, e)| entry_to_item(&sess.tree, *id, e))
            .collect();
        hits.sort_by(|a, b| {
            b.modified_ms
                .cmp(&a.modified_ms)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        hits.truncate(max);
        Ok(hits)
    }

    /// Month buckets (`YYYY-MM`, newest first) for all live items in Photos.
    pub fn photo_buckets(&self) -> Result<Vec<PhotoBucket>> {
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_ref().ok_or(MobileError::Locked)?;
        let photos_root = sess.tree.photos_root();
        let mut counts: BTreeMap<String, u32> = BTreeMap::new();
        for (_, e) in sess.tree.children(&photos_root) {
            let ts = e.record.taken.unwrap_or(e.record.modified);
            *counts.entry(time::month(ts)).or_insert(0) += 1;
        }
        Ok(counts
            .into_iter()
            .rev()
            .map(|(month, count)| PhotoBucket { month, count })
            .collect())
    }

    /// All live photos and videos in Photos for `month` (`YYYY-MM`), newest first.
    pub fn photo_bucket_items(&self, month: String) -> Result<Vec<NodeItem>> {
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_ref().ok_or(MobileError::Locked)?;
        let photos_root = sess.tree.photos_root();
        let mut items: Vec<(i64, NodeItem)> = sess
            .tree
            .children(&photos_root)
            .into_iter()
            .filter_map(|(id, e)| {
                let ts = e.record.taken.unwrap_or(e.record.modified);
                if time::month(ts) == month {
                    Some((ts, entry_to_item(&sess.tree, id, e)))
                } else {
                    None
                }
            })
            .collect();
        items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
        Ok(items.into_iter().map(|(_, i)| i).collect())
    }

    /// All live photos and videos across the Photos root, newest first.
    pub fn list_all_photos(&self) -> Result<Vec<NodeItem>> {
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_ref().ok_or(MobileError::Locked)?;
        let photos_root = sess.tree.photos_root();
        let mut items: Vec<(i64, NodeItem)> = sess
            .tree
            .children(&photos_root)
            .into_iter()
            .map(|(id, e)| {
                let ts = e.record.taken.unwrap_or(e.record.modified);
                (ts, entry_to_item(&sess.tree, id, e))
            })
            .collect();
        items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
        Ok(items.into_iter().map(|(_, i)| i).collect())
    }

    // --- Albums, favorites and timeline filters (FORMAT.md 15) -----------

    /// The timeline, newest first: all of Photos (`album_id` None) or one
    /// album, through `filter` (`""`/`all`, `favorites`, `videos`, `raw`,
    /// `screenshots`, `panoramas`).
    pub fn list_photos(&self, album_id: Option<String>, filter: String) -> Result<Vec<NodeItem>> {
        let filter = photos::Filter::parse(&filter).ok_or_else(|| MobileError::InvalidInput {
            detail: "unknown photo filter".into(),
        })?;
        let album = album_id.as_deref().map(parse_node_id).transpose()?;
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_ref().ok_or(MobileError::Locked)?;
        Ok(photos::timeline(&sess.tree, album.as_ref(), filter)
            .into_iter()
            .filter_map(|(_, id)| sess.tree.get(&id).map(|e| entry_to_item(&sess.tree, id, e)))
            .collect())
    }

    /// Every album, by name.
    pub fn list_albums(&self) -> Result<Vec<AlbumInfo>> {
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_ref().ok_or(MobileError::Locked)?;
        let t = &sess.tree;
        Ok(t.albums()
            .iter()
            .map(|(id, e)| {
                let line = photos::timeline(t, Some(id), photos::Filter::All);
                let cover = e
                    .record
                    .cover
                    .filter(|c| line.iter().any(|(_, x)| x == c))
                    .or_else(|| line.first().map(|(_, x)| *x));
                let ce = cover.and_then(|c| t.get(&c));
                AlbumInfo {
                    id: hex(id.as_bytes()),
                    name: e.name().to_owned(),
                    count: line.len() as u32,
                    cover_id: cover.map(|c| hex(c.as_bytes())),
                    cover_thumbhash: ce.and_then(|c| c.record.thumbhash.clone()),
                    cover_has_thumb: ce.is_some_and(|c| c.record.thumb.is_some()),
                    chosen_cover_id: e.record.cover.map(|c| hex(c.as_bytes())),
                    newest_ms: line.first().map(|(at, _)| *at),
                    oldest_ms: line.last().map(|(at, _)| *at),
                }
            })
            .collect())
    }

    /// Creates an album holding `photo_ids` (may be empty). Returns its ID.
    pub fn create_album(&self, name: String, photo_ids: Vec<String>) -> Result<String> {
        let ids: Vec<NodeId> = photo_ids
            .iter()
            .map(|s| parse_node_id(s))
            .collect::<Result<_>>()?;
        let name = unicode_nfc(&name);
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        let mut created = None;
        sess.change(|e| {
            let id = e.create_album(&name)?;
            e.album_add(&id, &ids)?;
            created = Some(id);
            Ok(())
        })?;
        Ok(hex(created.expect("created").as_bytes()))
    }

    /// Renames an album.
    pub fn rename_album(&self, album_id: String, name: String) -> Result<()> {
        let id = parse_node_id(&album_id)?;
        let name = unicode_nfc(&name);
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        sess.change(|e| e.rename_album(&id, &name))
    }

    /// Deletes an album; its photos stay in Photos.
    pub fn delete_album(&self, album_id: String) -> Result<()> {
        let id = parse_node_id(&album_id)?;
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        sess.change(|e| e.delete_album(&id))
    }

    /// Adds photos to an album. Returns how many were not already in it.
    pub fn album_add(&self, album_id: String, photo_ids: Vec<String>) -> Result<u32> {
        let album = parse_node_id(&album_id)?;
        let ids: Vec<NodeId> = photo_ids
            .iter()
            .map(|s| parse_node_id(s))
            .collect::<Result<_>>()?;
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        let mut added = 0;
        sess.change(|e| {
            added = e.album_add(&album, &ids)?;
            Ok(())
        })?;
        Ok(added as u32)
    }

    /// Takes photos out of an album. Returns how many were in it.
    pub fn album_remove(&self, album_id: String, photo_ids: Vec<String>) -> Result<u32> {
        let album = parse_node_id(&album_id)?;
        let ids: Vec<NodeId> = photo_ids
            .iter()
            .map(|s| parse_node_id(s))
            .collect::<Result<_>>()?;
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        let mut removed = 0;
        sess.change(|e| {
            removed = e.album_remove(&album, &ids)?;
            Ok(())
        })?;
        Ok(removed as u32)
    }

    /// Sets an album's cover; `None` goes back to the newest photo.
    pub fn set_album_cover(&self, album_id: String, cover_id: Option<String>) -> Result<()> {
        let album = parse_node_id(&album_id)?;
        let cover = cover_id.as_deref().map(parse_node_id).transpose()?;
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        sess.change(|e| e.set_album_cover(&album, cover))
    }

    /// Marks files as favorites, or unmarks them.
    pub fn set_favorite(&self, node_ids: Vec<String>, favorite: bool) -> Result<()> {
        let ids: Vec<NodeId> = node_ids.iter().map(|s| parse_node_id(s)).collect::<Result<_>>()?;
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        sess.change(|e| e.set_favorite(&ids, favorite))
    }

    /// A file's earlier contents, newest first (FORMAT.md 15.4). Each item's
    /// `name` is the name a download gets ("name (version ...).ext") and
    /// `created_ms` when it was replaced; export it like a file.
    pub fn list_versions(&self, file_id: String) -> Result<Vec<NodeItem>> {
        let id = parse_node_id(&file_id)?;
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_ref().ok_or(MobileError::Locked)?;
        let file_name = sess
            .tree
            .get(&id)
            .map(|e| e.name().to_owned())
            .unwrap_or_default();
        Ok(sess
            .tree
            .versions(&id)
            .into_iter()
            .map(|(vid, e)| {
                let mut item = entry_to_item(&sess.tree, vid, e);
                item.name = time::version_name(&file_name, e.record.created);
                item.mime = mime::guess(&item.name).to_owned();
                item
            })
            .collect())
    }

    /// Prunes versions the retention rules no longer keep (run once per
    /// unlock). Returns how many went.
    pub fn prune_versions(&self) -> Result<u32> {
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        let mut n = 0;
        sess.change(|e| {
            n = e.prune_versions()?;
            Ok(())
        })?;
        Ok(n as u32)
    }

    /// Makes a version the file's content again; the current content
    /// becomes a version.
    pub fn restore_version(&self, version_id: String) -> Result<()> {
        let v = parse_node_id(&version_id)?;
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        sess.change(|e| e.restore_version(&v).map(drop))
    }

    /// Deletes a version for good.
    pub fn delete_version(&self, version_id: String) -> Result<()> {
        let v = parse_node_id(&version_id)?;
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        sess.change(|e| e.delete_version(&v).map(drop))
    }

    /// Creates a new folder under `parent_id`. Returns the new folder's node ID.
    pub fn create_folder(&self, parent_id: String, name: String) -> Result<String> {
        let parent = parse_node_id(&parent_id)?;
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        let mut created = None;
        sess.change(|e| {
            created = Some(e.mkdir(&parent, &name)?);
            Ok(())
        })?;
        Ok(hex(created.expect("created").as_bytes()))
    }

    /// Renames a file or folder.
    pub fn rename_node(&self, node_id: String, new_name: String) -> Result<()> {
        let id = parse_node_id(&node_id)?;
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        sess.change(|e| e.rename(&id, &new_name))
    }

    /// Moves one or more nodes into `target_folder_id`.
    pub fn move_nodes(&self, node_ids: Vec<String>, target_folder_id: String) -> Result<()> {
        let target = parse_node_id(&target_folder_id)?;
        let ids: Vec<NodeId> = node_ids.iter().map(|s| parse_node_id(s)).collect::<Result<_>>()?;
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        sess.change(|e| e.move_to(&ids, &target))
    }

    /// Moves nodes to Trash.
    pub fn trash_nodes(&self, node_ids: Vec<String>) -> Result<()> {
        let ids: Vec<NodeId> = node_ids.iter().map(|s| parse_node_id(s)).collect::<Result<_>>()?;
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        sess.change(|e| e.trash(&ids))
    }

    /// Restores trashed nodes to their original parent (or Files root).
    pub fn restore_nodes(&self, node_ids: Vec<String>) -> Result<()> {
        let ids: Vec<NodeId> = node_ids.iter().map(|s| parse_node_id(s)).collect::<Result<_>>()?;
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        sess.change(|e| e.restore(&ids))
    }

    /// Permanently deletes trashed nodes. Returns plaintext bytes freed.
    pub fn purge_nodes(&self, node_ids: Vec<String>) -> Result<u64> {
        let ids: Vec<NodeId> = node_ids.iter().map(|s| parse_node_id(s)).collect::<Result<_>>()?;
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        let mut freed = 0u64;
        sess.change(|e| {
            freed = e.purge(&ids)?;
            Ok(())
        })?;
        Ok(freed)
    }

    /// Permanently deletes all items in Trash. Returns plaintext bytes freed.
    pub fn empty_trash(&self) -> Result<u64> {
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_mut().ok_or(MobileError::Locked)?;
        let mut freed = 0u64;
        sess.change(|e| {
            freed = e.empty_trash()?;
            Ok(())
        })?;
        Ok(freed)
    }

    // --- RAM-only decryption: thumbnails, random-access reads, exports -----

    /// Fetches and decrypts a file's thumbnail (`preview = false`) or 1920 px
    /// preview (`preview = true`) directly into memory. Never touches disk.
    pub fn read_thumbnail(&self, node_id: String, preview: bool) -> Result<Vec<u8>> {
        let id = parse_node_id(&node_id)?;
        let (mut http, keys, blob_ref, exact_size) = {
            let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
            let sess = guard.as_ref().ok_or(MobileError::Locked)?;
            let e = sess.tree.get(&id).ok_or(MobileError::NotFound)?;
            let kind: u8 = if preview { 2 } else { 1 };
            let deriv = e
                .derivatives
                .iter()
                .find(|d| d.kind == kind)
                .ok_or(MobileError::NotFound)?;
            let exact = if preview {
                e.record.preview.map(|(_, s)| s)
            } else {
                e.record.thumb.map(|(_, s)| s)
            }
            .ok_or(MobileError::NotFound)?;
            (
                sess.http.clone(),
                Arc::clone(&sess.keys),
                deriv.blob.clone(),
                exact,
            )
        };
        let sealed = fetch_blob_range(&mut http, &blob_ref.id, 0, blob_ref.len)?;
        let fk = keys.unwrap_file_key(&blob_ref.key, &blob_ref.id)?;
        let mut plain = SecretBuf::new(exact_size as usize)?;
        kerosene_crypto::decrypt_blob_exact(&fk, &blob_ref.id, &sealed, exact_size, &mut plain)?;
        Ok(plain.as_slice().to_vec())
    }

    /// Decrypts `[offset, offset + length)` of a file directly into RAM via
    /// chunked STREAM range requests. Used by the image/text/PDF viewers and
    /// by ExoPlayer's custom `KeroseneStreamDataSource` for zero-disk video/audio.
    pub fn read_file_range(&self, node_id: String, offset: u64, length: u32) -> Result<Vec<u8>> {
        let id = parse_node_id(&node_id)?;
        let want = (length as usize).min(16 * 1024 * 1024);
        if want == 0 {
            return Ok(Vec::new());
        }

        // Pull an existing reader from the pool if available.
        let mut reader = {
            let mut pool = self.readers.lock().unwrap_or_else(|e| e.into_inner());
            pool.iter()
                .position(|r| r.node_id == id)
                .map(|idx| pool.remove(idx))
        };

        if reader.is_none() {
            let (http, keys, blob_ref, exact_size) = {
                let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
                let sess = guard.as_ref().ok_or(MobileError::Locked)?;
                let e = sess.tree.get(&id).ok_or(MobileError::NotFound)?;
                let blob = e.blob.clone().ok_or(MobileError::InvalidInput {
                    detail: "cannot read a folder".into(),
                })?;
                let size = e.record.size.unwrap_or(0);
                (sess.http.clone(), Arc::clone(&sess.keys), blob, size)
            };
            reader = Some(StreamReader::open(http, &keys, id, &blob_ref, exact_size)?);
        }

        let mut r = reader.expect("reader initialized");
        let mut buf = vec![0u8; want];
        let res = r.read_at(offset, &mut buf);

        // Return reader to pool if vault is still unlocked.
        if self.is_unlocked() {
            let mut pool = self.readers.lock().unwrap_or_else(|e| e.into_inner());
            if pool.len() >= MAX_CACHED_READERS {
                pool.remove(0);
            }
            pool.push(r);
        }

        let n = res?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Streams and decrypts a file directly into an anonymous RAM-only `memfd`
    /// (never written to flash/cache), seeks to offset 0, and returns the raw
    /// Unix file descriptor for callers like Android's `PdfRenderer`
    /// (`ParcelFileDescriptor.adoptFd(fd)`). Caller owns and must close the fd.
    pub fn open_ram_fd(&self, node_id: String, max_bytes: u64) -> Result<i32> {
        use std::io::Seek;
        use std::os::fd::{FromRawFd, IntoRawFd};

        let id = parse_node_id(&node_id)?;
        let (http, keys, blob_ref, exact_size) = {
            let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
            let sess = guard.as_ref().ok_or(MobileError::Locked)?;
            let e = sess.tree.get(&id).ok_or(MobileError::NotFound)?;
            let blob = e.blob.clone().ok_or(MobileError::InvalidInput {
                detail: "cannot open a folder".into(),
            })?;
            let size = e.record.size.unwrap_or(0);
            (sess.http.clone(), Arc::clone(&sess.keys), blob, size)
        };
        if exact_size > max_bytes {
            return Err(MobileError::InvalidInput {
                detail: format!(
                    "file ({exact_size} bytes) exceeds RAM viewer limit ({max_bytes} bytes); export to view"
                ),
            });
        }
        // SAFETY: memfd_create with a valid NUL-terminated name and MFD_CLOEXEC.
        let raw_fd = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                c"kerosene-ram".as_ptr(),
                libc::MFD_CLOEXEC as libc::c_uint,
            ) as libc::c_int
        };
        if raw_fd < 0 {
            return Err(MobileError::Internal {
                detail: format!("memfd_create failed: {}", std::io::Error::last_os_error()),
            });
        }
        // Wrap in File so any error below closes the fd cleanly.
        // SAFETY: raw_fd is a freshly created owned fd.
        let mut mem = unsafe { File::from_raw_fd(raw_fd) };
        let mut reader = StreamReader::open(http, &keys, id, &blob_ref, exact_size)?;
        let mut buf = vec![0u8; 256 * 1024];
        let mut off = 0u64;
        while off < exact_size {
            let n = reader.read_at(off, &mut buf)?;
            if n == 0 {
                break;
            }
            if let Err(e) = mem.write_all(&buf[..n]) {
                buf.zeroize();
                return Err(MobileError::Internal {
                    detail: format!("write memfd: {e}"),
                });
            }
            off += n as u64;
        }
        buf.zeroize();
        mem.seek(std::io::SeekFrom::Start(0))
            .map_err(|e| MobileError::Internal {
                detail: format!("seek memfd: {e}"),
            })?;
        Ok(mem.into_raw_fd())
    }

    /// Streams and decrypts a file directly to a user-chosen destination path.
    pub fn export_file_to_path(&self, node_id: String, dest_path: String) -> Result<u64> {
        let id = parse_node_id(&node_id)?;
        let (http, keys, blob_ref, exact_size) = {
            let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
            let sess = guard.as_ref().ok_or(MobileError::Locked)?;
            let e = sess.tree.get(&id).ok_or(MobileError::NotFound)?;
            let blob = e.blob.clone().ok_or(MobileError::InvalidInput {
                detail: "cannot export a folder".into(),
            })?;
            let size = e.record.size.unwrap_or(0);
            (sess.http.clone(), Arc::clone(&sess.keys), blob, size)
        };
        let mut reader = StreamReader::open(http, &keys, id, &blob_ref, exact_size)?;
        let mut out = File::create(&dest_path).map_err(|e| MobileError::Internal {
            detail: format!("create export file: {e}"),
        })?;
        let mut buf = vec![0u8; 256 * 1024];
        let mut off = 0u64;
        while off < exact_size {
            let n = reader.read_at(off, &mut buf)?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n]).map_err(|e| MobileError::Internal {
                detail: format!("write export file: {e}"),
            })?;
            off += n as u64;
        }
        buf.zeroize();
        out.flush().map_err(|e| MobileError::Internal {
            detail: format!("flush export file: {e}"),
        })?;
        Ok(off)
    }

    /// Starts a streaming ZIP archive for the selected nodes (files and/or
    /// folders). Decrypts each blob incrementally in RAM via
    /// [`MobileZipStream::next_chunk`]; never builds the archive in memory or
    /// writes plaintext to a temporary file.
    pub fn begin_zip(self: &Arc<Self>, node_ids: Vec<String>) -> Result<Arc<MobileZipStream>> {
        if node_ids.is_empty() {
            return Err(MobileError::InvalidInput {
                detail: "no files selected".into(),
            });
        }
        let mut parsed = Vec::with_capacity(node_ids.len());
        let mut seen = HashSet::with_capacity(node_ids.len());
        for raw in node_ids {
            let id = parse_node_id(&raw)?;
            if seen.insert(id) {
                parsed.push(id);
            }
        }
        let (http, keys, entries, filename) = {
            let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
            let sess = guard.as_ref().ok_or(MobileError::Locked)?;
            let mut entries = VecDeque::new();
            fn walk(t: &Tree, id: &NodeId, prefix: &str, out: &mut VecDeque<ZipPlanEntry>) {
                let Some(e) = t.get(id).filter(|e| e.in_tree()) else {
                    return;
                };
                let path = format!("{prefix}{}", e.name());
                let mtime = (e.record.modified / 1000).max(0) as u32;
                if e.is_folder() {
                    out.push_back(ZipPlanEntry {
                        path: format!("{path}/"),
                        node_id: *id,
                        blob: None,
                        size: 0,
                        mtime,
                    });
                    for (c, _) in t.children(id) {
                        walk(t, &c, &format!("{path}/"), out);
                    }
                } else if let Some(blob) = e.blob.clone() {
                    out.push_back(ZipPlanEntry {
                        path,
                        node_id: *id,
                        blob: Some(blob),
                        size: e.record.size.unwrap_or(0),
                        mtime,
                    });
                }
            }
            // Skips what was moved to the trash after it was selected.
            let live = |id: &&NodeId| sess.tree.get(id).is_some_and(|e| e.is_live());
            for id in parsed.iter().filter(live) {
                walk(&sess.tree, id, "", &mut entries);
            }
            if entries.is_empty() {
                return Err(MobileError::NotFound);
            }
            let base = match parsed.as_slice() {
                [one] => sess
                    .tree
                    .get(one)
                    .filter(|e| e.is_folder())
                    .map_or("Kerosene".to_owned(), |e| e.name().to_owned()),
                _ => "Kerosene".to_owned(),
            };
            (
                sess.http.clone(),
                Arc::clone(&sess.keys),
                entries,
                format!("{base}.zip"),
            )
        };
        let entry_count = entries.iter().filter(|e| e.blob.is_some()).count() as u32;
        Ok(Arc::new(MobileZipStream {
            vault: Arc::clone(self),
            filename,
            entry_count,
            completed: AtomicU32::new(0),
            state: Mutex::new(Some(ZipStreamState {
                http,
                keys,
                entries,
                active: None,
                zip: Some(ZipWriter::new()),
            })),
        }))
    }

    /// Starts a streaming ZIP archive for an album: all live photos and videos
    /// in timeline order (newest first), named `<album>.zip`.
    pub fn begin_album_zip(self: &Arc<Self>, album_id: String) -> Result<Arc<MobileZipStream>> {
        let id = parse_node_id(&album_id)?;
        let (http, keys, entries, filename) = {
            let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
            let sess = guard.as_ref().ok_or(MobileError::Locked)?;
            let album = sess
                .tree
                .get(&id)
                .filter(|e| e.record.kind == NodeKind::Album)
                .ok_or(MobileError::NotFound)?;
            let filename = format!("{}.zip", album.name());
            let mut entries = VecDeque::new();
            for (_, pid) in photos::timeline(&sess.tree, Some(&id), photos::Filter::All) {
                let Some(e) = sess.tree.get(&pid).filter(|e| e.in_tree()) else {
                    continue;
                };
                let Some(blob) = e.blob.clone() else {
                    continue;
                };
                entries.push_back(ZipPlanEntry {
                    path: e.name().to_owned(),
                    node_id: pid,
                    blob: Some(blob),
                    size: e.record.size.unwrap_or(0),
                    mtime: (e.record.modified / 1000).max(0) as u32,
                });
            }
            if entries.is_empty() {
                return Err(MobileError::InvalidInput {
                    detail: "album is empty".into(),
                });
            }
            (sess.http.clone(), Arc::clone(&sess.keys), entries, filename)
        };
        let entry_count = entries.len() as u32;
        Ok(Arc::new(MobileZipStream {
            vault: Arc::clone(self),
            filename,
            entry_count,
            completed: AtomicU32::new(0),
            state: Mutex::new(Some(ZipStreamState {
                http,
                keys,
                entries,
                active: None,
                zip: Some(ZipWriter::new()),
            })),
        }))
    }

    // --- Encrypted padded uploads ------------------------------------------

    /// Encrypts `bytes` as a padded STREAM blob, uploads optional thumbnails,
    /// and commits the new file node atomically. Returns the new node ID.
    pub fn upload_bytes(
        self: &Arc<Self>,
        parent_id: String,
        name: String,
        bytes: Vec<u8>,
        modified_ms: i64,
        media: Option<UploadMedia>,
    ) -> Result<String> {
        let uploader = self.begin_upload(parent_id, name, bytes.len() as u64, modified_ms)?;
        if !bytes.is_empty() {
            uploader.write_chunk(bytes)?;
        }
        uploader.finish(media)
    }

    /// Streams a local file at `source_path` in 64 KiB chunks into padded
    /// STREAM ciphertext (4 MiB upload parts) and commits the new file node.
    pub fn upload_file_from_path(
        self: &Arc<Self>,
        parent_id: String,
        name: String,
        source_path: String,
        modified_ms: i64,
        media: Option<UploadMedia>,
    ) -> Result<String> {
        let mut f = File::open(&source_path).map_err(|e| MobileError::InvalidInput {
            detail: format!("open source file: {e}"),
        })?;
        let total = f
            .metadata()
            .map_err(|e| MobileError::Internal {
                detail: format!("stat source file: {e}"),
            })?
            .len();
        let uploader = self.begin_upload(parent_id, name, total, modified_ms)?;
        let mut buf = vec![0u8; 256 * 1024];
        let mut remaining = total;
        while remaining > 0 {
            let want = (remaining as usize).min(buf.len());
            let n = f.read(&mut buf[..want]).map_err(|e| MobileError::Internal {
                detail: format!("read source file: {e}"),
            })?;
            if n == 0 {
                break;
            }
            uploader.write_chunk(buf[..n].to_vec())?;
            remaining -= n as u64;
        }
        buf.zeroize();
        uploader.finish(media)
    }

    /// Starts a streaming encrypted upload so Android can feed chunks directly
    /// from any `ContentResolver.openInputStream(uri)` with zero temp files.
    pub fn begin_upload(
        self: &Arc<Self>,
        parent_id: String,
        name: String,
        total_size: u64,
        modified_ms: i64,
    ) -> Result<Arc<MobileUploader>> {
        let parent = parse_node_id(&parent_id)?;
        let (mut http, keys) = {
            let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
            let sess = guard.as_ref().ok_or(MobileError::Locked)?;
            (sess.http.clone(), Arc::clone(&sess.keys))
        };
        let mut rng = kerosene_client::os_rng();
        let blob = BlobId::generate(&mut rng);
        let fk = FileKey::generate(&mut rng)?;
        let wrapped = keys.wrap_file_key(&mut rng, &fk, &blob);
        let padded_len = blob_file_len(total_size, true);

        let v = http.json(
            "POST",
            "/api/uploads",
            &serde_json::json!({ "blob": blob.to_string(), "length": padded_len }).to_string(),
        )?;
        let upload_id = v["id"]
            .as_str()
            .ok_or_else(|| MobileError::Network {
                detail: "server returned no upload id".into(),
            })?
            .to_owned();

        let mut ct_buf = Ciphertext::new();
        let enc = BlobEncryptor::new_padded(&fk, &blob, total_size, &mut ct_buf)?;

        Ok(Arc::new(MobileUploader {
            vault: Arc::clone(self),
            state: Mutex::new(Some(UploadState {
                http,
                keys,
                parent,
                name,
                total_size,
                modified_ms,
                blob,
                wrapped,
                upload_id,
                enc: Some(enc),
                ct_buf,
                sent_bytes: 0,
            })),
        }))
    }

    // --- Camera-roll backup deduplication (opaque hashes only) -------------

    /// Returns true if `hash_hex` has already been backed up from this device.
    pub fn is_hash_backed_up(&self, hash_hex: String) -> Result<bool> {
        let clean = hash_hex.trim().to_ascii_lowercase();
        Ok(load_dedup_hashes(&self.state_dir)?.contains(&clean))
    }

    /// Records `hash_hex` as backed up so subsequent camera-roll runs skip it.
    pub fn mark_hash_backed_up(&self, hash_hex: String) -> Result<()> {
        mark_dedup_hash(&self.state_dir, &hash_hex)
    }

    /// Returns how many media items have been recorded as backed up.
    pub fn backed_up_count(&self) -> Result<u64> {
        Ok(load_dedup_hashes(&self.state_dir)?.len() as u64)
    }
}

impl MobileVault {
    fn install_session(&self, sess: UnlockedSession) {
        if let Some(r) = &sess.roster {
            let _ = save_panic_targets(&self.state_dir, r);
        }
        {
            let mut readers = self.readers.lock().unwrap_or_else(|e| e.into_inner());
            readers.clear();
        }
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(sess);
    }
}

struct UploadState {
    http: HttpClient,
    keys: Arc<VaultKeys>,
    parent: NodeId,
    name: String,
    total_size: u64,
    modified_ms: i64,
    blob: BlobId,
    wrapped: WrappedFileKey,
    upload_id: String,
    enc: Option<BlobEncryptor>,
    ct_buf: Ciphertext,
    sent_bytes: u64,
}

impl UploadState {
    fn flush_ct(&mut self, force: bool) -> Result<()> {
        if self.ct_buf.is_empty() || (!force && self.ct_buf.len() < STREAM_PART_SIZE) {
            return Ok(());
        }
        let mut taken = Ciphertext::new();
        std::mem::swap(&mut self.ct_buf, &mut taken);
        let bytes = taken.as_bytes();
        let mut off = 0usize;
        while off < bytes.len() {
            let end = (off + STREAM_PART_SIZE).min(bytes.len());
            let off_str = self.sent_bytes.to_string();
            self.http.request(
                "PATCH",
                &format!("/api/uploads/{}", self.upload_id),
                &bytes[off..end],
                Some("application/octet-stream"),
                &[("Upload-Offset", &off_str)],
            )?;
            self.sent_bytes += (end - off) as u64;
            off = end;
        }
        Ok(())
    }
}

const ZIP_CHUNK_SIZE: usize = 256 * 1024;
/// Most that ZIP records add to a chunk after its last file data: a header
/// with the longest possible name.
const ZIP_CHUNK_SLACK: usize = 68 * 1024;

struct ZipPlanEntry {
    path: String,
    node_id: NodeId,
    blob: Option<BlobRef>,
    size: u64,
    mtime: u32,
}

struct ActiveZipEntry {
    reader: StreamReader,
    offset: u64,
    size: u64,
}

struct ZipStreamState {
    http: HttpClient,
    keys: Arc<VaultKeys>,
    entries: VecDeque<ZipPlanEntry>,
    active: Option<ActiveZipEntry>,
    zip: Option<ZipWriter>,
}

/// Streaming ZIP archive reader created by [`MobileVault::begin_zip`] or
/// [`MobileVault::begin_album_zip`].
///
/// Decrypts one chunk at a time directly into stored ZIP records using
/// [`kerosene_client::zip::ZipWriter`], keeping memory flat and never writing
/// plaintext to a cache or temporary file.
#[derive(uniffi::Object)]
pub struct MobileZipStream {
    vault: Arc<MobileVault>,
    filename: String,
    entry_count: u32,
    completed: AtomicU32,
    state: Mutex<Option<ZipStreamState>>,
}

#[uniffi::export]
impl MobileZipStream {
    /// Suggested file name for the archive (e.g. `"Kerosene.zip"` or `"Summer.zip"`).
    pub fn filename(&self) -> String {
        self.filename.clone()
    }

    /// Total number of file entries in the archive.
    pub fn entry_count(&self) -> u32 {
        self.entry_count
    }

    /// Number of file entries completely written so far.
    pub fn completed_entries(&self) -> u32 {
        self.completed.load(Ordering::Relaxed)
    }

    /// Produces the next chunk of ZIP bytes, or an empty vector at EOF.
    ///
    /// Callers should write the returned bytes directly to the destination
    /// `OutputStream` and wipe the byte array in a `finally` block.
    pub fn next_chunk(&self) -> Result<Vec<u8>> {
        if !self.vault.is_unlocked() {
            *self.state.lock().unwrap_or_else(|e| e.into_inner()) = None;
            return Err(MobileError::Locked);
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(st) = guard.as_mut() else {
            return Ok(Vec::new());
        };
        // Full size up front: growing would leave plaintext in freed memory.
        let mut out = Vec::with_capacity(ZIP_CHUNK_SIZE + ZIP_CHUNK_SLACK);
        let res: Result<bool> = (|| {
            while out.len() < ZIP_CHUNK_SIZE {
                if let Some(active) = st.active.as_mut() {
                    let budget = (ZIP_CHUNK_SIZE - out.len()).max(1);
                    let want = (active.size - active.offset).min(budget as u64) as usize;
                    let mut buf = vec![0u8; want];
                    let n = match active.reader.read_at(active.offset, &mut buf) {
                        Ok(n) => n,
                        Err(e) => {
                            buf.zeroize();
                            return Err(e);
                        }
                    };
                    if n == 0 {
                        buf.zeroize();
                        return Err(MobileError::Tampered {
                            detail: "unexpected EOF while archiving".into(),
                        });
                    }
                    if let Err(e) = st.zip.as_mut().expect("zip active").data(&buf[..n]) {
                        buf.zeroize();
                        return Err(e.into());
                    }
                    out.extend_from_slice(&buf[..n]);
                    buf.zeroize();
                    active.offset += n as u64;
                    if active.offset >= active.size {
                        st.active = None;
                        let desc = st.zip.as_mut().expect("zip active").end_file()?;
                        out.extend_from_slice(&desc);
                        self.completed.fetch_add(1, Ordering::Relaxed);
                    }
                } else if let Some(entry) = st.entries.pop_front() {
                    if let Some(blob) = entry.blob {
                        let hdr = st.zip.as_mut().expect("zip active").begin_file(
                            &entry.path,
                            entry.size,
                            entry.mtime,
                        )?;
                        out.extend_from_slice(&hdr);
                        if entry.size == 0 {
                            let desc = st.zip.as_mut().expect("zip active").end_file()?;
                            out.extend_from_slice(&desc);
                            self.completed.fetch_add(1, Ordering::Relaxed);
                        } else {
                            let reader = StreamReader::open(
                                st.http.clone(),
                                &st.keys,
                                entry.node_id,
                                &blob,
                                entry.size,
                            )?;
                            st.active = Some(ActiveZipEntry {
                                reader,
                                offset: 0,
                                size: entry.size,
                            });
                        }
                    } else {
                        let hdr = st
                            .zip
                            .as_mut()
                            .expect("zip active")
                            .add_dir(&entry.path, entry.mtime)?;
                        out.extend_from_slice(&hdr);
                    }
                } else {
                    if !out.is_empty() {
                        return Ok(false);
                    }
                    if let Some(zip) = st.zip.take() {
                        let tail = zip.finish()?;
                        out.extend_from_slice(&tail);
                    }
                    return Ok(true);
                }
            }
            Ok(false)
        })();
        match res {
            Ok(done) => {
                if done {
                    *guard = None;
                }
                Ok(out)
            }
            Err(e) => {
                out.zeroize();
                *guard = None;
                Err(e)
            }
        }
    }

    /// Aborts the stream and immediately drops any open decryptor and keys.
    pub fn cancel(&self) {
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Streaming encrypted uploader created by [`MobileVault::begin_upload`].
#[derive(uniffi::Object)]
pub struct MobileUploader {
    vault: Arc<MobileVault>,
    state: Mutex<Option<UploadState>>,
}

#[uniffi::export]
impl MobileUploader {
    /// Feeds a plaintext chunk into the padded STREAM encryptor and flushes
    /// 4 MiB ciphertext parts to the server. Returns cumulative ciphertext
    /// bytes sent so far.
    pub fn write_chunk(&self, mut chunk: Vec<u8>) -> Result<u64> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let st = guard.as_mut().ok_or_else(|| MobileError::InvalidInput {
            detail: "upload already finished or cancelled".into(),
        })?;
        let res = st
            .enc
            .as_mut()
            .ok_or_else(|| MobileError::InvalidInput {
                detail: "upload already finalized".into(),
            })?
            .update(&chunk, &mut st.ct_buf);
        chunk.zeroize();
        res?;
        st.flush_ct(false)?;
        Ok(st.sent_bytes)
    }

    /// Finalizes padding, uploads the final part plus any optional thumbnails,
    /// and commits the encrypted file record atomically. Returns the new node ID.
    pub fn finish(&self, media: Option<UploadMedia>) -> Result<String> {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .ok_or_else(|| MobileError::InvalidInput {
                detail: "upload already finished or cancelled".into(),
            })?;
        st.enc
            .take()
            .ok_or_else(|| MobileError::InvalidInput {
                detail: "upload already finalized".into(),
            })?
            .finish(&mut st.ct_buf)?;
        st.flush_ct(true)?;

        // Upload optional native thumbnails/previews before committing the record.
        let mut media_update: Option<MediaUpdate> = None;
        if let Some(m) = media {
            let mut derivatives = Vec::new();
            if let Some(tb) = m.thumb_bytes.as_deref().filter(|b| !b.is_empty()) {
                let (d_blob, d_key) = upload_small_padded_blob(&mut st.http, &st.keys, tb)?;
                derivatives.push(NewDerivative {
                    kind: Derivative::Thumb,
                    blob: d_blob,
                    key: d_key,
                    size: tb.len() as u64,
                });
            }
            if let Some(pb) = m.preview_bytes.as_deref().filter(|b| !b.is_empty()) {
                let (d_blob, d_key) = upload_small_padded_blob(&mut st.http, &st.keys, pb)?;
                derivatives.push(NewDerivative {
                    kind: Derivative::Preview,
                    blob: d_blob,
                    key: d_key,
                    size: pb.len() as u64,
                });
            }
            let kind = match m.media_kind {
                1 => Some(MediaKind::Photo),
                2 => Some(MediaKind::Video),
                _ => None,
            };
            let position = match (m.lat_e7, m.lon_e7) {
                (Some(lat), Some(lon)) => Some((lat, lon)),
                _ => None,
            };
            let done = !derivatives.is_empty();
            media_update = Some(MediaUpdate {
                info: MediaInfo {
                    kind,
                    taken: m.taken_ms,
                    taken_fallback: None,
                    width: m.width,
                    height: m.height,
                    duration: m.duration_ms,
                    camera: m.camera,
                    position,
                    thumbhash: m.thumbhash,
                },
                derivatives,
                done,
            });
        }

        let mut sess_guard = self.vault.session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = sess_guard.as_mut().ok_or(MobileError::Locked)?;
        let mut created = None;
        sess.change(|e| {
            let (id, _) = e.add_file(
                &st.parent,
                &st.name,
                NewFile {
                    size: st.total_size,
                    modified_ms: st.modified_ms,
                    blob: st.blob,
                    key: st.wrapped.clone(),
                    padded: true,
                },
                OnConflict::Rename,
            )?;
            if let Some(mu) = &media_update {
                e.set_media(&id, mu)?;
            }
            created = Some(id);
            Ok(())
        })?;
        Ok(hex(created.expect("created").as_bytes()))
    }

    /// Aborts an in-progress upload and drops its state.
    pub fn cancel(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }
}

// ---------------------------------------------------------------------------
// Locked background drop-upload session & streaming uploader (FORMAT.md section 16.5)

struct DropSessionInner {
    http: Mutex<HttpClient>,
    uploader: DeviceKeyPair,
    vault_id: [u8; 16],
    drop_pk: DropPublicKey,
}

/// An authenticated 1-hour locked drop-upload session holding ONLY the
/// `role = 3` uploader keypair and pinned drop public key (no vault keys).
#[derive(uniffi::Object)]
pub struct MobileDropSession {
    inner: Arc<DropSessionInner>,
}

#[uniffi::export]
impl MobileDropSession {
    /// Starts a resumable padded STREAM blob upload into `drop/blobs/` while
    /// the server is locked.
    pub fn begin_drop_upload(
        &self,
        name: String,
        total_size: u64,
        modified_ms: i64,
    ) -> Result<Arc<MobileDropUploader>> {
        let name = unicode_nfc(&name);
        kerosene_crypto::check_name(&name)?;
        let mut rng = kerosene_client::os_rng();
        let blob = BlobId::generate(&mut rng);
        let file_key = FileKey::generate(&mut rng)?;
        let padded_len = blob_file_len(total_size, true);
        let mut ct_buf = Ciphertext::with_capacity(STREAM_PART_SIZE + 65_536);
        let enc = BlobEncryptor::new_padded(&file_key, &blob, total_size, &mut ct_buf)?;

        let mut http = self.inner.http.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let resp = http.json(
            "POST",
            "/api/drop/uploads",
            &serde_json::json!({ "blob": blob.to_string(), "length": padded_len }).to_string(),
        )?;
        let upload_id = resp["id"]
            .as_str()
            .ok_or_else(|| MobileError::Network {
                detail: "drop upload creation missing id".into(),
            })?
            .to_owned();

        Ok(Arc::new(MobileDropUploader {
            session: Arc::clone(&self.inner),
            state: Mutex::new(Some(DropUploadState {
                http,
                name,
                total_size,
                modified_ms,
                blob,
                file_key,
                upload_id,
                enc: Some(enc),
                ct_buf,
                sent_bytes: 0,
            })),
        }))
    }
}

struct DropUploadState {
    http: HttpClient,
    name: String,
    total_size: u64,
    modified_ms: i64,
    blob: BlobId,
    file_key: FileKey,
    upload_id: String,
    enc: Option<BlobEncryptor>,
    ct_buf: Ciphertext,
    sent_bytes: u64,
}

impl DropUploadState {
    fn flush_ct(&mut self, force: bool) -> Result<()> {
        if self.ct_buf.is_empty() || (!force && self.ct_buf.len() < STREAM_PART_SIZE) {
            return Ok(());
        }
        let mut taken = Ciphertext::new();
        std::mem::swap(&mut self.ct_buf, &mut taken);
        let bytes = taken.as_bytes();
        let mut off = 0usize;
        while off < bytes.len() {
            let end = (off + STREAM_PART_SIZE).min(bytes.len());
            let off_str = self.sent_bytes.to_string();
            self.http.request(
                "PATCH",
                &format!("/api/drop/uploads/{}", self.upload_id),
                &bytes[off..end],
                Some("application/octet-stream"),
                &[("Upload-Offset", &off_str)],
            )?;
            self.sent_bytes += (end - off) as u64;
            off = end;
        }
        Ok(())
    }
}

fn upload_small_drop_blob(http: &mut HttpClient, plain: &[u8]) -> Result<(BlobId, FileKey)> {
    let mut rng = kerosene_client::os_rng();
    let blob = BlobId::generate(&mut rng);
    let key = FileKey::generate(&mut rng)?;
    let mut ct = Ciphertext::new();
    let mut enc = BlobEncryptor::new_padded(&key, &blob, plain.len() as u64, &mut ct)?;
    enc.update(plain, &mut ct)?;
    enc.finish(&mut ct)?;
    let resp = http.json(
        "POST",
        "/api/drop/uploads",
        &serde_json::json!({ "blob": blob.to_string(), "length": ct.len() as u64 }).to_string(),
    )?;
    let up_id = resp["id"].as_str().ok_or_else(|| MobileError::Network {
        detail: "drop thumb upload missing id".into(),
    })?;
    http.request(
        "PATCH",
        &format!("/api/drop/uploads/{up_id}"),
        ct.as_bytes(),
        Some("application/octet-stream"),
        &[("Upload-Offset", "0")],
    )?;
    Ok((blob, key))
}

/// Streaming encrypted drop uploader created by [`MobileDropSession::begin_drop_upload`].
#[derive(uniffi::Object)]
pub struct MobileDropUploader {
    session: Arc<DropSessionInner>,
    state: Mutex<Option<DropUploadState>>,
}

#[uniffi::export]
impl MobileDropUploader {
    /// Feeds a plaintext chunk into the padded STREAM encryptor and flushes
    /// 4 MiB ciphertext parts to `PATCH /api/drop/uploads/{id}`. Zeroes `chunk`.
    pub fn write_chunk(&self, mut chunk: Vec<u8>) -> Result<u64> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let st = guard.as_mut().ok_or_else(|| MobileError::InvalidInput {
            detail: "drop upload already finished or cancelled".into(),
        })?;
        let res = st
            .enc
            .as_mut()
            .ok_or_else(|| MobileError::InvalidInput {
                detail: "drop upload already finalized".into(),
            })?
            .update(&chunk, &mut st.ct_buf);
        chunk.zeroize();
        res?;
        st.flush_ct(false)?;
        Ok(st.sent_bytes)
    }

    /// Finalizes padding, uploads any WebP thumbnail into `drop/blobs/`, builds
    /// and hybrid-signs the kind-2 `DropUpload` body, seals it under the pinned
    /// slot-7 drop public key, and submits `POST /api/drop`. Returns the drop item ID.
    ///
    /// GPS coordinates (`lat_e7`/`lon_e7`) are stripped unless `include_location` is true.
    pub fn finish(&self, media: Option<UploadMedia>, include_location: bool) -> Result<String> {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .ok_or_else(|| MobileError::InvalidInput {
                detail: "drop upload already finished or cancelled".into(),
            })?;
        st.enc
            .take()
            .ok_or_else(|| MobileError::InvalidInput {
                detail: "drop upload already finalized".into(),
            })?
            .finish(&mut st.ct_buf)?;
        st.flush_ct(true)?;

        let mut thumb = None;
        let mut media_kind = match media_type(&st.name) {
            Some(MediaType::Video) => MediaKind::Video,
            _ => MediaKind::Photo,
        };
        let mut taken = None;
        let mut width = None;
        let mut height = None;
        let mut duration = None;
        let mut camera = None;
        let mut position = None;
        let mut thumbhash = None;
        let mime_guess = Some(mime::guess(&st.name).to_owned());

        if let Some(m) = media {
            if let Some(tb) = m.thumb_bytes.as_deref().filter(|b| !b.is_empty()) {
                let (tb_id, tb_key) = upload_small_drop_blob(&mut st.http, tb)?;
                thumb = Some((tb_id, tb_key, tb.len() as u64));
            }
            if m.media_kind == 1 {
                media_kind = MediaKind::Photo;
            } else if m.media_kind == 2 {
                media_kind = MediaKind::Video;
            }
            taken = m.taken_ms;
            width = m.width;
            height = m.height;
            duration = m.duration_ms;
            camera = m.camera.filter(|c| !c.is_empty());
            if include_location && let (Some(lat), Some(lon)) = (m.lat_e7, m.lon_e7) {
                position = Some((lat, lon));
            }
            thumbhash = m.thumbhash.filter(|th| !th.is_empty());
        }

        let upload = DropUpload {
            device_id: self.session.uploader.device_id(),
            blob: st.blob,
            file_key: st.file_key,
            thumb,
            name: st.name,
            size: st.total_size,
            modified: st.modified_ms,
            media: media_kind,
            taken,
            width,
            height,
            duration,
            camera,
            position,
            thumbhash,
            mime: mime_guess,
        };
        let mut rng = kerosene_client::os_rng();
        let sealed = seal_drop_upload(
            &mut rng,
            &self.session.vault_id,
            &self.session.drop_pk,
            &self.session.uploader,
            &upload,
        )?;
        let resp_bytes = st.http.request(
            "POST",
            "/api/drop",
            sealed.as_bytes(),
            Some("application/octet-stream"),
            &[],
        )?;
        let v: serde_json::Value = serde_json::from_slice(&resp_bytes).map_err(|e| MobileError::Network {
            detail: format!("bad JSON from /api/drop: {e}"),
        })?;
        Ok(v["id"].as_str().unwrap_or_default().to_owned())
    }

    /// Cancels an in-progress drop upload on the server and drops its local state.
    pub fn cancel(&self) {
        if let Some(mut st) = self.state.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = st.http.request(
                "DELETE",
                &format!("/api/drop/uploads/{}", st.upload_id),
                &[],
                None,
                &[],
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Internal helpers

fn parse_node_id(s: &str) -> Result<NodeId> {
    parse_hex16(&s.trim().to_ascii_lowercase())
        .map(NodeId::from_bytes)
        .ok_or_else(|| MobileError::InvalidInput {
            detail: "invalid node ID (expected 32 hex chars)".into(),
        })
}

fn roster_to_infos(roster: &DeviceRoster) -> Vec<DeviceInfo> {
    roster
        .entries
        .iter()
        .map(|e| DeviceInfo {
            device_id: e.public.device_id.to_string(),
            name: e.name.clone(),
            fingerprint_short: e.public.fingerprint_short(),
            role: match e.role {
                DeviceRole::Client => "client".to_owned(),
                DeviceRole::Sync => "sync".to_owned(),
                DeviceRole::Uploader => "uploader".to_owned(),
            },
            can_unlock: e.can_unlock,
            created_ms: e.created,
        })
        .collect()
}

fn entry_to_item(tree: &Tree, id: NodeId, e: &Entry) -> NodeItem {
    let r = &e.record;
    let name = match r.role {
        Some(kerosene_crypto::Role::Files) => "Files".to_owned(),
        Some(kerosene_crypto::Role::Photos) => "Photos".to_owned(),
        None => e.name().to_owned(),
    };
    let is_folder = r.kind == NodeKind::Folder;
    let mime_str = if is_folder {
        "inode/directory".to_owned()
    } else {
        r.mime.clone().unwrap_or_else(|| mime::guess(&name).to_owned())
    };
    let media_kind = match r.media {
        Some(MediaKind::Photo) => 1,
        Some(MediaKind::Video) => 2,
        None => match media_type(&name) {
            Some(MediaType::Photo) => 1,
            Some(MediaType::Video) => 2,
            None => 0,
        },
    };
    let path_parts = tree.path_of(&id);
    let path_display = if path_parts.is_empty() {
        name.clone()
    } else {
        path_parts.join("/")
    };
    NodeItem {
        id: hex(id.as_bytes()),
        parent_id: r.parent.map(|p| hex(p.as_bytes())),
        name,
        is_folder,
        size: r.size.unwrap_or(0),
        created_ms: r.created,
        modified_ms: r.modified,
        trashed_ms: r.trashed.map(|(t, _)| t),
        mime: mime_str,
        media_kind,
        taken_ms: r.taken,
        width: r.width,
        height: r.height,
        duration_ms: r.duration,
        camera: r.camera.clone(),
        lat_e7: r.position.map(|(lat, _)| lat),
        lon_e7: r.position.map(|(_, lon)| lon),
        thumbhash: r.thumbhash.clone(),
        has_thumb: r.thumb.is_some(),
        has_preview: r.preview.is_some(),
        path_display,
        favorite: r.favorite.is_some(),
    }
}

fn unicode_nfc(s: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    s.trim().nfc().collect()
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

#[cfg(test)]
mod fallback_tests {
    use super::*;
    use std::net::{SocketAddr, TcpListener};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use kerosene_crypto::{KdfParams, Password};
    use kerosene_server::{ServeOptions, run, tls};
    use kerosene_vault::{OpenOptions, Vault};

    fn test_temp_dir(name: &str) -> PathBuf {
        let n: u64 = rand_core::Rng::next_u64(&mut kerosene_client::os_rng());
        let p = std::env::temp_dir().join(format!("kerosene-mobile-fb-{name}-{n:x}"));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    async fn spawn_local_server() -> (String, String, tokio::task::JoinHandle<()>) {
        set_lock_policy(LockPolicy::BestEffort);
        let dir = test_temp_dir("srv");
        let pw = Password::new("correct horse battery staple").unwrap();
        let params = KdfParams::read(262_144, 1, 1).unwrap();
        let opts = OpenOptions {
            seen_dir: None,
            enforce_kdf_floor: true,
            accept_older_state: false,
        };
        let (vault, _) = Vault::init(&dir, &pw, params, &opts).unwrap();
        drop(vault);

        let fp: String = tls::generate(&dir, &["127.0.0.1".to_owned(), "localhost".to_owned()])
            .unwrap()
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .map(|c| c.to_ascii_lowercase())
            .collect();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

        let dir_clone = dir.clone();
        let handle = tokio::spawn(async move {
            let _ = run(ServeOptions {
                data_dir: dir_clone,
                listen: vec![addr],
                idle_lock: Duration::from_secs(600),
                backup_dir: None,
                backup_every: None,
                backup_keep: kerosene_vault::DEFAULT_KEEP_GENERATIONS,
                drop_quota: kerosene_vault::DEFAULT_DROP_QUOTA,
                setup_code: None,
            })
            .await;
        });

        for _ in 0..80 {
            if std::net::TcpStream::connect(addr).is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        (format!("https://127.0.0.1:{port}"), fp, handle)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unresolvable_local_falls_back_to_ip_and_stores_it() {
        let (fallback_url, fp, _handle) = spawn_local_server().await;
        let state = test_temp_dir("ok");
        let state_str = state.to_string_lossy().into_owned();
        let primary = "https://kerosene-unresolvable-host.local:8443".to_owned();

        let paired = tokio::task::spawn_blocking({
            let s = state_str.clone();
            let p = primary.clone();
            let fb = fallback_url.clone();
            let f = fp.clone();
            move || pair_server_candidates(&s, &p, &f, None, &[fb])
        })
        .await
        .unwrap()
        .unwrap();

        assert_eq!(paired.url, fallback_url);
        assert_eq!(paired.ca_fingerprint, fp);
        let loaded = load_paired_server(state_str).unwrap().unwrap();
        assert_eq!(loaded.url, fallback_url);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn fingerprint_mismatch_on_primary_never_tries_fallback() {
        let (primary_url, _real_fp, _handle) = spawn_local_server().await;
        let state = test_temp_dir("fp-mismatch");
        let state_str = state.to_string_lossy().into_owned();

        // Bind a sentinel TCP listener on the fallback port to verify 0
        // connections are attempted after a fingerprint mismatch on primary.
        let sentinel = TcpListener::bind("127.0.0.1:0").unwrap();
        let sentinel_port = sentinel.local_addr().unwrap().port();
        sentinel.set_nonblocking(true).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let probe_thread = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                if sentinel.accept().is_ok() {
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });

        let bad_fp = "0".repeat(64);
        let fb_url = format!("https://127.0.0.1:{sentinel_port}");
        let err = tokio::task::spawn_blocking({
            let s = state_str.clone();
            let p = primary_url.clone();
            let fb = fb_url.clone();
            move || pair_server_candidates(&s, &p, &bad_fp, None, &[fb])
        })
        .await
        .unwrap()
        .unwrap_err();

        stop.store(true, Ordering::Relaxed);
        let _ = probe_thread.join();

        assert!(
            matches!(err, MobileError::UntrustedCertificate { .. }),
            "expected UntrustedCertificate, got {err:?}"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "fallback MUST NOT be contacted after a CA fingerprint mismatch"
        );
        assert!(load_paired_server(state_str).unwrap().is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_address_down_lists_each_tried_address_without_secrets() {
        // Reserve and immediately release two loopback ports so connecting fails promptly.
        let p1 = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let p2 = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let state = test_temp_dir("all-down");
        let state_str = state.to_string_lossy().into_owned();
        let primary = "https://kerosene-missing-host.local:8443".to_owned();
        let fb1 = format!("https://127.0.0.1:{p1}");
        let fb2 = format!("https://127.0.0.1:{p2}");
        let fp = "cd".repeat(32);

        let err = tokio::task::spawn_blocking({
            let s = state_str.clone();
            let p = primary.clone();
            let f1 = fb1.clone();
            let f2 = fb2.clone();
            let fp_clone = fp.clone();
            move || pair_server_candidates(&s, &p, &fp_clone, None, &[f1, f2])
        })
        .await
        .unwrap()
        .unwrap_err();

        let msg = match err {
            MobileError::Network { detail } => detail,
            other => panic!("expected MobileError::Network, got {other:?}"),
        };
        assert!(msg.contains(&primary), "missing primary in error: {msg}");
        assert!(msg.contains(&fb1), "missing fb1 in error: {msg}");
        assert!(msg.contains(&fb2), "missing fb2 in error: {msg}");
        assert!(
            !msg.contains(&fp),
            "fingerprint must never appear in network error: {msg}"
        );
    }
}
