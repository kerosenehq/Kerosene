//! Drop box and device activity log primitives (FORMAT.md section 16).
//!
//! The drop box lets a party without the master key (such as the locked server
//! or a paired phone) leave hybrid post-quantum sealed items (`X25519 + ML-KEM-768`
//! with `XChaCha20-Poly1305`) that only a holder of the vault master key can open.
//!
//! Nothing secret is stored in the header: any key holder re-derives the drop
//! keypair from `M` and the epoch, and verifies slot type 7 on every unlock.

use hkdf::Hkdf;
use rand_core::CryptoRng;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::aead::XAead;
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::device::DeviceKeyPair;
use crate::device::{
    DeviceId, DeviceRole, DeviceRoster, HYBRID_SIG_LEN, HybridSignature, ML_KEM_768_CT_LEN,
    ML_KEM_768_PK_LEN, X25519_PK_LEN,
};
use crate::keys::{BlobId, FileKey, VaultKeys};
use crate::pq;
use crate::record::{MediaKind, Reader, Value, Writer, check_name};
use crate::secret::{Key32, SecretBuf};
use crate::suite::labels;
use crate::{Ciphertext, Error, Result};

/// Wire version of a sealed drop item (FORMAT.md 16.3).
pub const DROP_VERSION: u8 = 1;
/// Length of slot type 7 body: `epoch (4) || pk_x (32) || pk_ml (1184)`.
pub const DROP_KEY_BODY_LEN: usize = 4 + X25519_PK_LEN + ML_KEM_768_PK_LEN;
/// Fixed header before the AEAD ciphertext:
/// `version (1) || kind (1) || epoch (4) || eph_pk_x (32) || ct_ml (1088) || nonce (24)`.
pub const DROP_ITEM_PREFIX_LEN: usize = 1 + 1 + 4 + X25519_PK_LEN + ML_KEM_768_CT_LEN + 24;
/// XChaCha20-Poly1305 tag length.
const DROP_TAG_LEN: usize = 16;
/// Drop item plaintext bodies are padded to a multiple of 256 bytes.
pub const DROP_BODY_STEP: usize = 256;
/// Maximum padded drop item plaintext body (64 KiB).
pub const MAX_DROP_BODY: usize = 65_536;
/// Minimum valid encoded drop item length (prefix + 256-byte padded body + 16-byte tag).
pub const MIN_DROP_ITEM_LEN: usize = DROP_ITEM_PREFIX_LEN + DROP_BODY_STEP + DROP_TAG_LEN;
/// Maximum valid encoded drop item length.
pub const MAX_DROP_ITEM_LEN: usize = DROP_ITEM_PREFIX_LEN + MAX_DROP_BODY + DROP_TAG_LEN;

/// Fixed wire size of one device activity log entry (FORMAT.md 16.4):
/// `time (8) || event (1) || device_id (16) || detail (8)`.
pub const LOG_ENTRY_LEN: usize = 33;
/// Maximum number of log entries per log page record (kind 6).
pub const MAX_LOG_PAGE_ENTRIES: usize = 100;

/// Public key of a vault's drop box, stored MAC-covered in header slot type 7
/// (`epoch (4) || pk_x (32) || pk_ml (1184)`).
#[derive(Clone, PartialEq, Eq)]
pub struct DropPublicKey {
    /// Epoch number, starting at 1.
    pub epoch: u32,
    /// X25519 public key (32 bytes).
    pub pk_x: [u8; X25519_PK_LEN],
    /// ML-KEM-768 encapsulation key (1,184 bytes).
    pub pk_ml: Box<[u8; ML_KEM_768_PK_LEN]>,
}

impl DropPublicKey {
    /// Serializes to the 1,220-byte slot-7 body.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(DROP_KEY_BODY_LEN);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.pk_x);
        out.extend_from_slice(&self.pk_ml[..]);
        out
    }

    /// Parses a 1,220-byte slot-7 body. Rejects epoch 0.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != DROP_KEY_BODY_LEN {
            return Err(Error::Malformed("drop key slot length"));
        }
        let epoch = u32::from_be_bytes(bytes[..4].try_into().expect("4"));
        if epoch == 0 {
            return Err(Error::Malformed("drop key epoch is 0"));
        }
        let pk_x: [u8; X25519_PK_LEN] = bytes[4..4 + X25519_PK_LEN].try_into().expect("32");
        let pk_ml = Box::new(bytes[4 + X25519_PK_LEN..].try_into().expect("1184"));
        Ok(DropPublicKey { epoch, pk_x, pk_ml })
    }

    /// Constant-time comparison used when verifying slot 7 on unlock.
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.epoch == other.epoch
            && bool::from(self.pk_x.ct_eq(&other.pk_x))
            && bool::from(self.pk_ml[..].ct_eq(&other.pk_ml[..]))
    }
}

impl core::fmt::Debug for DropPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DropPublicKey")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// Derived hybrid `X25519 + ML-KEM-768` drop keypair. Never stored on disk;
/// re-derived on demand from the master key and epoch. No `Debug` or `Clone`.
pub struct DropKeyPair {
    public: DropPublicKey,
    sk_x: Key32,
    seed_ml: SecretBuf,
}

impl DropKeyPair {
    /// Derives the deterministic drop keypair for `(vault_id, master, epoch)`
    /// (`FORMAT.md` 16.1):
    /// `seed = HKDF-SHA-256(vault_id, M, "kerosene/suite1/drop" || epoch_be4, 96)`.
    pub(crate) fn derive(vault_id: &[u8; 16], master: &Key32, epoch: u32) -> Result<Self> {
        if epoch == 0 {
            return Err(Error::Malformed("drop key epoch is 0"));
        }
        let mut info = [0u8; 24];
        info[..20].copy_from_slice(labels::DROP);
        info[20..24].copy_from_slice(&epoch.to_be_bytes());
        let mut seed = SecretBuf::new(96)?;
        seed.resize(96)?;
        Hkdf::<Sha256>::new(Some(vault_id), &master[..])
            .expand(&info, seed.as_mut_slice())
            .expect("96 bytes is a valid HKDF-SHA-256 length");

        let mut sk_x = Key32::zeroed()?;
        sk_x.copy_from_slice(&seed.as_slice()[..32]);
        let mut seed_ml = SecretBuf::new(64)?;
        seed_ml.extend_from_slice(&seed.as_slice()[32..96])?;

        let pk_x = pq::x25519_public_from_private(&sk_x);
        let seed_ml_arr: &[u8; 64] = seed_ml.as_slice().try_into().expect("64");
        let pk_ml = Box::new(pq::mlkem768_public_from_seed(seed_ml_arr)?);

        Ok(DropKeyPair {
            public: DropPublicKey { epoch, pk_x, pk_ml },
            sk_x,
            seed_ml,
        })
    }

    /// The public key placed in header slot type 7.
    pub fn public(&self) -> &DropPublicKey {
        &self.public
    }

    /// The epoch number.
    pub fn epoch(&self) -> u32 {
        self.public.epoch
    }
}

impl VaultKeys {
    /// Derives the vault's hybrid drop keypair for `epoch` (starting at 1).
    pub fn drop_keypair(&self, epoch: u32) -> Result<DropKeyPair> {
        DropKeyPair::derive(self.vault_id(), &self.master, epoch)
    }

    /// Derives the vault's public drop key for `epoch` (slot type 7).
    pub fn drop_public_key(&self, epoch: u32) -> Result<DropPublicKey> {
        Ok(self.drop_keypair(epoch)?.public)
    }
}

/// Kind byte of a drop item (`FORMAT.md` 16.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DropKind {
    /// Kind 1: server activity event batch (concatenated 33-byte [`LogEntry`] records).
    ServerEvent = 1,
    /// Kind 2: locked background file upload.
    FileUpload = 2,
    /// Kind 3: panic event: 1 to 100 log entries like kind 1, which
    /// clients also read as a cue to show the blocked-device banner.
    Panic = 3,
}

impl DropKind {
    /// Parses a wire kind byte.
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(DropKind::ServerEvent),
            2 => Ok(DropKind::FileUpload),
            3 => Ok(DropKind::Panic),
            _ => Err(Error::Malformed("drop item kind")),
        }
    }
}

/// A decrypted drop item.
pub struct OpenedDrop {
    /// Item kind.
    pub kind: DropKind,
    /// Drop key epoch under which the item was sealed.
    pub epoch: u32,
    /// Unpadded payload bytes in locked memory.
    pub payload: SecretBuf,
}

fn drop_aad(vault_id: &[u8; 16], header6: &[u8; 6]) -> [u8; 22] {
    let mut aad = [0u8; 22];
    aad[..16].copy_from_slice(vault_id);
    aad[16..22].copy_from_slice(header6);
    aad
}

fn pad_drop_body(payload: &[u8]) -> Result<SecretBuf> {
    let raw_len = 4usize
        .checked_add(payload.len())
        .ok_or(Error::Malformed("drop payload too large"))?;
    let padded_len = raw_len.div_ceil(DROP_BODY_STEP).max(1) * DROP_BODY_STEP;
    if padded_len > MAX_DROP_BODY {
        return Err(Error::Malformed("drop payload exceeds 64 KiB"));
    }
    let mut buf = SecretBuf::new(padded_len)?;
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes())?;
    buf.extend_from_slice(payload)?;
    buf.resize(padded_len)?; // trailing zero padding
    Ok(buf)
}

fn unpad_drop_body(padded: &[u8]) -> Result<SecretBuf> {
    if padded.len() < DROP_BODY_STEP
        || padded.len() > MAX_DROP_BODY
        || !padded.len().is_multiple_of(DROP_BODY_STEP)
    {
        return Err(Error::Malformed("drop body padding length"));
    }
    let len = u32::from_be_bytes(padded[..4].try_into().expect("4")) as usize;
    let raw_len = 4usize
        .checked_add(len)
        .ok_or(Error::Malformed("drop payload length"))?;
    if raw_len > padded.len() {
        return Err(Error::Malformed("drop payload length exceeds body"));
    }
    if raw_len.div_ceil(DROP_BODY_STEP).max(1) * DROP_BODY_STEP != padded.len() {
        return Err(Error::Malformed("drop body has extra padding"));
    }
    if padded[raw_len..].iter().any(|&b| b != 0) {
        return Err(Error::Malformed("drop body padding not zero"));
    }
    let mut out = SecretBuf::new(len)?;
    out.extend_from_slice(&padded[4..raw_len])?;
    Ok(out)
}

/// Seals `payload` as a drop item under `public` (hybrid `X25519 + ML-KEM-768`
/// + `XChaCha20-Poly1305`, `FORMAT.md` 16.3). Callable without the master key.
pub fn seal_drop<R: CryptoRng + ?Sized>(
    rng: &mut R,
    vault_id: &[u8; 16],
    public: &DropPublicKey,
    kind: DropKind,
    payload: &[u8],
) -> Result<Ciphertext> {
    let mut eph_sk_x = Key32::zeroed()?;
    rng.fill_bytes(&mut eph_sk_x[..]);
    let mut ml_seed = Key32::zeroed()?;
    rng.fill_bytes(&mut ml_seed[..]);
    let mut nonce = [0u8; 24];
    rng.fill_bytes(&mut nonce);
    seal_drop_with(vault_id, public, kind, payload, &eph_sk_x, &ml_seed, nonce)
}

pub(crate) fn seal_drop_with(
    vault_id: &[u8; 16],
    public: &DropPublicKey,
    kind: DropKind,
    payload: &[u8],
    eph_sk_x: &[u8; 32],
    ml_seed: &[u8; 32],
    nonce: [u8; 24],
) -> Result<Ciphertext> {
    if public.epoch == 0 {
        return Err(Error::Malformed("drop key epoch is 0"));
    }
    let padded = pad_drop_body(payload)?;
    let (eph_pk_x, ct_ml, k_item) = pq::kem_encaps_with(
        vault_id,
        labels::DROP_ITEM,
        b"",
        &public.pk_x,
        &public.pk_ml,
        eph_sk_x,
        ml_seed,
    )?;

    let mut header6 = [0u8; 6];
    header6[0] = DROP_VERSION;
    header6[1] = kind as u8;
    header6[2..6].copy_from_slice(&public.epoch.to_be_bytes());
    let aad = drop_aad(vault_id, &header6);

    let aead = XAead::new(&k_item)?;
    let total_len = DROP_ITEM_PREFIX_LEN + padded.len() + DROP_TAG_LEN;
    let mut raw = vec![0u8; total_len];
    raw[..6].copy_from_slice(&header6);
    raw[6..6 + X25519_PK_LEN].copy_from_slice(&eph_pk_x);
    let ct_start = 6 + X25519_PK_LEN;
    raw[ct_start..ct_start + ML_KEM_768_CT_LEN].copy_from_slice(&ct_ml);
    let nonce_start = ct_start + ML_KEM_768_CT_LEN;
    raw[nonce_start..nonce_start + 24].copy_from_slice(&nonce);
    aead.seal(&nonce, &aad, padded.as_slice(), &mut raw[DROP_ITEM_PREFIX_LEN..]);

    let mut out = Ciphertext::with_capacity(total_len);
    out.extend_from_slice(&raw);
    Ok(out)
}

/// Checks the public outer envelope of a sealed drop item (version, kind,
/// non-zero epoch, padded length) without decrypting it, returning a
/// [`Ciphertext`] safe for storage by a locked server.
pub fn check_sealed_drop_item(item: &[u8]) -> Result<(DropKind, u32, Ciphertext)> {
    if item.len() < MIN_DROP_ITEM_LEN || item.len() > MAX_DROP_ITEM_LEN {
        return Err(Error::Malformed("drop item length"));
    }
    if item[0] != DROP_VERSION {
        return Err(Error::UnsupportedVersion);
    }
    let kind = DropKind::from_u8(item[1])?;
    let epoch = u32::from_be_bytes(item[2..6].try_into().expect("4"));
    if epoch == 0 {
        return Err(Error::Malformed("drop item epoch is 0"));
    }
    let body_len = item.len() - DROP_ITEM_PREFIX_LEN - DROP_TAG_LEN;
    if body_len < DROP_BODY_STEP || !body_len.is_multiple_of(DROP_BODY_STEP) {
        return Err(Error::Malformed("drop body length"));
    }
    let mut ct = Ciphertext::with_capacity(item.len());
    ct.extend_from_slice(item);
    Ok((kind, epoch, ct))
}

/// Opens a drop item using `keys` (re-deriving the drop keypair for the item's
/// epoch, `FORMAT.md` 16.3).
pub fn open_drop(keys: &VaultKeys, item: &[u8]) -> Result<OpenedDrop> {
    if item.len() < MIN_DROP_ITEM_LEN || item.len() > MAX_DROP_ITEM_LEN {
        return Err(Error::Malformed("drop item length"));
    }
    if item[0] != DROP_VERSION {
        return Err(Error::UnsupportedVersion);
    }
    let kind = DropKind::from_u8(item[1])?;
    let epoch = u32::from_be_bytes(item[2..6].try_into().expect("4"));
    if epoch == 0 {
        return Err(Error::Malformed("drop item epoch is 0"));
    }
    let header6: [u8; 6] = item[..6].try_into().expect("6");
    let eph_pk_x: &[u8; X25519_PK_LEN] = item[6..6 + X25519_PK_LEN].try_into().expect("32");
    let ct_start = 6 + X25519_PK_LEN;
    let ct_ml: &[u8; ML_KEM_768_CT_LEN] = item[ct_start..ct_start + ML_KEM_768_CT_LEN]
        .try_into()
        .expect("1088");
    let nonce_start = ct_start + ML_KEM_768_CT_LEN;
    let nonce: &[u8; 24] = item[nonce_start..nonce_start + 24].try_into().expect("24");
    let sealed = &item[DROP_ITEM_PREFIX_LEN..];
    let body_len = sealed.len() - DROP_TAG_LEN;
    if body_len < DROP_BODY_STEP || !body_len.is_multiple_of(DROP_BODY_STEP) {
        return Err(Error::Malformed("drop body length"));
    }

    let kp = keys.drop_keypair(epoch)?;
    let seed_ml_arr: &[u8; 64] = kp.seed_ml.as_slice().try_into().expect("64");
    let k_item = pq::kem_decaps(
        keys.vault_id(),
        labels::DROP_ITEM,
        b"",
        &kp.sk_x,
        &kp.public.pk_x,
        seed_ml_arr,
        &kp.public.pk_ml,
        eph_pk_x,
        ct_ml,
    )?;

    let aad = drop_aad(keys.vault_id(), &header6);
    let aead = XAead::new(&k_item)?;
    let mut padded = SecretBuf::new(body_len)?;
    padded.resize(body_len)?;
    aead.open(nonce, &aad, sealed, padded.as_mut_slice())?;
    let payload = unpad_drop_body(padded.as_slice())?;
    Ok(OpenedDrop { kind, epoch, payload })
}

// ===========================================================================
// Device activity log entries (FORMAT.md 16.4)
// ===========================================================================

/// Lock reason values in [`LogEntry::detail`] when `event == LogEvent::Lock`.
pub mod lock_reason {
    /// Manual lock (`POST /api/lock`).
    pub const MANUAL: u64 = 1;
    /// Idle auto-lock timeout.
    pub const AUTO: u64 = 2;
    /// System sleep / suspend lock.
    pub const SLEEP: u64 = 3;
    /// Panic lock.
    pub const PANIC: u64 = 4;
}

/// Activity log event codes (FORMAT.md 16.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LogEvent {
    /// Vault unlocked with the password.
    UnlockPassword = 1,
    /// Vault unlocked with the 24-word recovery phrase.
    UnlockRecovery = 2,
    /// Vault unlocked with an enrolled post-quantum device key (`device_id` set).
    UnlockDevice = 3,
    /// Vault unlocked with password + WebAuthn PRF hardware 2FA.
    Unlock2fa = 4,
    /// One or more failed unlock attempts (`detail` = count).
    FailedUnlocks = 5,
    /// Vault locked (`detail` = [`lock_reason`] code).
    Lock = 6,
    /// Vault password changed.
    PasswordChanged = 7,
    /// Recovery phrase rotated.
    RecoveryRotated = 8,
    /// Post-quantum device enrolled (`device_id` set, `detail` = role).
    DeviceEnrolled = 9,
    /// Post-quantum device revoked (`device_id` set).
    DeviceRevoked = 10,
    /// Hardware 2FA enabled.
    Hw2faEnabled = 11,
    /// Hardware 2FA disabled.
    Hw2faDisabled = 12,
    /// Kerosene server started.
    ServerStarted = 13,
    /// Drop box hit its item or size cap (`detail` = dropped item count).
    DropOverflow = 14,
    /// Panic lock (`device_id` = the signing device, zeros for a live
    /// session or a local signal; `detail` = panic action, 0 for a session).
    Panic = 15,
    /// A device was blocked by a panic (`device_id` = the blocked device).
    DeviceBlocked = 16,
    /// A key holder kept a blocked device and lifted the block (`device_id` set).
    DeviceUnblocked = 17,
    /// A backup snapshot was taken (`detail` = state counter).
    BackupTaken = 18,
    /// A backup snapshot manifest was signed by a key holder (`detail` = state counter).
    BackupSigned = 19,
    /// A scheduled backup attempt failed (`detail` = 0).
    BackupFailed = 20,
    /// A locked drop upload item was rejected and deleted (`device_id` = claimed uploader or zeros, `detail` = [`drop_reject_reason`]).
    DropUploadRejected = 21,
    /// One or more locked drop upload items were verified and ingested (`device_id` = uploader, `detail` = count).
    DropUploadIngested = 22,
}

/// Reason codes in [`LogEntry::detail`] when `event == LogEvent::DropUploadRejected`.
pub mod drop_reject_reason {
    /// Item failed drop-box decryption, CBOR validation, or version/field rules.
    pub const MALFORMED: u64 = 1;
    /// Signer is not a current, non-revoked `role = 3` uploader in the verified roster.
    pub const UNKNOWN_OR_REVOKED: u64 = 2;
    /// Hybrid Ed25519 + ML-DSA-65 signature failed verification.
    pub const BAD_SIGNATURE: u64 = 3;
    /// Drop blob is missing, header does not match blob ID, or Padmé length does not match.
    pub const BAD_BLOB: u64 = 4;
}

impl LogEvent {
    /// Parses a wire event code.
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(LogEvent::UnlockPassword),
            2 => Ok(LogEvent::UnlockRecovery),
            3 => Ok(LogEvent::UnlockDevice),
            4 => Ok(LogEvent::Unlock2fa),
            5 => Ok(LogEvent::FailedUnlocks),
            6 => Ok(LogEvent::Lock),
            7 => Ok(LogEvent::PasswordChanged),
            8 => Ok(LogEvent::RecoveryRotated),
            9 => Ok(LogEvent::DeviceEnrolled),
            10 => Ok(LogEvent::DeviceRevoked),
            11 => Ok(LogEvent::Hw2faEnabled),
            12 => Ok(LogEvent::Hw2faDisabled),
            13 => Ok(LogEvent::ServerStarted),
            14 => Ok(LogEvent::DropOverflow),
            15 => Ok(LogEvent::Panic),
            16 => Ok(LogEvent::DeviceBlocked),
            17 => Ok(LogEvent::DeviceUnblocked),
            18 => Ok(LogEvent::BackupTaken),
            19 => Ok(LogEvent::BackupSigned),
            20 => Ok(LogEvent::BackupFailed),
            21 => Ok(LogEvent::DropUploadRejected),
            22 => Ok(LogEvent::DropUploadIngested),
            _ => Err(Error::Malformed("log entry event code")),
        }
    }
}

/// One fixed 33-byte activity log entry (`FORMAT.md` 16.4):
/// `time (8, big-endian i64 Unix ms) || event (1) || device_id (16, zeros if none) || detail (8, big-endian u64)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogEntry {
    /// Unix timestamp in milliseconds.
    pub time: i64,
    /// Event kind.
    pub event: LogEvent,
    /// Device ID (all zeros when not tied to a device).
    pub device_id: [u8; 16],
    /// Event-specific detail (e.g. failed attempt count, lock reason).
    pub detail: u64,
}

impl LogEntry {
    /// Encodes to 33 wire bytes.
    pub fn to_bytes(&self) -> [u8; LOG_ENTRY_LEN] {
        let mut out = [0u8; LOG_ENTRY_LEN];
        out[0..8].copy_from_slice(&self.time.to_be_bytes());
        out[8] = self.event as u8;
        out[9..25].copy_from_slice(&self.device_id);
        out[25..33].copy_from_slice(&self.detail.to_be_bytes());
        out
    }

    /// Decodes from 33 wire bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != LOG_ENTRY_LEN {
            return Err(Error::Malformed("log entry length"));
        }
        let time = i64::from_be_bytes(bytes[0..8].try_into().expect("8"));
        let event = LogEvent::from_u8(bytes[8])?;
        let device_id: [u8; 16] = bytes[9..25].try_into().expect("16");
        let detail = u64::from_be_bytes(bytes[25..33].try_into().expect("8"));
        Ok(LogEntry {
            time,
            event,
            device_id,
            detail,
        })
    }
}

/// Encodes `entries` (1..=100) as concatenated 33-byte records.
pub fn encode_log_entries(entries: &[LogEntry]) -> Result<Vec<u8>> {
    if entries.is_empty() || entries.len() > MAX_LOG_PAGE_ENTRIES {
        return Err(Error::Malformed("log entry count"));
    }
    let mut out = Vec::with_capacity(entries.len() * LOG_ENTRY_LEN);
    for e in entries {
        out.extend_from_slice(&e.to_bytes());
    }
    Ok(out)
}

/// Decodes concatenated 33-byte log entries (1..=100).
pub fn decode_log_entries(bytes: &[u8]) -> Result<Vec<LogEntry>> {
    if bytes.is_empty()
        || !bytes.len().is_multiple_of(LOG_ENTRY_LEN)
        || bytes.len() > MAX_LOG_PAGE_ENTRIES * LOG_ENTRY_LEN
    {
        return Err(Error::Malformed("log entries length"));
    }
    let mut out = Vec::with_capacity(bytes.len() / LOG_ENTRY_LEN);
    for chunk in bytes.as_chunks::<LOG_ENTRY_LEN>().0 {
        out.push(LogEntry::from_bytes(chunk)?);
    }
    Ok(out)
}

// ===========================================================================
// Locked background file uploads — kind 2 (FORMAT.md 16.5)
// ===========================================================================

/// Wire version of a kind-2 drop upload CBOR body (`FORMAT.md` 16.5).
pub const DROP_UPLOAD_VERSION: u64 = 1;
const MAX_UPLOAD_BODY: usize = 8192;
const MAX_UPLOAD_TEXT: usize = 255;
const MAX_UPLOAD_THUMBHASH: usize = 64;

/// A locked background photo/video upload carried inside a kind-2 drop item
/// (`FORMAT.md` 16.5).
///
/// Holds file keys and user metadata (filename, EXIF, optional GPS), so it
/// implements neither `Debug`, `Display`, nor `Clone`.
pub struct DropUpload {
    /// Uploader device ID (`role = 3` in the roster).
    pub device_id: DeviceId,
    /// Main padded STREAM blob ID in `drop/blobs/`.
    pub blob: BlobId,
    /// Random 32-byte file key of the main blob (locked, wiped on drop).
    pub file_key: FileKey,
    /// Optional padded WebP thumbnail `(blob_id, file_key, exact_plaintext_size)`.
    pub thumb: Option<(BlobId, FileKey, u64)>,
    /// NFC filename (1..=255 bytes, no `/` or NUL, not `.` or `..`).
    pub name: String,
    /// Exact plaintext size of the main file in bytes.
    pub size: u64,
    /// File modification time, Unix milliseconds.
    pub modified: i64,
    /// Photo or video (`FORMAT.md` 11.5 field 14).
    pub media: MediaKind,
    /// Optional capture time, Unix milliseconds.
    pub taken: Option<i64>,
    /// Optional pixel width.
    pub width: Option<u64>,
    /// Optional pixel height.
    pub height: Option<u64>,
    /// Optional video duration, milliseconds.
    pub duration: Option<u64>,
    /// Optional camera make/model (1..=255 bytes).
    pub camera: Option<String>,
    /// Optional GPS `(lat, lon)` in units of `10^-7` degree.
    pub position: Option<(i64, i64)>,
    /// Optional ThumbHash bytes (1..=64 bytes).
    pub thumbhash: Option<Vec<u8>>,
    /// Optional MIME type (1..=255 bytes).
    pub mime: Option<String>,
}

/// Why a kind-2 drop upload payload was rejected during verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropUploadReject {
    /// Claimed uploader device ID if the CBOR body parsed, else all zeros.
    pub device_id: [u8; 16],
    /// Reason code from [`drop_reject_reason`].
    pub reason: u64,
    /// Claimed drop blob IDs (main + optional thumb) if the CBOR body parsed,
    /// so the client can ask the server to clean up rejected drop blobs.
    pub blobs: Vec<BlobId>,
}

impl DropUpload {
    /// Validates every field rule of `FORMAT.md` 16.5.
    pub fn validate(&self) -> Result<()> {
        check_name(&self.name)?;
        if self.size > i64::MAX as u64 {
            return Err(Error::Malformed("drop upload: size out of range"));
        }
        if let Some((_, _, tsize)) = &self.thumb
            && *tsize > i64::MAX as u64
        {
            return Err(Error::Malformed("drop upload: thumb_size out of range"));
        }
        for v in [self.width, self.height, self.duration].into_iter().flatten() {
            if v > i64::MAX as u64 {
                return Err(Error::Malformed("drop upload: integer out of range"));
            }
        }
        if let Some(c) = &self.camera
            && (c.is_empty() || c.len() > MAX_UPLOAD_TEXT)
        {
            return Err(Error::Malformed("drop upload: camera length"));
        }
        if let Some(m) = &self.mime
            && (m.is_empty() || m.len() > MAX_UPLOAD_TEXT)
        {
            return Err(Error::Malformed("drop upload: mime length"));
        }
        if let Some(th) = &self.thumbhash
            && (th.is_empty() || th.len() > MAX_UPLOAD_THUMBHASH)
        {
            return Err(Error::Malformed("drop upload: thumbhash length"));
        }
        if let Some((lat, lon)) = self.position
            && !((-900_000_000..=900_000_000).contains(&lat)
                && (-1_800_000_000..=1_800_000_000).contains(&lon))
        {
            return Err(Error::Malformed("drop upload: position out of range"));
        }
        Ok(())
    }

    /// Encodes the deterministic CBOR body (without the trailing hybrid signature)
    /// into locked memory (`FORMAT.md` 16.5).
    pub fn encode_body(&self) -> Result<SecretBuf> {
        self.validate()?;
        let mut pairs: Vec<(u64, Value<'_>)> = Vec::with_capacity(20);
        pairs.push((0, Value::Uint(DROP_UPLOAD_VERSION)));
        pairs.push((1, Value::Bytes(self.device_id.as_bytes())));
        pairs.push((2, Value::Bytes(self.blob.as_bytes())));
        pairs.push((3, Value::Text(&self.name)));
        pairs.push((4, Value::Uint(self.size)));
        pairs.push((6, Value::Int(self.modified)));
        pairs.push((9, Value::Bytes(&self.file_key.0[..])));
        if let Some((tb, tk, tsize)) = &self.thumb {
            pairs.push((10, Value::Bytes(tb.as_bytes())));
            pairs.push((11, Value::Uint(*tsize)));
            pairs.push((12, Value::Bytes(&tk.0[..])));
        }
        pairs.push((14, Value::Uint(self.media as u64)));
        if let Some(t) = self.taken {
            pairs.push((15, Value::Int(t)));
        }
        if let Some(w) = self.width {
            pairs.push((16, Value::Uint(w)));
        }
        if let Some(h) = self.height {
            pairs.push((17, Value::Uint(h)));
        }
        if let Some(d) = self.duration {
            pairs.push((18, Value::Uint(d)));
        }
        if let Some(c) = &self.camera {
            pairs.push((19, Value::Text(c)));
        }
        if let Some((lat, lon)) = self.position {
            pairs.push((20, Value::Int(lat)));
            pairs.push((21, Value::Int(lon)));
        }
        if let Some(th) = &self.thumbhash {
            pairs.push((22, Value::Bytes(th)));
        }
        if let Some(m) = &self.mime {
            pairs.push((23, Value::Text(m)));
        }
        let mut w = Writer::with_capacity(MAX_UPLOAD_BODY)?;
        w.encode_pairs(&pairs)?;
        Ok(w.into_raw())
    }

    /// Strictly decodes a kind-2 CBOR body (without trailing signature or trailing bytes).
    pub fn decode_body(body: &[u8]) -> Result<Self> {
        if body.is_empty() || body.len() > MAX_UPLOAD_BODY {
            return Err(Error::Malformed("drop upload: body length"));
        }
        let mut r = Reader { b: body, pos: 0 };
        let (major, count) = r.head()?;
        if major != 5 || count == 0 || count > 64 {
            return Err(Error::Malformed(
                "drop upload: expected CBOR map of 1..=64 entries",
            ));
        }
        let mut version: Option<u64> = None;
        let mut device_id: Option<DeviceId> = None;
        let mut blob: Option<BlobId> = None;
        let mut name: Option<String> = None;
        let mut size: Option<u64> = None;
        let mut modified: Option<i64> = None;
        let mut file_key: Option<FileKey> = None;
        let mut thumb_id: Option<BlobId> = None;
        let mut thumb_size: Option<u64> = None;
        let mut thumb_key: Option<FileKey> = None;
        let mut media: Option<MediaKind> = None;
        let mut taken: Option<i64> = None;
        let mut width: Option<u64> = None;
        let mut height: Option<u64> = None;
        let mut duration: Option<u64> = None;
        let mut camera: Option<String> = None;
        let mut lat: Option<i64> = None;
        let mut lon: Option<i64> = None;
        let mut thumbhash: Option<Vec<u8>> = None;
        let mut mime: Option<String> = None;

        let mut last: Option<u64> = None;
        for _ in 0..count {
            let (km, k) = r.head()?;
            if km != 0 {
                return Err(Error::Malformed("drop upload: map key must be uint"));
            }
            if let Some(p) = last
                && k <= p
            {
                return Err(Error::Malformed("drop upload: keys not strictly ascending"));
            }
            last = Some(k);
            let v = r.value()?;
            match k {
                0 => version = Some(v.uint()?),
                1 => device_id = Some(DeviceId::from_bytes(v.bytes16()?)),
                2 => blob = Some(BlobId::from_bytes(v.bytes16()?)),
                3 => name = Some(v.text()?.to_owned()),
                4 => size = Some(v.uint()?),
                6 => modified = Some(v.int()?),
                9 => {
                    let mut fk = Key32::zeroed()?;
                    fk.copy_from_slice(&v.bytes32()?);
                    file_key = Some(FileKey(fk));
                }
                10 => thumb_id = Some(BlobId::from_bytes(v.bytes16()?)),
                11 => thumb_size = Some(v.uint()?),
                12 => {
                    let mut tk = Key32::zeroed()?;
                    tk.copy_from_slice(&v.bytes32()?);
                    thumb_key = Some(FileKey(tk));
                }
                14 => {
                    media = Some(match v.uint()? {
                        1 => MediaKind::Photo,
                        2 => MediaKind::Video,
                        _ => return Err(Error::Malformed("drop upload: unknown media kind")),
                    });
                }
                15 => taken = Some(v.int()?),
                16 => width = Some(v.uint()?),
                17 => height = Some(v.uint()?),
                18 => duration = Some(v.uint()?),
                19 => camera = Some(v.text()?.to_owned()),
                20 => lat = Some(v.int()?),
                21 => lon = Some(v.int()?),
                22 => thumbhash = Some(v.bytes()?.to_vec()),
                23 => mime = Some(v.text()?.to_owned()),
                _ => return Err(Error::Malformed("drop upload: unknown key")),
            }
        }
        if r.pos != body.len() {
            return Err(Error::Malformed("drop upload: trailing bytes after map"));
        }
        if version != Some(DROP_UPLOAD_VERSION) {
            return Err(Error::UnsupportedVersion);
        }
        let thumb = match (thumb_id, thumb_key, thumb_size) {
            (Some(b), Some(k), Some(s)) => Some((b, k, s)),
            (None, None, None) => None,
            _ => {
                return Err(Error::Malformed(
                    "drop upload: thumb, thumb_size and thumb_key go together",
                ));
            }
        };
        let position = match (lat, lon) {
            (Some(la), Some(lo)) => Some((la, lo)),
            (None, None) => None,
            _ => return Err(Error::Malformed("drop upload: lat and lon go together")),
        };
        let up = DropUpload {
            device_id: device_id.ok_or(Error::Malformed("drop upload: device_id missing"))?,
            blob: blob.ok_or(Error::Malformed("drop upload: blob missing"))?,
            file_key: file_key.ok_or(Error::Malformed("drop upload: file_key missing"))?,
            thumb,
            name: name.ok_or(Error::Malformed("drop upload: name missing"))?,
            size: size.ok_or(Error::Malformed("drop upload: size missing"))?,
            modified: modified.ok_or(Error::Malformed("drop upload: modified missing"))?,
            media: media.ok_or(Error::Malformed("drop upload: media missing"))?,
            taken,
            width,
            height,
            duration,
            camera,
            position,
            thumbhash,
            mime,
        };
        up.validate()?;
        Ok(up)
    }

    /// The blob IDs referenced by this upload (main blob, plus thumbnail if present).
    pub fn blob_ids(&self) -> Vec<BlobId> {
        let mut out = vec![self.blob];
        if let Some((tb, _, _)) = &self.thumb {
            out.push(*tb);
        }
        out
    }
}

/// Signs `upload` with `uploader`'s hybrid signing key (`kerosene/suite1/drop-upload`)
/// and seals the resulting kind-2 drop item under `drop_public` (`FORMAT.md` 16.5).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn seal_drop_upload<R: CryptoRng + ?Sized>(
    rng: &mut R,
    vault_id: &[u8; 16],
    drop_public: &DropPublicKey,
    uploader: &DeviceKeyPair,
    upload: &DropUpload,
) -> Result<Ciphertext> {
    if upload.device_id != uploader.device_id() {
        return Err(Error::Malformed(
            "drop upload: device_id does not match signing key",
        ));
    }
    let payload = encode_signed_drop_upload(vault_id, uploader, upload)?;
    seal_drop(
        rng,
        vault_id,
        drop_public,
        DropKind::FileUpload,
        payload.as_slice(),
    )
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn encode_signed_drop_upload(
    vault_id: &[u8; 16],
    uploader: &DeviceKeyPair,
    upload: &DropUpload,
) -> Result<SecretBuf> {
    let body = upload.encode_body()?;
    let sig = uploader.sign_drop_upload(vault_id, body.as_slice())?;
    let sig_bytes = sig.to_bytes();
    let mut payload = SecretBuf::new(body.len() + sig_bytes.len())?;
    payload.extend_from_slice(body.as_slice())?;
    payload.extend_from_slice(&sig_bytes)?;
    Ok(payload)
}

/// Splits a decrypted kind-2 payload into `(DropUpload, body_without_sig, HybridSignature)`
/// without verifying the signature yet.
pub fn parse_drop_upload_payload(payload: &[u8]) -> Result<(DropUpload, &[u8], HybridSignature)> {
    if payload.len() <= HYBRID_SIG_LEN {
        return Err(Error::Malformed("drop upload: payload shorter than signature"));
    }
    let split = payload.len() - HYBRID_SIG_LEN;
    let body = &payload[..split];
    let sig = HybridSignature::from_bytes(&payload[split..])?;
    let upload = DropUpload::decode_body(body)?;
    Ok((upload, body, sig))
}

/// Parses and verifies a decrypted kind-2 payload against the vault's verified
/// device roster (`FORMAT.md` 16.5). Available on Linux, Android, and `wasm32`.
///
/// Requires that `upload.device_id` is currently enrolled in `roster` with
/// `role == DeviceRole::Uploader` and `can_unlock == false`, and that both
/// Ed25519 and ML-DSA-65 signature halves pass.
pub fn verify_drop_upload_payload(
    vault_id: &[u8; 16],
    roster: Option<&DeviceRoster>,
    payload: &[u8],
) -> core::result::Result<DropUpload, DropUploadReject> {
    let (upload, body, sig) = parse_drop_upload_payload(payload).map_err(|_| DropUploadReject {
        device_id: [0; 16],
        reason: drop_reject_reason::MALFORMED,
        blobs: Vec::new(),
    })?;
    let claimed_id = *upload.device_id.as_bytes();
    let blobs = upload.blob_ids();
    let Some(entry) = roster.and_then(|r| r.get(&upload.device_id)) else {
        return Err(DropUploadReject {
            device_id: claimed_id,
            reason: drop_reject_reason::UNKNOWN_OR_REVOKED,
            blobs,
        });
    };
    if entry.role != DeviceRole::Uploader || entry.can_unlock {
        return Err(DropUploadReject {
            device_id: claimed_id,
            reason: drop_reject_reason::UNKNOWN_OR_REVOKED,
            blobs,
        });
    }
    if entry.public.verify_drop_upload(vault_id, body, &sig).is_err() {
        return Err(DropUploadReject {
            device_id: claimed_id,
            reason: drop_reject_reason::BAD_SIGNATURE,
            blobs,
        });
    }
    Ok(upload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    fn test_keys(seed: u8) -> VaultKeys {
        let mut m = Key32::zeroed().unwrap();
        m.fill(seed);
        VaultKeys::derive([seed; 16], m).unwrap()
    }

    #[test]
    fn drop_keypair_seal_open_and_tamper() {
        let k = test_keys(0x42);
        let mut rng = ChaCha20Rng::seed_from_u64(99);
        let dk = k.drop_public_key(1).unwrap();
        assert_eq!(DropPublicKey::from_bytes(&dk.to_bytes()).unwrap(), dk);
        // Different epoch gives a different keypair.
        let dk2 = k.drop_public_key(2).unwrap();
        assert!(!dk.ct_eq(&dk2));

        let entry = LogEntry {
            time: 1_764_300_000_000,
            event: LogEvent::FailedUnlocks,
            device_id: [0; 16],
            detail: 3,
        };
        let payload = encode_log_entries(&[entry]).unwrap();
        let sealed = seal_drop(&mut rng, k.vault_id(), &dk, DropKind::ServerEvent, &payload).unwrap();
        assert_eq!(sealed.len(), MIN_DROP_ITEM_LEN);

        let opened = open_drop(&k, sealed.as_bytes()).unwrap();
        assert_eq!(opened.kind, DropKind::ServerEvent);
        assert_eq!(opened.epoch, 1);
        assert_eq!(
            decode_log_entries(opened.payload.as_slice()).unwrap(),
            vec![entry]
        );

        // Wrong vault fails.
        assert!(open_drop(&test_keys(0x43), sealed.as_bytes()).is_err());

        // Flipping any byte in header, eph_pk_x, ct_ml, nonce, or ciphertext fails.
        for pos in [0, 1, 5, 10, 100, 1130, 1160, sealed.len() - 1] {
            let mut bad = sealed.as_bytes().to_vec();
            bad[pos] ^= 0x01;
            assert!(open_drop(&k, &bad).is_err(), "bit flip at {pos} must fail");
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn drop_upload_roundtrip_and_rejection_cases() {
        use crate::device::{DeviceRosterEntry, verify_drop_auth_raw};

        let k = test_keys(0x55);
        let mut rng = ChaCha20Rng::seed_from_u64(12345);
        let dk = k.drop_public_key(1).unwrap();
        let uploader = DeviceKeyPair::generate(&mut rng).unwrap();
        let client_dev = DeviceKeyPair::generate(&mut rng).unwrap();

        // Role 3 with can_unlock = true must be rejected by roster validation.
        let mut bad_roster = DeviceRoster::new(1).unwrap();
        bad_roster
            .upsert(DeviceRosterEntry {
                public: uploader.public().clone(),
                role: DeviceRole::Uploader,
                can_unlock: true,
                created: 1_764_300_000_000,
                name: "Test Phone uploader".into(),
            })
            .unwrap();
        assert!(bad_roster.encode().is_err());

        // Valid roster with one uploader (role 3, can_unlock = false) and one client (role 1).
        let mut roster = DeviceRoster::new(1).unwrap();
        roster
            .upsert(DeviceRosterEntry {
                public: uploader.public().clone(),
                role: DeviceRole::Uploader,
                can_unlock: false,
                created: 1_764_300_000_000,
                name: "Test Phone uploader".into(),
            })
            .unwrap();
        roster
            .upsert(DeviceRosterEntry {
                public: client_dev.public().clone(),
                role: DeviceRole::Client,
                can_unlock: true,
                created: 1_764_300_000_000,
                name: "Test Phone".into(),
            })
            .unwrap();
        let encoded_roster = roster.encode().unwrap();
        let decoded_roster = DeviceRoster::decode(encoded_roster.as_slice()).unwrap();
        assert_eq!(decoded_roster.entries.len(), 2);

        // drop-auth challenge sign & verify (and domain separation from unlock challenge).
        let challenge = [0xABu8; 32];
        let auth_sig = uploader.sign_drop_auth(k.vault_id(), &challenge).unwrap();
        verify_drop_auth_raw(
            &uploader.public().pk_ed,
            &uploader.public().pk_mldsa,
            k.vault_id(),
            &uploader.device_id(),
            &challenge,
            &auth_sig,
        )
        .unwrap();
        assert!(
            uploader
                .public()
                .verify_unlock_challenge(k.vault_id(), &challenge, &auth_sig)
                .is_err(),
            "drop-auth signature must not verify as unlock challenge"
        );

        let fk = FileKey::generate(&mut rng).unwrap();
        let tk = FileKey::generate(&mut rng).unwrap();
        let up = DropUpload {
            device_id: uploader.device_id(),
            blob: BlobId::from_bytes([0x11; 16]),
            file_key: fk,
            thumb: Some((BlobId::from_bytes([0x22; 16]), tk, 4096)),
            name: "IMG_20261202_220000.jpg".into(),
            size: 3_456_789,
            modified: 1_764_300_500_000,
            media: MediaKind::Photo,
            taken: Some(1_764_300_400_000),
            width: Some(4000),
            height: Some(3000),
            duration: None,
            camera: Some("Test Phone".into()),
            position: Some((410_082_000, 289_784_000)),
            thumbhash: Some(vec![1, 2, 3, 4, 5]),
            mime: Some("image/jpeg".into()),
        };

        let sealed = seal_drop_upload(&mut rng, k.vault_id(), &dk, &uploader, &up).unwrap();
        let opened = open_drop(&k, sealed.as_bytes()).unwrap();
        assert_eq!(opened.kind, DropKind::FileUpload);

        // Native verify passes.
        let verified = verify_drop_upload_payload(k.vault_id(), Some(&roster), opened.payload.as_slice())
            .expect("valid upload verifies");
        assert_eq!(verified.name, "IMG_20261202_220000.jpg");
        assert_eq!(verified.size, 3_456_789);
        assert_eq!(verified.blob, BlobId::from_bytes([0x11; 16]));
        assert_eq!(verified.thumb.as_ref().unwrap().0, BlobId::from_bytes([0x22; 16]));
        assert_eq!(verified.thumb.as_ref().unwrap().2, 4096);
        assert_eq!(verified.position, Some((410_082_000, 289_784_000)));

        // Cross-check wasm verifier (mldsa-native + ed25519-dalek) on the same signature.
        #[cfg(kerosene_pq_c_host)]
        {
            let (_, body_slice, sig) = parse_drop_upload_payload(opened.payload.as_slice()).unwrap();
            let msg = crate::device::drop_upload_message(k.vault_id(), &uploader.device_id(), body_slice);
            crate::pq_wasm::hybrid_verify(&uploader.public().pk_ed, &uploader.public().pk_mldsa, &msg, &sig)
                .expect("wasm verifier matches native signature");
        }

        // Half-broken signatures (Ed25519 flipped or ML-DSA-65 flipped) must fail with BAD_SIGNATURE.
        for flip_from_end in [HYBRID_SIG_LEN - 1, 1] {
            let mut tampered = opened.payload.as_slice().to_vec();
            let idx = tampered.len() - flip_from_end;
            tampered[idx] ^= 0x01;
            let err = verify_drop_upload_payload(k.vault_id(), Some(&roster), &tampered)
                .err()
                .expect("half-broken signature must fail");
            assert_eq!(err.reason, drop_reject_reason::BAD_SIGNATURE);
            assert_eq!(err.blobs.len(), 2);
        }

        // Revoked uploader fails with UNKNOWN_OR_REVOKED.
        let mut revoked = roster.clone();
        revoked.remove(&uploader.device_id());
        let err = verify_drop_upload_payload(k.vault_id(), Some(&revoked), opened.payload.as_slice())
            .err()
            .expect("revoked uploader must fail");
        assert_eq!(err.reason, drop_reject_reason::UNKNOWN_OR_REVOKED);

        // Role 1 (client) signing a drop upload must also be rejected as UNKNOWN_OR_REVOKED.
        let client_up = DropUpload {
            device_id: client_dev.device_id(),
            blob: BlobId::from_bytes([0x33; 16]),
            file_key: FileKey::generate(&mut rng).unwrap(),
            thumb: None,
            name: "a.jpg".into(),
            size: 100,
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
        let sealed_client = seal_drop_upload(&mut rng, k.vault_id(), &dk, &client_dev, &client_up).unwrap();
        let opened_client = open_drop(&k, sealed_client.as_bytes()).unwrap();
        let err = verify_drop_upload_payload(k.vault_id(), Some(&roster), opened_client.payload.as_slice())
            .err()
            .expect("non-uploader role must fail");
        assert_eq!(err.reason, drop_reject_reason::UNKNOWN_OR_REVOKED);
    }
}
