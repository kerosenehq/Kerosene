//! Post-quantum device identities, encrypted `device.key` files, sealed
//! device rosters and hybrid signatures (FORMAT.md section 13).
//!
//! Public types, roster serialization and header inspection compile on both
//! Linux and `wasm32`. Native PQ cryptographic operations (`DeviceKeyPair`,
//! signing, verifying, keyfile open/seal) are Linux-only, backed by AWS-LC
//! (`pq.rs`).

use core::fmt;

use rand_core::CryptoRng;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

use crate::e2ee::SEAL_OVERHEAD;
use crate::keys::VaultKeys;
use crate::secret::SecretBuf;
use crate::suite::{SuiteId, labels};
use crate::{Ciphertext, Error, Result};

#[cfg(any(target_os = "linux", target_os = "android"))]
use subtle::ConstantTimeEq;

#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::aead::XAead;
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::kdf::{KdfParams, Password, argon2id};
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::keys::hkdf32;
use crate::pq;

/// X25519 public key length (bytes).
pub const X25519_PK_LEN: usize = 32;
/// ML-KEM-768 encapsulation key length (bytes).
pub const ML_KEM_768_PK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext length (bytes).
pub const ML_KEM_768_CT_LEN: usize = 1088;
/// Ed25519 public key length (bytes).
pub const ED25519_PK_LEN: usize = 32;
/// Ed25519 signature length (bytes).
pub const ED25519_SIG_LEN: usize = 64;
/// ML-DSA-65 public key length (bytes).
pub const ML_DSA_65_PK_LEN: usize = 1952;
/// ML-DSA-65 signature length (bytes).
pub const ML_DSA_65_SIG_LEN: usize = 3309;

/// Length of an encoded [`DevicePublicKey`]: suite (2) + device_id (16) +
/// pk_x (32) + pk_ml (1184) + pk_ed (32) + pk_mldsa (1952).
pub const DEVICE_PUBLIC_LEN: usize =
    2 + 16 + X25519_PK_LEN + ML_KEM_768_PK_LEN + ED25519_PK_LEN + ML_DSA_65_PK_LEN;

/// Length of a [`HybridSignature`]: Ed25519 (64) + ML-DSA-65 (3309).
pub const HYBRID_SIG_LEN: usize = ED25519_SIG_LEN + ML_DSA_65_SIG_LEN;

/// Length of the concatenated canonical device private seeds:
/// sk_x (32) + seed_ml (64) + seed_ed (32) + seed_mldsa (32).
pub const DEVICE_SEEDS_LEN: usize = 32 + 64 + 32 + 32;

#[cfg(any(target_os = "linux", target_os = "android"))]
const KEYFILE_MAGIC: &[u8; 4] = b"KRSD";
#[cfg(any(target_os = "linux", target_os = "android"))]
const KEYFILE_VERSION: u8 = 1;
const KEYFILE_PREFIX_LEN: usize = 4 + 1 + DEVICE_PUBLIC_LEN + 12 + 16; // 3251
const KEYFILE_NONCE_LEN: usize = 24;
const KEYFILE_TAG_LEN: usize = 16;
/// Fixed encoded length of an encrypted `device.key` file (FORMAT.md 13.3).
pub const DEVICE_KEYFILE_LEN: usize =
    KEYFILE_PREFIX_LEN + KEYFILE_NONCE_LEN + DEVICE_SEEDS_LEN + KEYFILE_TAG_LEN; // 3451

const ROSTER_VERSION_BYTE: u8 = 1;
const ROSTER_STEP: usize = 256;
/// Maximum padded body length of a sealed device roster (FORMAT.md 13.5).
pub const MAX_ROSTER_BODY: usize = 65_536;
const MAX_ROSTER_ENTRIES: usize = 16;
const MAX_DEVICE_NAME: usize = 64;
const FLAG_CAN_UNLOCK: u8 = 0x01;

/// A random 128-bit device identifier. Not secret: safe to log.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceId([u8; 16]);

impl DeviceId {
    /// Generates a new random device ID.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut id = [0u8; 16];
        rng.fill_bytes(&mut id);
        DeviceId(id)
    }

    /// Wraps raw bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        DeviceId(bytes)
    }

    /// Parses the 32-character lowercase hex form.
    pub fn from_hex(hex: &str) -> Result<Self> {
        let bytes = hex.as_bytes();
        if bytes.len() != 32 {
            return Err(Error::Malformed("device id length"));
        }
        let nibble = |c: u8| match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            _ => Err(Error::Malformed("device id is not lowercase hex")),
        };
        let mut id = [0u8; 16];
        for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
            id[i] = nibble(pair[0])? << 4 | nibble(pair[1])?;
        }
        Ok(DeviceId(id))
    }

    /// Raw bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId({self})")
    }
}

/// The role of an enrolled device (FORMAT.md 13.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceRole {
    /// An interactive or automated vault client (laptop, phone, `kerosene media`).
    Client = 1,
    /// A peer participating in vault sync.
    Sync = 2,
    /// A locked background uploader (can add drop uploads, never unlock/read/list/delete; FORMAT.md 16.5).
    Uploader = 3,
}

impl DeviceRole {
    /// Parses a wire device role byte (FORMAT.md 13.5).
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(DeviceRole::Client),
            2 => Ok(DeviceRole::Sync),
            3 => Ok(DeviceRole::Uploader),
            _ => Err(Error::Malformed("device role")),
        }
    }
}

/// The public keys of one enrolled device (FORMAT.md 13.2).
#[derive(Clone, PartialEq, Eq)]
pub struct DevicePublicKey {
    /// Random 16-byte device identifier.
    pub device_id: DeviceId,
    /// X25519 public key (32 bytes).
    pub pk_x: [u8; X25519_PK_LEN],
    /// ML-KEM-768 encapsulation key (1184 bytes).
    pub pk_ml: Box<[u8; ML_KEM_768_PK_LEN]>,
    /// Ed25519 public key (32 bytes).
    pub pk_ed: [u8; ED25519_PK_LEN],
    /// ML-DSA-65 public key (1952 bytes).
    pub pk_mldsa: Box<[u8; ML_DSA_65_PK_LEN]>,
}

impl fmt::Debug for DevicePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DevicePublicKey({}, fp={})",
            self.device_id,
            self.fingerprint_short()
        )
    }
}

impl DevicePublicKey {
    /// Encodes the 3,218-byte wire public key bundle (FORMAT.md 13.2).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(DEVICE_PUBLIC_LEN);
        out.extend_from_slice(&SuiteId::SUITE_1.to_be_bytes());
        out.extend_from_slice(self.device_id.as_bytes());
        out.extend_from_slice(&self.pk_x);
        out.extend_from_slice(&self.pk_ml[..]);
        out.extend_from_slice(&self.pk_ed);
        out.extend_from_slice(&self.pk_mldsa[..]);
        out
    }

    /// Parses a 3,218-byte wire public key bundle.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != DEVICE_PUBLIC_LEN {
            return Err(Error::Malformed("device public key length"));
        }
        SuiteId::from_u16(u16::from_be_bytes([bytes[0], bytes[1]]))?;
        let device_id = DeviceId::from_bytes(bytes[2..18].try_into().expect("16"));
        let pk_x: [u8; X25519_PK_LEN] = bytes[18..50].try_into().expect("32");
        let pk_ml: Box<[u8; ML_KEM_768_PK_LEN]> =
            Box::new(bytes[50..50 + ML_KEM_768_PK_LEN].try_into().expect("1184"));
        let ed_off = 50 + ML_KEM_768_PK_LEN;
        let pk_ed: [u8; ED25519_PK_LEN] = bytes[ed_off..ed_off + ED25519_PK_LEN].try_into().expect("32");
        let mldsa_off = ed_off + ED25519_PK_LEN;
        let pk_mldsa: Box<[u8; ML_DSA_65_PK_LEN]> = Box::new(
            bytes[mldsa_off..mldsa_off + ML_DSA_65_PK_LEN]
                .try_into()
                .expect("1952"),
        );
        Ok(DevicePublicKey {
            device_id,
            pk_x,
            pk_ml,
            pk_ed,
            pk_mldsa,
        })
    }

    /// The 32-byte device fingerprint (FORMAT.md 13.2).
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(labels::DEVICE_FP);
        h.update(self.device_id.as_bytes());
        h.update(self.pk_x);
        h.update(&self.pk_ml[..]);
        h.update(self.pk_ed);
        h.update(&self.pk_mldsa[..]);
        h.finalize().into()
    }

    /// First 16 bytes of the fingerprint formatted as eight 4-hex-char groups
    /// for out-of-band confirmation during enrollment.
    pub fn fingerprint_short(&self) -> String {
        let fp = self.fingerprint();
        let mut out = String::with_capacity(39);
        for (i, pair) in fp[..16].as_chunks::<2>().0.iter().enumerate() {
            if i > 0 {
                out.push('-');
            }
            use core::fmt::Write;
            let _ = write!(out, "{:02X}{:02X}", pair[0], pair[1]);
        }
        out
    }

    /// Verifies a hybrid unlock challenge signature (FORMAT.md 13.6).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn verify_unlock_challenge(
        &self,
        vault_id: &[u8; 16],
        challenge: &[u8; 32],
        sig: &HybridSignature,
    ) -> Result<()> {
        verify_unlock_challenge_raw(
            &self.pk_ed,
            &self.pk_mldsa,
            vault_id,
            &self.device_id,
            challenge,
            sig,
        )
    }

    /// Verifies a hybrid sync manifest signature (FORMAT.md 13.6).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn verify_sync_manifest(
        &self,
        vault_id: &[u8; 16],
        body: &[u8],
        sig: &HybridSignature,
    ) -> Result<()> {
        let msg = sync_manifest_message(vault_id, &self.device_id, body);
        pq::hybrid_verify(&self.pk_ed, &self.pk_mldsa, &msg, sig)
    }

    /// Verifies a hybrid kind-2 drop upload signature (FORMAT.md 13.6 & 16.5).
    /// Available on Linux, Android, and `wasm32`.
    pub fn verify_drop_upload(
        &self,
        vault_id: &[u8; 16],
        body_without_sig: &[u8],
        sig: &HybridSignature,
    ) -> Result<()> {
        verify_drop_upload_raw(
            &self.pk_ed,
            &self.pk_mldsa,
            vault_id,
            &self.device_id,
            body_without_sig,
            sig,
        )
    }
}

/// Verifies a hybrid drop-session challenge signature given only the signing
/// public keys (used by the locked server's `POST /api/drop/session`; FORMAT.md 13.6 & 16.5).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn verify_drop_auth_raw(
    pk_ed: &[u8; ED25519_PK_LEN],
    pk_mldsa: &[u8; ML_DSA_65_PK_LEN],
    vault_id: &[u8; 16],
    device_id: &DeviceId,
    challenge: &[u8; 32],
    sig: &HybridSignature,
) -> Result<()> {
    let msg = drop_auth_message(vault_id, device_id, challenge);
    pq::hybrid_verify(pk_ed, pk_mldsa, &msg, sig)
}

/// Verifies a hybrid kind-2 drop upload signature given only the signing public
/// keys (FORMAT.md 13.6 & 16.5). Available on Linux, Android, and `wasm32`.
pub fn verify_drop_upload_raw(
    pk_ed: &[u8; ED25519_PK_LEN],
    pk_mldsa: &[u8; ML_DSA_65_PK_LEN],
    vault_id: &[u8; 16],
    device_id: &DeviceId,
    body_without_sig: &[u8],
    sig: &HybridSignature,
) -> Result<()> {
    let msg = drop_upload_message(vault_id, device_id, body_without_sig);
    pq::hybrid_verify(pk_ed, pk_mldsa, &msg, sig)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn drop_auth_message(vault_id: &[u8; 16], device_id: &DeviceId, challenge: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(labels::DROP_AUTH.len() + 16 + 16 + 32);
    msg.extend_from_slice(labels::DROP_AUTH);
    msg.extend_from_slice(vault_id);
    msg.extend_from_slice(device_id.as_bytes());
    msg.extend_from_slice(challenge);
    msg
}

/// Builds the domain-separated message signed for a kind-2 drop upload body:
/// `"kerosene/suite1/drop-upload" || 0x00 || vault_id (16) || device_id (16) || SHA-256(body)`.
pub fn drop_upload_message(vault_id: &[u8; 16], device_id: &DeviceId, body_without_sig: &[u8]) -> Vec<u8> {
    let body_hash: [u8; 32] = Sha256::digest(body_without_sig).into();
    let mut msg = Vec::with_capacity(labels::DROP_UPLOAD.len() + 16 + 16 + 32);
    msg.extend_from_slice(labels::DROP_UPLOAD);
    msg.extend_from_slice(vault_id);
    msg.extend_from_slice(device_id.as_bytes());
    msg.extend_from_slice(&body_hash);
    msg
}

/// Verifies a hybrid unlock challenge signature given only the signing public
/// keys (used by the server's clear device-auth table; FORMAT.md 13.6).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn verify_unlock_challenge_raw(
    pk_ed: &[u8; ED25519_PK_LEN],
    pk_mldsa: &[u8; ML_DSA_65_PK_LEN],
    vault_id: &[u8; 16],
    device_id: &DeviceId,
    challenge: &[u8; 32],
    sig: &HybridSignature,
) -> Result<()> {
    let msg = device_auth_message(vault_id, device_id, challenge);
    pq::hybrid_verify(pk_ed, pk_mldsa, &msg, sig)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn device_auth_message(vault_id: &[u8; 16], device_id: &DeviceId, challenge: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(labels::DEVICE_AUTH.len() + 16 + 16 + 32);
    msg.extend_from_slice(labels::DEVICE_AUTH);
    msg.extend_from_slice(vault_id);
    msg.extend_from_slice(device_id.as_bytes());
    msg.extend_from_slice(challenge);
    msg
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn sync_manifest_message(vault_id: &[u8; 16], device_id: &DeviceId, body: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(labels::SYNC_MANIFEST.len() + 16 + 16 + body.len());
    msg.extend_from_slice(labels::SYNC_MANIFEST);
    msg.extend_from_slice(vault_id);
    msg.extend_from_slice(device_id.as_bytes());
    msg.extend_from_slice(body);
    msg
}

/// What a signed panic request asks a server to do (FORMAT.md 13.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PanicAction {
    /// Lock the server at once.
    Lock = 1,
    /// Lock, and refuse `target`'s unlock and panic attempts until a key
    /// holder revokes or keeps it.
    LockAndBlock = 2,
}

impl PanicAction {
    /// Parses a wire action byte.
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(PanicAction::Lock),
            2 => Ok(PanicAction::LockAndBlock),
            _ => Err(Error::Malformed("panic action")),
        }
    }
}

/// Checks the action/target pairing: `Lock` takes an all-zero target,
/// `LockAndBlock` a non-zero one other than the signer.
pub fn check_panic_target(device_id: &DeviceId, action: PanicAction, target: &DeviceId) -> Result<()> {
    let zero = target.as_bytes() == &[0u8; 16];
    match action {
        PanicAction::Lock if !zero => Err(Error::Malformed("panic lock with a target")),
        PanicAction::LockAndBlock if zero => Err(Error::Malformed("panic block without a target")),
        PanicAction::LockAndBlock if target == device_id => {
            Err(Error::Malformed("panic block of the signing device"))
        }
        _ => Ok(()),
    }
}

/// The signed panic message (FORMAT.md 13.6):
/// `"kerosene/suite1/panic" || 0x00 || vault_id || device_id || challenge || action || target`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn panic_message(
    vault_id: &[u8; 16],
    device_id: &DeviceId,
    challenge: &[u8; 32],
    action: PanicAction,
    target: &DeviceId,
) -> Result<Vec<u8>> {
    check_panic_target(device_id, action, target)?;
    let mut msg = Vec::with_capacity(labels::PANIC.len() + 16 + 16 + 32 + 1 + 16);
    msg.extend_from_slice(labels::PANIC);
    msg.extend_from_slice(vault_id);
    msg.extend_from_slice(device_id.as_bytes());
    msg.extend_from_slice(challenge);
    msg.push(action as u8);
    msg.extend_from_slice(target.as_bytes());
    Ok(msg)
}

/// Verifies a hybrid panic signature given only the signing public keys
/// (the server's clear device-auth table; FORMAT.md 13.6).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(clippy::too_many_arguments)]
pub fn verify_panic_raw(
    pk_ed: &[u8; ED25519_PK_LEN],
    pk_mldsa: &[u8; ML_DSA_65_PK_LEN],
    vault_id: &[u8; 16],
    device_id: &DeviceId,
    challenge: &[u8; 32],
    action: PanicAction,
    target: &DeviceId,
    sig: &HybridSignature,
) -> Result<()> {
    let msg = panic_message(vault_id, device_id, challenge, action, target)?;
    pq::hybrid_verify(pk_ed, pk_mldsa, &msg, sig)
}

/// A hybrid Ed25519 + ML-DSA-65 signature: 3,373 bytes (FORMAT.md 13.6).
#[derive(Clone, PartialEq, Eq)]
pub struct HybridSignature {
    ed25519: [u8; ED25519_SIG_LEN],
    ml_dsa_65: Box<[u8; ML_DSA_65_SIG_LEN]>,
}

impl fmt::Debug for HybridSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HybridSignature(..)")
    }
}

impl HybridSignature {
    /// Builds a hybrid signature from its Ed25519 and ML-DSA-65 components.
    pub fn from_parts(ed25519: [u8; ED25519_SIG_LEN], ml_dsa_65: [u8; ML_DSA_65_SIG_LEN]) -> Self {
        HybridSignature {
            ed25519,
            ml_dsa_65: Box::new(ml_dsa_65),
        }
    }

    /// Parses the 3,373-byte wire form (`ed25519 || ml_dsa_65`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != HYBRID_SIG_LEN {
            return Err(Error::Malformed("hybrid signature length"));
        }
        let ed25519: [u8; ED25519_SIG_LEN] = bytes[..ED25519_SIG_LEN].try_into().expect("64");
        let ml_dsa_65: [u8; ML_DSA_65_SIG_LEN] = bytes[ED25519_SIG_LEN..].try_into().expect("3309");
        Ok(Self::from_parts(ed25519, ml_dsa_65))
    }

    /// Encodes the 3,373-byte wire form.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_SIG_LEN);
        out.extend_from_slice(&self.ed25519);
        out.extend_from_slice(&self.ml_dsa_65[..]);
        out
    }

    /// The 64-byte Ed25519 signature.
    pub fn ed25519(&self) -> &[u8; ED25519_SIG_LEN] {
        &self.ed25519
    }

    /// The 3,309-byte ML-DSA-65 signature.
    pub fn ml_dsa_65(&self) -> &[u8; ML_DSA_65_SIG_LEN] {
        &self.ml_dsa_65
    }
}

// --- DeviceKeyPair and encrypted device.key (Linux native) -----------------

/// A device's private and public PQ keys (FORMAT.md 13.2–13.3).
///
/// The 160-byte canonical seeds live in locked, wipe-on-drop memory.
/// Implements neither `Debug`, `Display` nor `Clone`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct DeviceKeyPair {
    public: DevicePublicKey,
    /// `sk_x (32) || seed_ml (64) || seed_ed (32) || seed_mldsa (32)`.
    seeds: SecretBuf,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl DeviceKeyPair {
    /// Generates a new random device identity and hybrid PQ keypair.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Result<Self> {
        let device_id = DeviceId::generate(rng);
        let mut seeds = SecretBuf::new(DEVICE_SEEDS_LEN)?;
        seeds.resize(DEVICE_SEEDS_LEN)?;
        rng.fill_bytes(seeds.as_mut_slice());
        Self::from_seeds(device_id, seeds)
    }

    /// Constructs a device keypair from its 160-byte canonical seeds.
    pub fn from_seeds(device_id: DeviceId, seeds: SecretBuf) -> Result<Self> {
        if seeds.len() != DEVICE_SEEDS_LEN {
            return Err(Error::Malformed("device seeds length"));
        }
        let s = seeds.as_slice();
        let sk_x: &[u8; 32] = s[0..32].try_into().expect("32");
        let seed_ml: &[u8; 64] = s[32..96].try_into().expect("64");
        let seed_ed: &[u8; 32] = s[96..128].try_into().expect("32");
        let seed_mldsa: &[u8; 32] = s[128..160].try_into().expect("32");

        let pk_x = pq::x25519_public_from_private(sk_x);
        let pk_ml = Box::new(pq::mlkem768_public_from_seed(seed_ml)?);
        let pk_ed = pq::ed25519_public_from_seed(seed_ed)?;
        let pk_mldsa = Box::new(pq::mldsa65_public_from_seed(seed_mldsa)?);

        Ok(DeviceKeyPair {
            public: DevicePublicKey {
                device_id,
                pk_x,
                pk_ml,
                pk_ed,
                pk_mldsa,
            },
            seeds,
        })
    }

    /// This device's public key bundle.
    pub fn public(&self) -> &DevicePublicKey {
        &self.public
    }

    /// This device's ID.
    pub fn device_id(&self) -> DeviceId {
        self.public.device_id
    }

    pub(crate) fn sk_x(&self) -> &[u8; 32] {
        self.seeds.as_slice()[0..32].try_into().expect("32")
    }

    pub(crate) fn seed_ml(&self) -> &[u8; 64] {
        self.seeds.as_slice()[32..96].try_into().expect("64")
    }

    fn seed_ed(&self) -> &[u8; 32] {
        self.seeds.as_slice()[96..128].try_into().expect("32")
    }

    fn seed_mldsa(&self) -> &[u8; 32] {
        self.seeds.as_slice()[128..160].try_into().expect("32")
    }

    /// Signs a server unlock challenge with both Ed25519 and ML-DSA-65
    /// (FORMAT.md 13.6).
    pub fn sign_unlock_challenge(
        &self,
        vault_id: &[u8; 16],
        challenge: &[u8; 32],
    ) -> Result<HybridSignature> {
        let msg = device_auth_message(vault_id, &self.public.device_id, challenge);
        pq::hybrid_sign(self.seed_ed(), self.seed_mldsa(), &msg)
    }

    /// Signs a panic request with both Ed25519 and ML-DSA-65 (FORMAT.md 13.6).
    pub fn sign_panic(
        &self,
        vault_id: &[u8; 16],
        challenge: &[u8; 32],
        action: PanicAction,
        target: &DeviceId,
    ) -> Result<HybridSignature> {
        let msg = panic_message(vault_id, &self.public.device_id, challenge, action, target)?;
        pq::hybrid_sign(self.seed_ed(), self.seed_mldsa(), &msg)
    }

    /// Signs a sync manifest body with both Ed25519 and ML-DSA-65
    /// (FORMAT.md 13.6).
    pub fn sign_sync_manifest(&self, vault_id: &[u8; 16], body: &[u8]) -> Result<HybridSignature> {
        let msg = sync_manifest_message(vault_id, &self.public.device_id, body);
        pq::hybrid_sign(self.seed_ed(), self.seed_mldsa(), &msg)
    }

    /// Signs a locked drop-session challenge with both Ed25519 and ML-DSA-65
    /// (FORMAT.md 13.6 & 16.5).
    pub fn sign_drop_auth(&self, vault_id: &[u8; 16], challenge: &[u8; 32]) -> Result<HybridSignature> {
        let msg = drop_auth_message(vault_id, &self.public.device_id, challenge);
        pq::hybrid_sign(self.seed_ed(), self.seed_mldsa(), &msg)
    }

    /// Signs a kind-2 drop upload CBOR body with both Ed25519 and ML-DSA-65
    /// (FORMAT.md 13.6 & 16.5).
    pub fn sign_drop_upload(&self, vault_id: &[u8; 16], body_without_sig: &[u8]) -> Result<HybridSignature> {
        let msg = drop_upload_message(vault_id, &self.public.device_id, body_without_sig);
        pq::hybrid_sign(self.seed_ed(), self.seed_mldsa(), &msg)
    }

    /// Encrypts this device keypair into a 3,451-byte `KRSD` keyfile
    /// (FORMAT.md 13.3).
    pub fn seal_keyfile<R: CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        passphrase: &Password,
        params: KdfParams,
    ) -> Result<Ciphertext> {
        let mut salt = [0u8; 16];
        rng.fill_bytes(&mut salt);
        let mut nonce = [0u8; KEYFILE_NONCE_LEN];
        rng.fill_bytes(&mut nonce);
        self.seal_keyfile_with(passphrase, params, salt, nonce)
    }

    pub(crate) fn seal_keyfile_with(
        &self,
        passphrase: &Password,
        params: KdfParams,
        salt: [u8; 16],
        nonce: [u8; KEYFILE_NONCE_LEN],
    ) -> Result<Ciphertext> {
        let a = argon2id(passphrase, &salt, params)?;
        let key = hkdf32(self.public.device_id.as_bytes(), &a[..], labels::DEVICE_KEYFILE)?;
        let xaead = XAead::new(&key)?;

        let mut buf = vec![0u8; DEVICE_KEYFILE_LEN];
        buf[0..4].copy_from_slice(KEYFILE_MAGIC);
        buf[4] = KEYFILE_VERSION;
        let pub_bytes = self.public.to_bytes();
        buf[5..5 + DEVICE_PUBLIC_LEN].copy_from_slice(&pub_bytes);
        let kdf_off = 5 + DEVICE_PUBLIC_LEN;
        buf[kdf_off..kdf_off + 12].copy_from_slice(&params.to_bytes());
        buf[kdf_off + 12..kdf_off + 28].copy_from_slice(&salt);
        debug_assert_eq!(kdf_off + 28, KEYFILE_PREFIX_LEN);
        buf[KEYFILE_PREFIX_LEN..KEYFILE_PREFIX_LEN + KEYFILE_NONCE_LEN].copy_from_slice(&nonce);

        let (prefix_and_nonce, sealed_out) = buf.split_at_mut(KEYFILE_PREFIX_LEN + KEYFILE_NONCE_LEN);
        let aad = &prefix_and_nonce[..KEYFILE_PREFIX_LEN];
        xaead.seal(&nonce, aad, self.seeds.as_slice(), sealed_out);

        let mut ct = Ciphertext::with_capacity(DEVICE_KEYFILE_LEN);
        ct.extend_from_slice(&buf);
        Ok(ct)
    }

    /// Reads the public keys and KDF parameters from a `KRSD` keyfile without
    /// unlocking it.
    pub fn parse_keyfile_public(bytes: &[u8]) -> Result<(DevicePublicKey, KdfParams)> {
        let (public, params, _, _, _) = parse_keyfile_parts(bytes)?;
        Ok((public, params))
    }

    /// Opens an encrypted `KRSD` keyfile (FORMAT.md 13.3), deriving all four
    /// public keys from the decrypted seeds and verifying they match the
    /// authenticated prefix.
    pub fn open_keyfile(bytes: &[u8], passphrase: &Password) -> Result<Self> {
        let (expected_pub, params, salt, nonce, sealed) = parse_keyfile_parts(bytes)?;
        let a = argon2id(passphrase, &salt, params)?;
        let key = hkdf32(expected_pub.device_id.as_bytes(), &a[..], labels::DEVICE_KEYFILE)?;
        let xaead = XAead::new(&key)?;

        let mut seeds = SecretBuf::new(DEVICE_SEEDS_LEN)?;
        seeds.resize(DEVICE_SEEDS_LEN)?;
        xaead
            .open(&nonce, &bytes[..KEYFILE_PREFIX_LEN], sealed, seeds.as_mut_slice())
            .map_err(|_| Error::BadCredentials)?;

        let pair = Self::from_seeds(expected_pub.device_id, seeds)?;
        let eq = pair.public.pk_x.ct_eq(&expected_pub.pk_x)
            & pair.public.pk_ml[..].ct_eq(&expected_pub.pk_ml[..])
            & pair.public.pk_ed.ct_eq(&expected_pub.pk_ed)
            & pair.public.pk_mldsa[..].ct_eq(&expected_pub.pk_mldsa[..]);
        if !bool::from(eq) {
            return Err(Error::Malformed("device keyfile public keys do not match seeds"));
        }
        Ok(pair)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(clippy::type_complexity)]
fn parse_keyfile_parts(
    bytes: &[u8],
) -> Result<(
    DevicePublicKey,
    KdfParams,
    [u8; 16],
    [u8; KEYFILE_NONCE_LEN],
    &[u8],
)> {
    if bytes.len() != DEVICE_KEYFILE_LEN {
        return Err(Error::Malformed("device keyfile length"));
    }
    if &bytes[0..4] != KEYFILE_MAGIC {
        return Err(Error::Malformed("not a Kerosene device keyfile"));
    }
    if bytes[4] != KEYFILE_VERSION {
        return Err(Error::UnsupportedVersion);
    }
    let public = DevicePublicKey::from_bytes(&bytes[5..5 + DEVICE_PUBLIC_LEN])?;
    let kdf_off = 5 + DEVICE_PUBLIC_LEN;
    let m = u32::from_be_bytes(bytes[kdf_off..kdf_off + 4].try_into().expect("4"));
    let t = u32::from_be_bytes(bytes[kdf_off + 4..kdf_off + 8].try_into().expect("4"));
    let p = u32::from_be_bytes(bytes[kdf_off + 8..kdf_off + 12].try_into().expect("4"));
    let params = KdfParams::checked(m, t, p)?;
    let salt: [u8; 16] = bytes[kdf_off + 12..kdf_off + 28].try_into().expect("16");
    let nonce: [u8; KEYFILE_NONCE_LEN] = bytes[KEYFILE_PREFIX_LEN..KEYFILE_PREFIX_LEN + KEYFILE_NONCE_LEN]
        .try_into()
        .expect("24");
    let sealed = &bytes[KEYFILE_PREFIX_LEN + KEYFILE_NONCE_LEN..];
    Ok((public, params, salt, nonce, sealed))
}

// --- Device roster digest & sealed roster (FORMAT.md 13.5) -----------------

/// What vault header slot type `0x05` carries (FORMAT.md 13.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RosterDigest {
    /// Monotonic version (starts at 1, increases on every enrollment or revocation).
    pub version: u64,
    /// `SHA-256(sealed_roster)`.
    pub hash: [u8; 32],
}

/// Checks a human-readable device name (FORMAT.md 13.5): 1 to 64 UTF-8 bytes,
/// NFC normalized, no NUL or ASCII control characters.
pub fn check_device_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_DEVICE_NAME {
        return Err(Error::Malformed("device name length"));
    }
    if name.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::Malformed("device name control character"));
    }
    if !name.nfc().eq(name.chars()) {
        return Err(Error::Malformed("device name is not NFC"));
    }
    Ok(())
}

/// One entry in the sealed device roster (FORMAT.md 13.5).
/// Holds device names, so it implements neither `Debug` nor `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceRosterEntry {
    /// Device public keys and ID.
    pub public: DevicePublicKey,
    /// Client or sync peer.
    pub role: DeviceRole,
    /// Whether this device has a type-4 unlock keyslot in `vault.header`.
    pub can_unlock: bool,
    /// Enrollment timestamp, Unix milliseconds.
    pub created: i64,
    /// Human-readable device label (NFC, 1..=64 bytes).
    pub name: String,
}

/// The authenticated list of enrolled devices (FORMAT.md 13.5).
/// Holds device names, so it implements neither `Debug` nor `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceRoster {
    /// Strictly monotonic version (≥ 1), matching slot type `0x05`.
    pub version: u64,
    /// Enrolled devices, sorted strictly ascending by `device_id`.
    pub entries: Vec<DeviceRosterEntry>,
}

impl DeviceRoster {
    /// Creates an empty roster at `version` (must be ≥ 1).
    pub fn new(version: u64) -> Result<Self> {
        if version == 0 {
            return Err(Error::Malformed("roster version is 0"));
        }
        Ok(DeviceRoster {
            version,
            entries: Vec::new(),
        })
    }

    /// Inserts or replaces an entry, keeping `entries` sorted by `device_id`.
    pub fn upsert(&mut self, entry: DeviceRosterEntry) -> Result<()> {
        check_device_name(&entry.name)?;
        match self
            .entries
            .binary_search_by_key(&entry.public.device_id, |e| e.public.device_id)
        {
            Ok(i) => self.entries[i] = entry,
            Err(i) => {
                if self.entries.len() >= MAX_ROSTER_ENTRIES {
                    return Err(Error::TooManySlots);
                }
                self.entries.insert(i, entry);
            }
        }
        Ok(())
    }

    /// Removes an entry by `device_id`, returning whether one existed.
    pub fn remove(&mut self, device_id: &DeviceId) -> bool {
        match self
            .entries
            .binary_search_by_key(device_id, |e| e.public.device_id)
        {
            Ok(i) => {
                self.entries.remove(i);
                true
            }
            Err(_) => false,
        }
    }

    /// Looks up a device by `device_id`.
    pub fn get(&self, device_id: &DeviceId) -> Option<&DeviceRosterEntry> {
        let i = self
            .entries
            .binary_search_by_key(device_id, |e| e.public.device_id)
            .ok()?;
        Some(&self.entries[i])
    }

    /// Validates all invariants of FORMAT.md 13.5.
    pub fn validate(&self) -> Result<()> {
        if self.version == 0 {
            return Err(Error::Malformed("roster version is 0"));
        }
        if self.entries.len() > MAX_ROSTER_ENTRIES {
            return Err(Error::Malformed("too many roster entries"));
        }
        let mut prev: Option<DeviceId> = None;
        for e in &self.entries {
            check_device_name(&e.name)?;
            if e.role == DeviceRole::Uploader && e.can_unlock {
                return Err(Error::Malformed("uploader device cannot unlock"));
            }
            if let Some(p) = prev
                && e.public.device_id <= p
            {
                return Err(Error::Malformed("roster entries not strictly sorted"));
            }
            prev = Some(e.public.device_id);
        }
        Ok(())
    }

    /// Encodes the padded deterministic roster body (multiple of 256 bytes,
    /// at most 65,536 bytes).
    pub fn encode(&self) -> Result<SecretBuf> {
        self.validate()?;
        let mut raw = Vec::with_capacity(10 + self.entries.len() * 3260);
        raw.push(ROSTER_VERSION_BYTE);
        raw.extend_from_slice(&self.version.to_be_bytes());
        raw.push(self.entries.len() as u8);
        for e in &self.entries {
            raw.extend_from_slice(e.public.device_id.as_bytes());
            raw.push(e.role as u8);
            raw.push(if e.can_unlock { FLAG_CAN_UNLOCK } else { 0 });
            raw.extend_from_slice(&e.created.to_be_bytes());
            raw.push(e.name.len() as u8);
            raw.extend_from_slice(e.name.as_bytes());
            raw.extend_from_slice(&e.public.pk_x);
            raw.extend_from_slice(&e.public.pk_ml[..]);
            raw.extend_from_slice(&e.public.pk_ed);
            raw.extend_from_slice(&e.public.pk_mldsa[..]);
        }
        let padded = raw
            .len()
            .checked_next_multiple_of(ROSTER_STEP)
            .ok_or(Error::Malformed("roster too large"))?;
        if padded > MAX_ROSTER_BODY {
            return Err(Error::Malformed("roster exceeds maximum size"));
        }
        let mut out = SecretBuf::new(padded)?;
        out.extend_from_slice(&raw)?;
        out.resize(padded)?; // fills remaining bytes with zeros
        Ok(out)
    }

    /// Decodes and validates a padded roster body (FORMAT.md 13.5).
    pub fn decode(body: &[u8]) -> Result<Self> {
        if body.is_empty() || body.len() > MAX_ROSTER_BODY || !body.len().is_multiple_of(ROSTER_STEP) {
            return Err(Error::Malformed("roster body length"));
        }
        if body.len() < 10 {
            return Err(Error::Malformed("roster body truncated"));
        }
        if body[0] != ROSTER_VERSION_BYTE {
            return Err(Error::UnsupportedVersion);
        }
        let version = u64::from_be_bytes(body[1..9].try_into().expect("8"));
        if version == 0 {
            return Err(Error::Malformed("roster version is 0"));
        }
        let count = body[9] as usize;
        if count > MAX_ROSTER_ENTRIES {
            return Err(Error::Malformed("too many roster entries"));
        }
        let mut pos = 10usize;
        let mut entries = Vec::with_capacity(count);
        let mut prev: Option<DeviceId> = None;
        for _ in 0..count {
            if body.len() - pos < 16 + 1 + 1 + 8 + 1 {
                return Err(Error::Malformed("truncated roster entry"));
            }
            let device_id = DeviceId::from_bytes(body[pos..pos + 16].try_into().expect("16"));
            pos += 16;
            if let Some(p) = prev
                && device_id <= p
            {
                return Err(Error::Malformed("roster entries not strictly sorted"));
            }
            prev = Some(device_id);

            let role = DeviceRole::from_u8(body[pos])?;
            pos += 1;
            let flags = body[pos];
            pos += 1;
            if flags & !FLAG_CAN_UNLOCK != 0 {
                return Err(Error::Malformed("unknown roster entry flags"));
            }
            let can_unlock = (flags & FLAG_CAN_UNLOCK) != 0;
            if role == DeviceRole::Uploader && can_unlock {
                return Err(Error::Malformed("uploader device cannot unlock"));
            }
            let created = i64::from_be_bytes(body[pos..pos + 8].try_into().expect("8"));
            pos += 8;
            let name_len = body[pos] as usize;
            pos += 1;
            let key_bytes = X25519_PK_LEN + ML_KEM_768_PK_LEN + ED25519_PK_LEN + ML_DSA_65_PK_LEN;
            if name_len == 0 || name_len > MAX_DEVICE_NAME || body.len() - pos < name_len + key_bytes {
                return Err(Error::Malformed("truncated roster entry payload"));
            }
            let name = core::str::from_utf8(&body[pos..pos + name_len])
                .map_err(|_| Error::Malformed("device name is not UTF-8"))?
                .to_owned();
            check_device_name(&name)?;
            pos += name_len;

            let pk_x: [u8; X25519_PK_LEN] = body[pos..pos + X25519_PK_LEN].try_into().expect("32");
            pos += X25519_PK_LEN;
            let pk_ml: Box<[u8; ML_KEM_768_PK_LEN]> =
                Box::new(body[pos..pos + ML_KEM_768_PK_LEN].try_into().expect("1184"));
            pos += ML_KEM_768_PK_LEN;
            let pk_ed: [u8; ED25519_PK_LEN] = body[pos..pos + ED25519_PK_LEN].try_into().expect("32");
            pos += ED25519_PK_LEN;
            let pk_mldsa: Box<[u8; ML_DSA_65_PK_LEN]> =
                Box::new(body[pos..pos + ML_DSA_65_PK_LEN].try_into().expect("1952"));
            pos += ML_DSA_65_PK_LEN;

            entries.push(DeviceRosterEntry {
                public: DevicePublicKey {
                    device_id,
                    pk_x,
                    pk_ml,
                    pk_ed,
                    pk_mldsa,
                },
                role,
                can_unlock,
                created,
                name,
            });
        }
        let expected_len = pos
            .checked_next_multiple_of(ROSTER_STEP)
            .ok_or(Error::Malformed("roster body length"))?;
        if body.len() != expected_len {
            return Err(Error::Malformed("roster padding length"));
        }
        if body[pos..].iter().any(|&b| b != 0) {
            return Err(Error::Malformed("non-zero roster padding"));
        }
        Ok(DeviceRoster { version, entries })
    }
}

/// Checks a client-supplied sealed roster's suite, length and SHA-256 against
/// `expected_hash` (from vault header slot type 5) without opening it,
/// returning a [`Ciphertext`] safe to write to disk.
pub fn check_sealed_roster(bytes: &[u8], expected_hash: &[u8; 32]) -> Result<Ciphertext> {
    if bytes.len() < SEAL_OVERHEAD {
        return Err(Error::Malformed("sealed roster too short"));
    }
    SuiteId::from_u16(u16::from_be_bytes([bytes[0], bytes[1]]))?;
    let body_len = bytes.len() - SEAL_OVERHEAD;
    if body_len == 0 || body_len > MAX_ROSTER_BODY || !body_len.is_multiple_of(ROSTER_STEP) {
        return Err(Error::Malformed("sealed roster length"));
    }
    let actual: [u8; 32] = Sha256::digest(bytes).into();
    if actual != *expected_hash {
        return Err(Error::RosterMismatch);
    }
    let mut ct = Ciphertext::with_capacity(bytes.len());
    ct.extend_from_slice(bytes);
    Ok(ct)
}

fn roster_aad(vault_id: &[u8; 16]) -> [u8; 24] {
    let mut aad = [0u8; 24];
    aad[..2].copy_from_slice(&SuiteId::SUITE_1.to_be_bytes());
    aad[2..18].copy_from_slice(vault_id);
    aad[18..].copy_from_slice(b"roster");
    aad
}

impl VaultKeys {
    /// Seals a device roster under `K_meta` with a random 192-bit nonce and
    /// returns both the ciphertext and the [`RosterDigest`] for slot `0x05`
    /// (FORMAT.md 13.5).
    pub fn seal_roster<R: CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        roster: &DeviceRoster,
    ) -> Result<(Ciphertext, RosterDigest)> {
        let mut nonce = [0u8; 24];
        rng.fill_bytes(&mut nonce);
        self.seal_roster_with_nonce(roster, nonce)
    }

    pub(crate) fn seal_roster_with_nonce(
        &self,
        roster: &DeviceRoster,
        nonce: [u8; 24],
    ) -> Result<(Ciphertext, RosterDigest)> {
        let body = roster.encode()?;
        let mut out = vec![0u8; body.len() + SEAL_OVERHEAD];
        out[..2].copy_from_slice(&SuiteId::SUITE_1.to_be_bytes());
        out[2..26].copy_from_slice(&nonce);
        self.meta.seal(
            &nonce,
            &roster_aad(self.vault_id()),
            body.as_slice(),
            &mut out[26..],
        );
        let hash: [u8; 32] = Sha256::digest(&out).into();
        let mut ct = Ciphertext::with_capacity(out.len());
        ct.extend_from_slice(&out);
        Ok((
            ct,
            RosterDigest {
                version: roster.version,
                hash,
            },
        ))
    }

    /// Opens a sealed device roster and checks it against the vault header's
    /// authenticated [`RosterDigest`] (FORMAT.md 13.5).
    pub fn open_roster(&self, sealed_roster: &[u8], expected: &RosterDigest) -> Result<DeviceRoster> {
        let actual_hash: [u8; 32] = Sha256::digest(sealed_roster).into();
        if actual_hash != expected.hash {
            return Err(Error::RosterMismatch);
        }
        if sealed_roster.len() < SEAL_OVERHEAD {
            return Err(Error::Malformed("sealed roster too short"));
        }
        SuiteId::from_u16(u16::from_be_bytes([sealed_roster[0], sealed_roster[1]]))?;
        let nonce: [u8; 24] = sealed_roster[2..26].try_into().expect("24");
        let sealed = &sealed_roster[26..];
        let body_len = sealed.len() - 16;
        if body_len == 0 || body_len > MAX_ROSTER_BODY {
            return Err(Error::Malformed("sealed roster body length"));
        }
        let mut body = SecretBuf::new(body_len)?;
        body.resize(body_len)?;
        self.meta
            .open(&nonce, &roster_aad(self.vault_id()), sealed, body.as_mut_slice())?;
        let roster = DeviceRoster::decode(body.as_slice())?;
        if roster.version != expected.version {
            return Err(Error::RosterMismatch);
        }
        Ok(roster)
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    fn small_kdf() -> KdfParams {
        KdfParams::checked(64, 1, 1).unwrap()
    }

    #[test]
    fn device_keypair_keyfile_and_signatures() {
        let mut rng = ChaCha20Rng::seed_from_u64(100);
        let pair = DeviceKeyPair::generate(&mut rng).unwrap();
        let pub_bytes = pair.public().to_bytes();
        assert_eq!(pub_bytes.len(), DEVICE_PUBLIC_LEN);
        assert_eq!(DevicePublicKey::from_bytes(&pub_bytes).unwrap(), *pair.public());

        let pw = Password::new("device-passphrase").unwrap();
        let kf = pair.seal_keyfile(&mut rng, &pw, small_kdf()).unwrap();
        assert_eq!(kf.len(), DEVICE_KEYFILE_LEN);
        let (parsed_pub, parsed_kdf) = DeviceKeyPair::parse_keyfile_public(kf.as_bytes()).unwrap();
        assert_eq!(parsed_pub, *pair.public());
        assert_eq!(parsed_kdf, small_kdf());

        let opened = DeviceKeyPair::open_keyfile(kf.as_bytes(), &pw).unwrap();
        assert_eq!(opened.public(), pair.public());
        assert_eq!(
            DeviceKeyPair::open_keyfile(kf.as_bytes(), &Password::new("wrong").unwrap()).err(),
            Some(Error::BadCredentials)
        );
        // Tampered public key byte in prefix fails AEAD.
        let mut tampered = kf.as_bytes().to_vec();
        tampered[25] ^= 1;
        assert_eq!(
            DeviceKeyPair::open_keyfile(&tampered, &pw).err(),
            Some(Error::BadCredentials)
        );

        // Hybrid signatures (both unlock challenge and sync manifest).
        let vault_id = [7u8; 16];
        let challenge = [9u8; 32];
        let sig = opened.sign_unlock_challenge(&vault_id, &challenge).unwrap();
        assert_eq!(sig.to_bytes().len(), HYBRID_SIG_LEN);
        let sig2 = HybridSignature::from_bytes(&sig.to_bytes()).unwrap();
        assert!(
            opened
                .public()
                .verify_unlock_challenge(&vault_id, &challenge, &sig2)
                .is_ok()
        );

        // Flip a byte in Ed25519 half -> fails.
        let mut bad = sig.to_bytes();
        bad[0] ^= 1;
        assert_eq!(
            opened
                .public()
                .verify_unlock_challenge(&vault_id, &challenge, &HybridSignature::from_bytes(&bad).unwrap())
                .err(),
            Some(Error::SignatureInvalid)
        );
        // Flip a byte in ML-DSA-65 half -> fails.
        let mut bad = sig.to_bytes();
        bad[ED25519_SIG_LEN + 10] ^= 1;
        assert_eq!(
            opened
                .public()
                .verify_unlock_challenge(&vault_id, &challenge, &HybridSignature::from_bytes(&bad).unwrap())
                .err(),
            Some(Error::SignatureInvalid)
        );
        // Wrong challenge -> fails.
        let mut other = challenge;
        other[0] ^= 1;
        assert_eq!(
            opened
                .public()
                .verify_unlock_challenge(&vault_id, &other, &sig2)
                .err(),
            Some(Error::SignatureInvalid)
        );

        // Sync manifest signature cannot verify as unlock challenge and vice versa.
        let sync_sig = opened.sign_sync_manifest(&vault_id, b"manifest-body").unwrap();
        assert!(
            opened
                .public()
                .verify_sync_manifest(&vault_id, b"manifest-body", &sync_sig)
                .is_ok()
        );
        assert_eq!(
            opened
                .public()
                .verify_sync_manifest(&vault_id, b"manifest-body2", &sync_sig)
                .err(),
            Some(Error::SignatureInvalid)
        );
    }

    #[test]
    fn device_roster_roundtrip_and_digest_checks() {
        let mut rng = ChaCha20Rng::seed_from_u64(101);
        let d1 = DeviceKeyPair::generate(&mut rng).unwrap();
        let d2 = DeviceKeyPair::generate(&mut rng).unwrap();
        let mut roster = DeviceRoster::new(1).unwrap();
        roster
            .upsert(DeviceRosterEntry {
                public: d1.public().clone(),
                role: DeviceRole::Client,
                can_unlock: true,
                created: 1_700_000_000_000,
                name: "ThinkPad".into(),
            })
            .unwrap();
        roster
            .upsert(DeviceRosterEntry {
                public: d2.public().clone(),
                role: DeviceRole::Sync,
                can_unlock: false,
                created: 1_700_000_001_000,
                name: "Backup Pi".into(),
            })
            .unwrap();

        let mut master = crate::secret::Key32::zeroed().unwrap();
        master.fill(4);
        let keys = VaultKeys::derive([3u8; 16], master).unwrap();
        let (sealed, digest) = keys.seal_roster(&mut rng, &roster).unwrap();
        assert_eq!(digest.version, 1);
        let opened = keys.open_roster(sealed.as_bytes(), &digest).unwrap();
        assert!(opened == roster);

        // Wrong digest hash rejected.
        let mut bad_digest = digest;
        bad_digest.hash[0] ^= 1;
        assert_eq!(
            keys.open_roster(sealed.as_bytes(), &bad_digest).err(),
            Some(Error::RosterMismatch)
        );

        // Wrong digest version rejected.
        let mut bad_ver = digest;
        bad_ver.version = 2;
        assert_eq!(
            keys.open_roster(sealed.as_bytes(), &bad_ver).err(),
            Some(Error::RosterMismatch)
        );

        // NFD name rejected.
        assert!(check_device_name("Cafe\u{0301}").is_err());
        assert!(check_device_name("Caf\u{00e9}").is_ok());
    }
}
