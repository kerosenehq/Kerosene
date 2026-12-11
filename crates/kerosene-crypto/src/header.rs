//! The vault header: vault ID, keyslots and header MAC (FORMAT.md 4).

use hmac::{Hmac, KeyInit, Mac};
use rand_core::CryptoRng;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::backup::{VAULT_SIGN_KEY_BODY_LEN, VaultSignPublicKey};
use crate::device::{DeviceId, ML_KEM_768_CT_LEN, RosterDigest, X25519_PK_LEN};
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::device::{DeviceKeyPair, DevicePublicKey};
use crate::drop::{DROP_KEY_BODY_LEN, DropPublicKey};
use crate::kdf::{KdfParams, Password, argon2id};
use crate::keys::{VaultKeys, aead, hkdf32, open_into, random32, seal_into};
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::pq;
use crate::recovery::RecoveryKey;
use crate::secret::{Key32, SecretBuf};
use crate::suite::{SuiteId, labels};
use crate::{Ciphertext, Error, Result};

const MAGIC: &[u8; 8] = b"KEROSENE";
const FORMAT_VERSION: u16 = 1;
const PREFIX_LEN: usize = 28;
const MAC_LEN: usize = 32;
const MAX_SLOTS: usize = 32;
const MAX_HEADER_LEN: usize = 64 * 1024;

const SLOT_PASSWORD: u8 = 1;
const SLOT_RECOVERY: u8 = 2;
/// Password verifier (FORMAT.md 11.3): target (1) || SHA-256(K_auth) (32).
const SLOT_VERIFIER: u8 = 3;
/// Post-quantum device unlock slot (FORMAT.md 13.4):
/// device_id (16) || eph_pk_x (32) || ct_ml (1088) || nonce (12) || wrapped (48).
const SLOT_DEVICE: u8 = 4;
/// Device roster digest slot (FORMAT.md 13.5):
/// roster_version (8) || SHA-256(sealed_roster) (32).
const SLOT_ROSTER_DIGEST: u8 = 5;
/// Optional hardware second factor parameters (FORMAT.md 14):
/// version (1) || prf_salt (32) || cred_id_len (2) || cred_id || rp_id_len (1) || rp_id.
const SLOT_HW_FACTOR: u8 = 6;
/// Drop box hybrid public key (FORMAT.md 16):
/// epoch (4) || pk_x (32) || pk_ml (1184).
const SLOT_DROP_KEY: u8 = 7;
/// Vault hybrid signing public key (FORMAT.md 17):
/// epoch (4) || pk_ed (32) || pk_mldsa (1952).
const SLOT_VAULT_SIGN: u8 = 8;
const HW_FACTOR_VERSION: u8 = 1;
const HW_FACTOR_MIN_LEN: usize = 1 + 32 + 2 + 1 + 1;
const HW_FACTOR_MAX_CRED_ID: usize = 1024;
const HW_FACTOR_MAX_RP_ID: usize = 253;
const VERIFIER_BODY_LEN: usize = 33;
const DEVICE_PARAMS_LEN: usize = 16 + X25519_PK_LEN + ML_KEM_768_CT_LEN; // 1136
/// nonce (12) + wrapped master key (48)
const WRAP_TAIL: usize = 60;
const DEVICE_BODY_LEN: usize = DEVICE_PARAMS_LEN + WRAP_TAIL; // 1196
const ROSTER_DIGEST_BODY_LEN: usize = 8 + 32; // 40
const PASSWORD_PARAMS_LEN: usize = 12 + 16;
const PASSWORD_BODY_LEN: usize = PASSWORD_PARAMS_LEN + WRAP_TAIL;
const RECOVERY_BODY_LEN: usize = WRAP_TAIL;

#[derive(Clone, PartialEq, Eq)]
struct Slot {
    slot_type: u8,
    suite: u16,
    body: Vec<u8>,
}

impl Slot {
    fn is(&self, slot_type: u8) -> bool {
        self.slot_type == slot_type && self.suite == SuiteId::SUITE_1.get()
    }

    fn is_verifier_for(&self, target: AuthTarget) -> bool {
        self.is(SLOT_VERIFIER) && self.body[0] == target as u8
    }

    fn verifier(target: AuthTarget, auth: &Key32) -> Slot {
        let mut body = Vec::with_capacity(VERIFIER_BODY_LEN);
        body.push(target as u8);
        body.extend_from_slice(&Sha256::digest(&auth[..]));
        Slot {
            slot_type: SLOT_VERIFIER,
            suite: SuiteId::SUITE_1.get(),
            body,
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.slot_type);
        out.extend_from_slice(&self.suite.to_be_bytes());
        out.extend_from_slice(&(self.body.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.body);
    }

    /// Slot parameters: the body minus the nonce and wrapped key.
    fn params(&self) -> &[u8] {
        &self.body[..self.body.len() - WRAP_TAIL]
    }

    fn aad(&self, prefix: &[u8; PREFIX_LEN]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(PREFIX_LEN + 5 + PASSWORD_PARAMS_LEN);
        aad.extend_from_slice(prefix);
        aad.push(self.slot_type);
        aad.extend_from_slice(&self.suite.to_be_bytes());
        aad.extend_from_slice(&(self.body.len() as u16).to_be_bytes());
        aad.extend_from_slice(self.params());
        aad
    }

    /// Builds a known slot: `params || nonce || AEAD(kek, nonce, aad, master)`.
    fn seal(
        prefix: &[u8; PREFIX_LEN],
        slot_type: u8,
        params: &[u8],
        kek: &Key32,
        nonce: [u8; 12],
        master: &Key32,
    ) -> Result<Self> {
        let mut body = vec![0u8; params.len() + WRAP_TAIL];
        body[..params.len()].copy_from_slice(params);
        body[params.len()..params.len() + 12].copy_from_slice(&nonce);
        let slot = Slot {
            slot_type,
            suite: SuiteId::SUITE_1.get(),
            body,
        };
        let aad = slot.aad(prefix);
        let mut body = slot.body;
        seal_into(
            &*aead(kek)?,
            &nonce,
            &aad,
            &master[..],
            &mut body[params.len() + 12..],
        );
        Ok(Slot { body, ..slot })
    }

    fn open(&self, prefix: &[u8; PREFIX_LEN], kek: &Key32) -> Result<Key32> {
        let tail = &self.body[self.body.len() - WRAP_TAIL..];
        let nonce: [u8; 12] = tail[..12].try_into().expect("12 bytes");
        let mut master = Key32::zeroed()?;
        open_into(
            &*aead(kek)?,
            &nonce,
            &self.aad(prefix),
            &tail[12..],
            &mut master[..],
        )?;
        Ok(master)
    }
}

/// A parsed vault header. Holds no secrets: it can be read before unlock.
#[derive(Clone, PartialEq, Eq)]
pub struct VaultHeader {
    prefix: [u8; PREFIX_LEN],
    slots: Vec<Slot>,
    mac: [u8; MAC_LEN],
}

/// The result of [`create_vault`].
pub struct NewVault {
    /// The header to write to `vault.header`.
    pub header: VaultHeader,
    /// The unlocked keys.
    pub keys: VaultKeys,
    /// The recovery key, to show once as words.
    pub recovery: RecoveryKey,
}

/// Creates a new vault: random vault ID, master key and recovery key, a
/// password slot and a recovery slot.
pub fn create_vault<R: CryptoRng + ?Sized>(
    rng: &mut R,
    password: &Password,
    params: KdfParams,
) -> Result<NewVault> {
    let mut vault_id = [0u8; 16];
    rng.fill_bytes(&mut vault_id);
    let master = random32(rng)?;
    let mut salt = [0u8; 16];
    rng.fill_bytes(&mut salt);
    let mut pw_nonce = [0u8; 12];
    rng.fill_bytes(&mut pw_nonce);
    let recovery = RecoveryKey::generate(rng)?;
    let mut rc_nonce = [0u8; 12];
    rng.fill_bytes(&mut rc_nonce);
    create_vault_with(
        vault_id, master, password, params, salt, pw_nonce, recovery, rc_nonce,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn create_vault_with(
    vault_id: [u8; 16],
    master: Key32,
    password: &Password,
    params: KdfParams,
    salt: [u8; 16],
    pw_nonce: [u8; 12],
    recovery: RecoveryKey,
    rc_nonce: [u8; 12],
) -> Result<NewVault> {
    let prefix = make_prefix(&vault_id);
    let slots = vec![
        password_slot(&prefix, &master, password, params, salt, pw_nonce)?,
        recovery_slot(&prefix, &master, &recovery, rc_nonce)?,
    ];
    let keys = VaultKeys::derive(vault_id, master)?;
    let mut header = VaultHeader {
        prefix,
        slots,
        mac: [0; MAC_LEN],
    };
    header.mac = header.compute_mac(&keys);
    Ok(NewVault {
        header,
        keys,
        recovery,
    })
}

fn make_prefix(vault_id: &[u8; 16]) -> [u8; PREFIX_LEN] {
    let mut p = [0u8; PREFIX_LEN];
    p[0..8].copy_from_slice(MAGIC);
    p[8..10].copy_from_slice(&FORMAT_VERSION.to_be_bytes());
    p[10..12].copy_from_slice(&SuiteId::SUITE_1.to_be_bytes());
    p[12..28].copy_from_slice(vault_id);
    p
}

/// Which credential a verifier slot serves (FORMAT.md 11.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthTarget {
    /// The password slot.
    Password = 1,
    /// The recovery slot.
    Recovery = 2,
}

/// What one Argon2id run over the password yields: the key that opens the
/// password slot and `K_auth`, the proof sent to an E2EE server
/// (FORMAT.md 11.1, 11.3). No `Debug` or `Clone`.
pub struct PasswordKeys {
    slot: Key32,
    auth: Key32,
}

impl PasswordKeys {
    #[cfg(feature = "insecure-test-params")]
    pub(crate) fn slot_key_for_tests(&self) -> &[u8; 32] {
        &self.slot
    }

    /// `K_auth_pw`, to send to the server as proof of the password.
    pub fn auth_key(&self) -> Result<SecretBuf> {
        SecretBuf::from_slice(&self.auth[..])
    }
}

/// Public parameters of an optional hardware second factor stored in slot
/// type `0x06` (`FORMAT.md` 14). Holds no secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HwFactorParams {
    /// 32-byte random PRF / `hmac-secret` evaluation salt.
    pub prf_salt: [u8; 32],
    /// WebAuthn / FIDO2 credential identifier (1..=1024 bytes).
    pub cred_id: Vec<u8>,
    /// Optional Relying Party ID (UTF-8 hostname, 0..=253 bytes).
    pub rp_id: Option<String>,
}

impl HwFactorParams {
    /// Encodes the wire body of slot type `0x06`.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.cred_id.is_empty() || self.cred_id.len() > HW_FACTOR_MAX_CRED_ID {
            return Err(Error::Malformed("hw factor credential id length"));
        }
        let rp_bytes = self.rp_id.as_deref().unwrap_or("").as_bytes();
        if rp_bytes.len() > HW_FACTOR_MAX_RP_ID {
            return Err(Error::Malformed("hw factor rp_id length"));
        }
        let mut out = Vec::with_capacity(1 + 32 + 2 + self.cred_id.len() + 1 + rp_bytes.len());
        out.push(HW_FACTOR_VERSION);
        out.extend_from_slice(&self.prf_salt);
        out.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.cred_id);
        out.push(rp_bytes.len() as u8);
        out.extend_from_slice(rp_bytes);
        Ok(out)
    }

    /// Parses the wire body of slot type `0x06`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HW_FACTOR_MIN_LEN {
            return Err(Error::Malformed("hw factor slot too short"));
        }
        if bytes[0] != HW_FACTOR_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let prf_salt: [u8; 32] = bytes[1..33].try_into().expect("32");
        let cred_len = u16::from_be_bytes([bytes[33], bytes[34]]) as usize;
        if cred_len == 0 || cred_len > HW_FACTOR_MAX_CRED_ID {
            return Err(Error::Malformed("hw factor credential id length"));
        }
        let rp_len_off = 35 + cred_len;
        if bytes.len() < rp_len_off + 1 {
            return Err(Error::Malformed("hw factor slot truncated"));
        }
        let cred_id = bytes[35..rp_len_off].to_vec();
        let rp_len = bytes[rp_len_off] as usize;
        if rp_len > HW_FACTOR_MAX_RP_ID || bytes.len() != rp_len_off + 1 + rp_len {
            return Err(Error::Malformed("hw factor rp_id length"));
        }
        let rp_id = if rp_len == 0 {
            None
        } else {
            let s = core::str::from_utf8(&bytes[rp_len_off + 1..])
                .map_err(|_| Error::Malformed("hw factor rp_id is not UTF-8"))?;
            Some(s.to_owned())
        };
        Ok(HwFactorParams {
            prf_salt,
            cred_id,
            rp_id,
        })
    }
}

fn password_keys(
    vault_id: &[u8; 16],
    password: &Password,
    params: KdfParams,
    salt: &[u8; 16],
) -> Result<PasswordKeys> {
    let a = argon2id(password, salt, params)?;
    Ok(PasswordKeys {
        slot: hkdf32(vault_id, &a[..], labels::SLOT_PASSWORD)?,
        auth: hkdf32(vault_id, &a[..], labels::SLOT_PASSWORD_AUTH)?,
    })
}

fn password_keys_with_hw(
    vault_id: &[u8; 16],
    password: &Password,
    params: KdfParams,
    salt: &[u8; 16],
    hw_secret: &[u8; 32],
) -> Result<PasswordKeys> {
    let a = argon2id(password, salt, params)?;
    let mut ikm = SecretBuf::new(64)?;
    ikm.extend_from_slice(&a[..])?;
    ikm.extend_from_slice(hw_secret)?;
    let mix = hkdf32(vault_id, ikm.as_slice(), labels::HW2FA_MIX)?;
    Ok(PasswordKeys {
        slot: hkdf32(vault_id, &mix[..], labels::SLOT_PASSWORD)?,
        auth: hkdf32(vault_id, &mix[..], labels::SLOT_PASSWORD_AUTH)?,
    })
}

fn recovery_kek(prefix: &[u8; PREFIX_LEN], recovery: &RecoveryKey) -> Result<Key32> {
    hkdf32(&prefix[12..28], &recovery.0[..], labels::SLOT_RECOVERY)
}

fn recovery_auth(vault_id: &[u8; 16], recovery: &RecoveryKey) -> Result<Key32> {
    hkdf32(vault_id, &recovery.0[..], labels::SLOT_RECOVERY_AUTH)
}

impl RecoveryKey {
    /// `K_auth_rc` for the vault `vault_id`, to send to an E2EE server as
    /// proof of the recovery key (FORMAT.md 11.3).
    pub fn auth_key(&self, vault_id: &[u8; 16]) -> Result<SecretBuf> {
        SecretBuf::from_slice(&recovery_auth(vault_id, self)?[..])
    }
}

/// The parameters an E2EE server hands out before any proof: the vault ID
/// and the password slot's Argon2id parameters and salt (FORMAT.md 11.3).
/// They are not enough to test a password guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicParams {
    vault_id: [u8; 16],
    kdf: KdfParams,
    salt: [u8; 16],
}

impl PublicParams {
    /// Encoded length: vault ID (16), m, t, p (12), salt (16).
    pub const LEN: usize = 44;

    /// The wire form: `vault_id || m_cost || t_cost || p_cost || salt`.
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[..16].copy_from_slice(&self.vault_id);
        out[16..28].copy_from_slice(&self.kdf.to_bytes());
        out[28..].copy_from_slice(&self.salt);
        out
    }

    /// Parses the wire form and applies the read bounds of FORMAT.md 4.1.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let b: &[u8; Self::LEN] = bytes
            .try_into()
            .map_err(|_| Error::Malformed("public parameters length"))?;
        Ok(PublicParams {
            vault_id: b[..16].try_into().expect("16"),
            kdf: KdfParams::checked(be32(&b[16..20]), be32(&b[20..24]), be32(&b[24..28]))?,
            salt: b[28..].try_into().expect("16"),
        })
    }

    /// The vault ID.
    pub fn vault_id(&self) -> &[u8; 16] {
        &self.vault_id
    }

    /// The Argon2id parameters.
    pub fn kdf(&self) -> KdfParams {
        self.kdf
    }

    /// The client rules of FORMAT.md 11.4: at least 256 MiB, one lane, and
    /// no lower memory or time cost than `pinned`, the highest this client
    /// has accepted for this vault before.
    pub fn check_floor(&self, pinned: Option<KdfParams>) -> Result<()> {
        let k = self.kdf;
        if k.m_cost_kib() < crate::kdf::MIN_M_COST_KIB || k.p_cost() != 1 {
            return Err(Error::WeakerParams);
        }
        if let Some(p) = pinned
            && (k.m_cost_kib() < p.m_cost_kib() || k.t_cost() < p.t_cost())
        {
            return Err(Error::WeakerParams);
        }
        Ok(())
    }

    /// Runs Argon2id once and derives the slot key and `K_auth_pw`. Call
    /// [`check_floor`](Self::check_floor) first.
    pub fn derive(&self, password: &Password) -> Result<PasswordKeys> {
        password_keys(&self.vault_id, password, self.kdf, &self.salt)
    }

    /// Runs Argon2id once, mixes in the 32-byte hardware authenticator secret
    /// (`FORMAT.md` 14), and derives the slot key and `K_auth_pw`.
    pub fn derive_with_hw(&self, password: &Password, hw_secret: &[u8; 32]) -> Result<PasswordKeys> {
        password_keys_with_hw(&self.vault_id, password, self.kdf, &self.salt, hw_secret)
    }
}

fn password_slot_keys_with_hw(
    prefix: &[u8; PREFIX_LEN],
    master: &Key32,
    password: &Password,
    params: KdfParams,
    salt: [u8; 16],
    nonce: [u8; 12],
    hw_secret: &[u8; 32],
) -> Result<(Slot, PasswordKeys)> {
    let mut slot_params = [0u8; PASSWORD_PARAMS_LEN];
    slot_params[..12].copy_from_slice(&params.to_bytes());
    slot_params[12..].copy_from_slice(&salt);
    let vault_id: [u8; 16] = prefix[12..28].try_into().expect("16 bytes");
    let keys = password_keys_with_hw(&vault_id, password, params, &salt, hw_secret)?;
    let slot = Slot::seal(prefix, SLOT_PASSWORD, &slot_params, &keys.slot, nonce, master)?;
    Ok((slot, keys))
}

fn password_slot(
    prefix: &[u8; PREFIX_LEN],
    master: &Key32,
    password: &Password,
    params: KdfParams,
    salt: [u8; 16],
    nonce: [u8; 12],
) -> Result<Slot> {
    Ok(password_slot_keys(prefix, master, password, params, salt, nonce)?.0)
}

/// A password slot and the keys its Argon2id run produced.
fn password_slot_keys(
    prefix: &[u8; PREFIX_LEN],
    master: &Key32,
    password: &Password,
    params: KdfParams,
    salt: [u8; 16],
    nonce: [u8; 12],
) -> Result<(Slot, PasswordKeys)> {
    let mut slot_params = [0u8; PASSWORD_PARAMS_LEN];
    slot_params[..12].copy_from_slice(&params.to_bytes());
    slot_params[12..].copy_from_slice(&salt);
    let vault_id: [u8; 16] = prefix[12..28].try_into().expect("16 bytes");
    let keys = password_keys(&vault_id, password, params, &salt)?;
    let slot = Slot::seal(prefix, SLOT_PASSWORD, &slot_params, &keys.slot, nonce, master)?;
    Ok((slot, keys))
}

fn recovery_slot(
    prefix: &[u8; PREFIX_LEN],
    master: &Key32,
    recovery: &RecoveryKey,
    nonce: [u8; 12],
) -> Result<Slot> {
    Slot::seal(
        prefix,
        SLOT_RECOVERY,
        &[],
        &recovery_kek(prefix, recovery)?,
        nonce,
        master,
    )
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b.try_into().expect("4 bytes"))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn device_slot_from_kem(
    prefix: &[u8; PREFIX_LEN],
    device_id: &DeviceId,
    eph_pk_x: &[u8; X25519_PK_LEN],
    ct_ml: &[u8; ML_KEM_768_CT_LEN],
    kek: &Key32,
    nonce: [u8; 12],
    master: &Key32,
) -> Result<Slot> {
    let mut params = Vec::with_capacity(DEVICE_PARAMS_LEN);
    params.extend_from_slice(device_id.as_bytes());
    params.extend_from_slice(eph_pk_x);
    params.extend_from_slice(ct_ml);
    Slot::seal(prefix, SLOT_DEVICE, &params, kek, nonce, master)
}

impl VaultHeader {
    /// Parses and bounds-checks a header file. Does not authenticate it:
    /// that needs the master key, see the `unlock_*` methods.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_HEADER_LEN {
            return Err(Error::Malformed("header too large"));
        }
        if bytes.len() < PREFIX_LEN + 1 + MAC_LEN {
            return Err(Error::Malformed("header too short"));
        }
        if &bytes[0..8] != MAGIC {
            return Err(Error::Malformed("not a Kerosene vault header"));
        }
        if u16::from_be_bytes([bytes[8], bytes[9]]) != FORMAT_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        SuiteId::from_u16(u16::from_be_bytes([bytes[10], bytes[11]]))?;
        let prefix: [u8; PREFIX_LEN] = bytes[..PREFIX_LEN].try_into().expect("checked length");
        let count = bytes[PREFIX_LEN] as usize;
        if count == 0 || count > MAX_SLOTS {
            return Err(Error::Malformed("slot count"));
        }
        let end = bytes.len() - MAC_LEN;
        let mut pos = PREFIX_LEN + 1;
        let mut slots = Vec::with_capacity(count);
        for _ in 0..count {
            if end - pos < 5 {
                return Err(Error::Malformed("truncated slot"));
            }
            let slot_type = bytes[pos];
            let suite = u16::from_be_bytes([bytes[pos + 1], bytes[pos + 2]]);
            let len = u16::from_be_bytes([bytes[pos + 3], bytes[pos + 4]]) as usize;
            pos += 5;
            if end - pos < len {
                return Err(Error::Malformed("truncated slot"));
            }
            let slot = Slot {
                slot_type,
                suite,
                body: bytes[pos..pos + len].to_vec(),
            };
            pos += len;
            let expected = match slot_type {
                SLOT_PASSWORD if slot.is(SLOT_PASSWORD) => Some(PASSWORD_BODY_LEN),
                SLOT_RECOVERY if slot.is(SLOT_RECOVERY) => Some(RECOVERY_BODY_LEN),
                SLOT_VERIFIER if slot.is(SLOT_VERIFIER) => Some(VERIFIER_BODY_LEN),
                SLOT_DEVICE if slot.is(SLOT_DEVICE) => Some(DEVICE_BODY_LEN),
                SLOT_ROSTER_DIGEST if slot.is(SLOT_ROSTER_DIGEST) => Some(ROSTER_DIGEST_BODY_LEN),
                SLOT_DROP_KEY if slot.is(SLOT_DROP_KEY) => Some(DROP_KEY_BODY_LEN),
                SLOT_VAULT_SIGN if slot.is(SLOT_VAULT_SIGN) => Some(VAULT_SIGN_KEY_BODY_LEN),
                _ => None, // unknown or variable-length (validated below)
            };
            if expected.is_some_and(|e| e != len) {
                return Err(Error::Malformed("slot body length"));
            }
            if slot.is(SLOT_DROP_KEY) {
                DropPublicKey::from_bytes(&slot.body)?;
                if slots.iter().any(|s: &Slot| s.is(SLOT_DROP_KEY)) {
                    return Err(Error::Malformed("two drop key slots"));
                }
            }
            if slot.is(SLOT_VAULT_SIGN) {
                VaultSignPublicKey::from_bytes(&slot.body)?;
                if slots.iter().any(|s: &Slot| s.is(SLOT_VAULT_SIGN)) {
                    return Err(Error::Malformed("two vault signing key slots"));
                }
            }
            if slot.is(SLOT_HW_FACTOR) {
                HwFactorParams::from_bytes(&slot.body)?;
                if slots.iter().any(|s: &Slot| s.is(SLOT_HW_FACTOR)) {
                    return Err(Error::Malformed("two hw factor slots"));
                }
            }
            if slot.is(SLOT_VERIFIER) {
                let target = slot.body[0];
                if target != AuthTarget::Password as u8 && target != AuthTarget::Recovery as u8 {
                    return Err(Error::Malformed("verifier slot target"));
                }
                if slots
                    .iter()
                    .any(|s: &Slot| s.is(SLOT_VERIFIER) && s.body[0] == target)
                {
                    return Err(Error::Malformed("two verifier slots for one target"));
                }
            }
            if slot.is(SLOT_DEVICE) {
                let id = &slot.body[..16];
                if slots
                    .iter()
                    .any(|s: &Slot| s.is(SLOT_DEVICE) && &s.body[..16] == id)
                {
                    return Err(Error::Malformed("duplicate device slot"));
                }
            }
            if slot.is(SLOT_ROSTER_DIGEST) {
                let ver = u64::from_be_bytes(slot.body[..8].try_into().expect("8"));
                if ver == 0 {
                    return Err(Error::Malformed("roster digest version is 0"));
                }
                if slots.iter().any(|s: &Slot| s.is(SLOT_ROSTER_DIGEST)) {
                    return Err(Error::Malformed("two roster digest slots"));
                }
            }
            slots.push(slot);
        }
        if pos != end {
            return Err(Error::Malformed("trailing bytes before MAC"));
        }
        let mac = bytes[end..].try_into().expect("32 bytes");
        Ok(VaultHeader { prefix, slots, mac })
    }

    /// The serialized header, to write to `vault.header`.
    pub fn to_bytes(&self) -> Ciphertext {
        let mut out = Ciphertext::new();
        out.extend_from_slice(&self.authenticated_bytes());
        out.extend_from_slice(&self.mac);
        out
    }

    /// The vault ID.
    pub fn vault_id(&self) -> [u8; 16] {
        self.prefix[12..28].try_into().expect("16 bytes")
    }

    /// The Argon2id parameters of the password slot, if there is one.
    pub fn password_params(&self) -> Option<KdfParams> {
        let slot = self.slots.iter().find(|s| s.is(SLOT_PASSWORD))?;
        let p = slot.params();
        KdfParams::checked(be32(&p[0..4]), be32(&p[4..8]), be32(&p[8..12])).ok()
    }

    /// The Argon2id parameters of every password slot, in the order
    /// [`Self::unlock_with_password`] tries them; `None` where they fail to
    /// read, which ends that unlock.
    #[cfg(feature = "insecure-test-params")]
    pub(crate) fn all_password_params(&self) -> Vec<Option<KdfParams>> {
        self.slots
            .iter()
            .filter(|s| s.is(SLOT_PASSWORD))
            .map(|s| {
                let p = s.params();
                KdfParams::checked(be32(&p[0..4]), be32(&p[4..8]), be32(&p[8..12])).ok()
            })
            .collect()
    }

    /// The public parameters of the password slot (FORMAT.md 11.3), what
    /// an E2EE server hands out before any proof.
    pub fn public_params(&self) -> Option<PublicParams> {
        let slot = self.slots.iter().find(|s| s.is(SLOT_PASSWORD))?;
        let p = slot.params();
        Some(PublicParams {
            vault_id: self.vault_id(),
            kdf: KdfParams::checked(be32(&p[0..4]), be32(&p[4..8]), be32(&p[8..12])).ok()?,
            salt: p[12..28].try_into().expect("16 bytes"),
        })
    }

    /// True when the header has a verifier slot for `target`.
    pub fn has_verifier(&self, target: AuthTarget) -> bool {
        self.slots.iter().any(|s| s.is_verifier_for(target))
    }

    /// The server's check of FORMAT.md 11.3: `SHA-256(auth)` equals the
    /// verifier for `target`, compared in constant time. False when there
    /// is no verifier or `auth` is not 32 bytes.
    pub fn check_auth(&self, target: AuthTarget, auth: &[u8]) -> bool {
        let Some(slot) = self.slots.iter().find(|s| s.is_verifier_for(target)) else {
            return false;
        };
        if auth.len() != 32 {
            return false;
        }
        bool::from(Sha256::digest(auth).as_slice().ct_eq(&slot.body[1..]))
    }

    /// Unlocks with the password (FORMAT.md 4.2). Runs Argon2id once per
    /// password slot, about one second each.
    pub fn unlock_with_password(&self, password: &Password) -> Result<VaultKeys> {
        for slot in self.slots.iter().filter(|s| s.is(SLOT_PASSWORD)) {
            let p = slot.params();
            let params = KdfParams::checked(be32(&p[0..4]), be32(&p[4..8]), be32(&p[8..12]))?;
            let salt: [u8; 16] = p[12..28].try_into().expect("16 bytes");
            let keys = password_keys(&self.vault_id(), password, params, &salt)?;
            if let Ok(master) = slot.open(&self.prefix, &keys.slot) {
                return self.finish(master);
            }
        }
        Err(Error::BadCredentials)
    }

    /// Unlocks with keys from [`PublicParams::derive`], so an E2EE client
    /// runs Argon2id once for both the proof and the slot.
    pub fn unlock_with_password_keys(&self, keys: &PasswordKeys) -> Result<VaultKeys> {
        for slot in self.slots.iter().filter(|s| s.is(SLOT_PASSWORD)) {
            if let Ok(master) = slot.open(&self.prefix, &keys.slot) {
                return self.finish(master);
            }
        }
        Err(Error::BadCredentials)
    }

    /// Adds or replaces the verifier slots (FORMAT.md 11.3): the password's
    /// from `password`, which must open the password slot, and the recovery
    /// key's when `recovery` is given. Recomputes the MAC.
    pub fn set_verifiers(
        &mut self,
        keys: &VaultKeys,
        password: &PasswordKeys,
        recovery: Option<&RecoveryKey>,
    ) -> Result<()> {
        self.check_keys(keys)?;
        // Check both credentials before changing anything: an unlock checks
        // the MAC, which no longer matches once a slot is replaced.
        if self.unlock_with_password_keys(password).is_err() {
            return Err(Error::BadCredentials);
        }
        let recovery_slot = match recovery {
            Some(rk) => {
                if self.unlock_with_recovery(rk).is_err() {
                    return Err(Error::BadCredentials);
                }
                Some(Slot::verifier(
                    AuthTarget::Recovery,
                    &recovery_auth(&self.vault_id(), rk)?,
                ))
            }
            None => None,
        };
        self.put_verifier(Slot::verifier(AuthTarget::Password, &password.auth));
        if let Some(slot) = recovery_slot {
            self.put_verifier(slot);
        }
        self.mac = self.compute_mac(keys);
        Ok(())
    }

    fn put_verifier(&mut self, slot: Slot) {
        let target = slot.body[0];
        match self
            .slots
            .iter()
            .position(|s| s.is(SLOT_VERIFIER) && s.body[0] == target)
        {
            Some(i) => self.slots[i] = slot,
            None => self.slots.push(slot),
        }
    }

    /// Unlocks with the recovery key.
    pub fn unlock_with_recovery(&self, recovery: &RecoveryKey) -> Result<VaultKeys> {
        let kek = recovery_kek(&self.prefix, recovery)?;
        for slot in self.slots.iter().filter(|s| s.is(SLOT_RECOVERY)) {
            if let Ok(master) = slot.open(&self.prefix, &kek) {
                return self.finish(master);
            }
        }
        Err(Error::BadCredentials)
    }

    fn finish(&self, master: Key32) -> Result<VaultKeys> {
        let keys = VaultKeys::derive(self.vault_id(), master)?;
        if !bool::from(self.compute_mac(&keys).ct_eq(&self.mac)) {
            return Err(Error::HeaderTampered);
        }
        // FORMAT.md 16.2: every unlocking client re-derives slot 7 and refuses
        // a header whose drop public key differs from the derived one.
        if let Some(slot_dk) = self.drop_key() {
            let expected = keys.drop_public_key(slot_dk.epoch)?;
            if !slot_dk.ct_eq(&expected) {
                return Err(Error::HeaderTampered);
            }
        }
        // FORMAT.md 17.2: every unlocking client re-derives slot 8 and refuses
        // a header whose vault signing public key differs from the derived one.
        if let Some(slot_vk) = self.vault_sign_key() {
            let expected = keys.vault_sign_public_key(slot_vk.epoch)?;
            if !slot_vk.ct_eq(&expected) {
                return Err(Error::HeaderTampered);
            }
        }
        Ok(keys)
    }

    /// Replaces the password slot (new salt, parameters and nonce, same master
    /// key), clears any hardware second factor slot, and recomputes the MAC.
    /// Nothing else changes (FORMAT.md 4.3, 14).
    pub fn change_password<R: CryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
        keys: &VaultKeys,
        new_password: &Password,
        params: KdfParams,
    ) -> Result<()> {
        self.check_keys(keys)?;
        let mut salt = [0u8; 16];
        rng.fill_bytes(&mut salt);
        let mut nonce = [0u8; 12];
        rng.fill_bytes(&mut nonce);
        let (slot, pw) = password_slot_keys(&self.prefix, &keys.master, new_password, params, salt, nonce)?;
        self.replace_slot(SLOT_PASSWORD, slot);
        self.slots.retain(|s| !s.is(SLOT_HW_FACTOR));
        // The verifier depends on the salt: replace it with the slot (11.3).
        if self.has_verifier(AuthTarget::Password) {
            self.put_verifier(Slot::verifier(AuthTarget::Password, &pw.auth));
        }
        self.mac = self.compute_mac(keys);
        Ok(())
    }

    /// Replaces the password slot using `new_password` mixed with the 32-byte
    /// hardware secret `hw_secret`, installs/replaces slot type `0x06` with
    /// `hw_params`, updates the password verifier, and recomputes `header_mac`
    /// (`FORMAT.md` 14).
    pub fn change_password_with_hw<R: CryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
        keys: &VaultKeys,
        new_password: &Password,
        params: KdfParams,
        hw_params: &HwFactorParams,
        hw_secret: &[u8; 32],
    ) -> Result<()> {
        self.check_keys(keys)?;
        let hw_body = hw_params.to_bytes()?;
        let has_hw = self.slots.iter().any(|s| s.is(SLOT_HW_FACTOR));
        if !has_hw && self.slots.len() >= MAX_SLOTS {
            return Err(Error::TooManySlots);
        }
        let mut salt = [0u8; 16];
        rng.fill_bytes(&mut salt);
        let mut nonce = [0u8; 12];
        rng.fill_bytes(&mut nonce);
        let (slot, pw) = password_slot_keys_with_hw(
            &self.prefix,
            &keys.master,
            new_password,
            params,
            salt,
            nonce,
            hw_secret,
        )?;
        self.replace_slot(SLOT_PASSWORD, slot);
        self.replace_slot(
            SLOT_HW_FACTOR,
            Slot {
                slot_type: SLOT_HW_FACTOR,
                suite: SuiteId::SUITE_1.get(),
                body: hw_body,
            },
        );
        if self.has_verifier(AuthTarget::Password) {
            self.put_verifier(Slot::verifier(AuthTarget::Password, &pw.auth));
        }
        self.mac = self.compute_mac(keys);
        Ok(())
    }

    /// Returns the public hardware second-factor parameters (slot type `0x06`),
    /// if hardware 2FA is enabled on this vault (`FORMAT.md` 14).
    pub fn hw_factor(&self) -> Option<HwFactorParams> {
        let slot = self.slots.iter().find(|s| s.is(SLOT_HW_FACTOR))?;
        HwFactorParams::from_bytes(&slot.body).ok()
    }

    /// True if this vault requires a hardware second factor alongside the password.
    pub fn has_hw_factor(&self) -> bool {
        self.slots.iter().any(|s| s.is(SLOT_HW_FACTOR))
    }

    /// Unlocks with the vault password and the 32-byte hardware secret (`FORMAT.md` 14).
    pub fn unlock_with_password_and_hw(
        &self,
        password: &Password,
        hw_secret: &[u8; 32],
    ) -> Result<VaultKeys> {
        let Some(public) = self.public_params() else {
            return Err(Error::BadCredentials);
        };
        let pk = public.derive_with_hw(password, hw_secret)?;
        self.unlock_with_password_keys(&pk)
    }

    /// Replaces the recovery slot with a new recovery key, which is returned.
    pub fn rotate_recovery<R: CryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
        keys: &VaultKeys,
    ) -> Result<RecoveryKey> {
        self.check_keys(keys)?;
        let recovery = RecoveryKey::generate(rng)?;
        let mut nonce = [0u8; 12];
        rng.fill_bytes(&mut nonce);
        let slot = recovery_slot(&self.prefix, &keys.master, &recovery, nonce)?;
        self.replace_slot(SLOT_RECOVERY, slot);
        if self.has_verifier(AuthTarget::Recovery) {
            let auth = recovery_auth(&self.vault_id(), &recovery)?;
            self.put_verifier(Slot::verifier(AuthTarget::Recovery, &auth));
        }
        self.mac = self.compute_mac(keys);
        Ok(recovery)
    }

    /// The number of keyslots currently in this header (at most 32).
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    /// Device IDs that have a type-4 post-quantum unlock slot in this header.
    pub fn device_ids(&self) -> Vec<DeviceId> {
        self.slots
            .iter()
            .filter(|s| s.is(SLOT_DEVICE))
            .map(|s| DeviceId::from_bytes(s.body[..16].try_into().expect("16")))
            .collect()
    }

    /// True when this header has a type-4 unlock slot for `device_id`.
    pub fn has_device_slot(&self, device_id: &DeviceId) -> bool {
        self.slots
            .iter()
            .any(|s| s.is(SLOT_DEVICE) && &s.body[..16] == device_id.as_bytes())
    }

    /// The authenticated device roster digest (slot type 5), if present
    /// (FORMAT.md 13.5).
    pub fn roster_digest(&self) -> Option<RosterDigest> {
        let slot = self.slots.iter().find(|s| s.is(SLOT_ROSTER_DIGEST))?;
        Some(RosterDigest {
            version: u64::from_be_bytes(slot.body[..8].try_into().expect("8")),
            hash: slot.body[8..40].try_into().expect("32"),
        })
    }

    /// Sets or replaces slot type 5 (device roster digest) and recomputes
    /// `header_mac` (FORMAT.md 13.5).
    pub fn set_roster_digest(&mut self, keys: &VaultKeys, digest: RosterDigest) -> Result<()> {
        self.check_keys(keys)?;
        if digest.version == 0 {
            return Err(Error::Malformed("roster digest version is 0"));
        }
        let mut body = Vec::with_capacity(ROSTER_DIGEST_BODY_LEN);
        body.extend_from_slice(&digest.version.to_be_bytes());
        body.extend_from_slice(&digest.hash);
        let slot = Slot {
            slot_type: SLOT_ROSTER_DIGEST,
            suite: SuiteId::SUITE_1.get(),
            body,
        };
        match self.slots.iter().position(|s| s.is(SLOT_ROSTER_DIGEST)) {
            Some(i) => self.slots[i] = slot,
            None => {
                if self.slots.len() >= MAX_SLOTS {
                    return Err(Error::TooManySlots);
                }
                self.slots.push(slot);
            }
        }
        self.mac = self.compute_mac(keys);
        Ok(())
    }

    /// Returns the public drop box key (slot type 7), if present (FORMAT.md 16).
    pub fn drop_key(&self) -> Option<DropPublicKey> {
        let slot = self.slots.iter().find(|s| s.is(SLOT_DROP_KEY))?;
        DropPublicKey::from_bytes(&slot.body).ok()
    }

    /// Installs or replaces slot type 7 (drop box public key) derived from
    /// `keys` at `epoch` (starting at 1), and recomputes `header_mac` (FORMAT.md 16).
    pub fn set_drop_key(&mut self, keys: &VaultKeys, epoch: u32) -> Result<DropPublicKey> {
        self.check_keys(keys)?;
        let dk = keys.drop_public_key(epoch)?;
        let slot = Slot {
            slot_type: SLOT_DROP_KEY,
            suite: SuiteId::SUITE_1.get(),
            body: dk.to_bytes(),
        };
        match self.slots.iter().position(|s| s.is(SLOT_DROP_KEY)) {
            Some(i) => self.slots[i] = slot,
            None => {
                if self.slots.len() >= MAX_SLOTS {
                    return Err(Error::TooManySlots);
                }
                self.slots.push(slot);
            }
        }
        self.mac = self.compute_mac(keys);
        Ok(dk)
    }

    #[cfg(feature = "insecure-test-params")]
    pub(crate) fn put_raw_drop_key_for_tests(&mut self, keys: &VaultKeys, dk: &DropPublicKey) -> Result<()> {
        self.check_keys(keys)?;
        let slot = Slot {
            slot_type: SLOT_DROP_KEY,
            suite: SuiteId::SUITE_1.get(),
            body: dk.to_bytes(),
        };
        match self.slots.iter().position(|s| s.is(SLOT_DROP_KEY)) {
            Some(i) => self.slots[i] = slot,
            None => {
                if self.slots.len() >= MAX_SLOTS {
                    return Err(Error::TooManySlots);
                }
                self.slots.push(slot);
            }
        }
        self.mac = self.compute_mac(keys);
        Ok(())
    }

    #[cfg(feature = "insecure-test-params")]
    pub(crate) fn remove_drop_key_for_tests(&mut self, keys: &VaultKeys) -> Result<bool> {
        self.check_keys(keys)?;
        let before = self.slots.len();
        self.slots.retain(|s| !s.is(SLOT_DROP_KEY));
        self.mac = self.compute_mac(keys);
        Ok(self.slots.len() != before)
    }

    /// Returns the public vault signing key (slot type 8), if present (FORMAT.md 17).
    pub fn vault_sign_key(&self) -> Option<VaultSignPublicKey> {
        let slot = self.slots.iter().find(|s| s.is(SLOT_VAULT_SIGN))?;
        VaultSignPublicKey::from_bytes(&slot.body).ok()
    }

    /// Installs or replaces slot type 8 (vault signing public key) derived from
    /// `keys` at `epoch` (starting at 1), and recomputes `header_mac` (FORMAT.md 17).
    pub fn set_vault_sign_key(&mut self, keys: &VaultKeys, epoch: u32) -> Result<VaultSignPublicKey> {
        self.check_keys(keys)?;
        let vk = keys.vault_sign_public_key(epoch)?;
        let slot = Slot {
            slot_type: SLOT_VAULT_SIGN,
            suite: SuiteId::SUITE_1.get(),
            body: vk.to_bytes(),
        };
        match self.slots.iter().position(|s| s.is(SLOT_VAULT_SIGN)) {
            Some(i) => self.slots[i] = slot,
            None => {
                if self.slots.len() >= MAX_SLOTS {
                    return Err(Error::TooManySlots);
                }
                self.slots.push(slot);
            }
        }
        self.mac = self.compute_mac(keys);
        Ok(vk)
    }

    #[cfg(feature = "insecure-test-params")]
    pub(crate) fn put_raw_vault_sign_key_for_tests(
        &mut self,
        keys: &VaultKeys,
        vk: &VaultSignPublicKey,
    ) -> Result<()> {
        self.check_keys(keys)?;
        let slot = Slot {
            slot_type: SLOT_VAULT_SIGN,
            suite: SuiteId::SUITE_1.get(),
            body: vk.to_bytes(),
        };
        match self.slots.iter().position(|s| s.is(SLOT_VAULT_SIGN)) {
            Some(i) => self.slots[i] = slot,
            None => {
                if self.slots.len() >= MAX_SLOTS {
                    return Err(Error::TooManySlots);
                }
                self.slots.push(slot);
            }
        }
        self.mac = self.compute_mac(keys);
        Ok(())
    }

    #[cfg(feature = "insecure-test-params")]
    pub(crate) fn remove_vault_sign_key_for_tests(&mut self, keys: &VaultKeys) -> Result<bool> {
        self.check_keys(keys)?;
        let before = self.slots.len();
        self.slots.retain(|s| !s.is(SLOT_VAULT_SIGN));
        self.mac = self.compute_mac(keys);
        Ok(self.slots.len() != before)
    }

    /// Removes a device's type-4 unlock slot, if present, and recomputes
    /// `header_mac`. Returns `true` if a slot was removed.
    pub fn remove_device_slot(&mut self, keys: &VaultKeys, device_id: &DeviceId) -> Result<bool> {
        self.check_keys(keys)?;
        let before = self.slots.len();
        self.slots
            .retain(|s| !(s.is(SLOT_DEVICE) && &s.body[..16] == device_id.as_bytes()));
        let removed = self.slots.len() != before;
        if removed {
            self.mac = self.compute_mac(keys);
        }
        Ok(removed)
    }

    /// Adds or replaces a type-4 post-quantum unlock slot for `device` and
    /// recomputes `header_mac` (FORMAT.md 13.4).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn put_device_slot<R: CryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
        keys: &VaultKeys,
        device: &DevicePublicKey,
    ) -> Result<()> {
        self.check_keys(keys)?;
        let existing = self
            .slots
            .iter()
            .position(|s| s.is(SLOT_DEVICE) && &s.body[..16] == device.device_id.as_bytes());
        if existing.is_none() && self.slots.len() >= MAX_SLOTS {
            return Err(Error::TooManySlots);
        }
        let (eph_pk_x, ct_ml, kek) = pq::hybrid_kem_encaps(
            rng,
            &self.vault_id(),
            &device.device_id,
            &device.pk_x,
            &device.pk_ml,
        )?;
        let mut nonce = [0u8; 12];
        rng.fill_bytes(&mut nonce);
        let slot = device_slot_from_kem(
            &self.prefix,
            &device.device_id,
            &eph_pk_x,
            &ct_ml,
            &kek,
            nonce,
            &keys.master,
        )?;
        match existing {
            Some(i) => self.slots[i] = slot,
            None => self.slots.push(slot),
        }
        self.mac = self.compute_mac(keys);
        Ok(())
    }

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        feature = "insecure-test-params"
    ))]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn put_device_slot_with(
        &mut self,
        keys: &VaultKeys,
        device: &DevicePublicKey,
        eph_sk_x: &[u8; 32],
        ml_seed: &[u8; 32],
        nonce: [u8; 12],
    ) -> Result<()> {
        self.check_keys(keys)?;
        let existing = self
            .slots
            .iter()
            .position(|s| s.is(SLOT_DEVICE) && &s.body[..16] == device.device_id.as_bytes());
        if existing.is_none() && self.slots.len() >= MAX_SLOTS {
            return Err(Error::TooManySlots);
        }
        let (eph_pk_x, ct_ml, kek) = pq::hybrid_kem_encaps_with(
            &self.vault_id(),
            &device.device_id,
            &device.pk_x,
            &device.pk_ml,
            eph_sk_x,
            ml_seed,
        )?;
        let slot = device_slot_from_kem(
            &self.prefix,
            &device.device_id,
            &eph_pk_x,
            &ct_ml,
            &kek,
            nonce,
            &keys.master,
        )?;
        match existing {
            Some(i) => self.slots[i] = slot,
            None => self.slots.push(slot),
        }
        self.mac = self.compute_mac(keys);
        Ok(())
    }

    /// Unlocks the vault using an enrolled device's hybrid PQ keypair
    /// (FORMAT.md 13.4).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn unlock_with_device(&self, device: &DeviceKeyPair) -> Result<VaultKeys> {
        let id = device.device_id();
        let Some(slot) = self
            .slots
            .iter()
            .find(|s| s.is(SLOT_DEVICE) && &s.body[..16] == id.as_bytes())
        else {
            return Err(Error::BadCredentials);
        };
        let p = slot.params();
        let eph_pk_x: &[u8; X25519_PK_LEN] = p[16..16 + X25519_PK_LEN].try_into().expect("32");
        let ct_ml: &[u8; ML_KEM_768_CT_LEN] = p[16 + X25519_PK_LEN..].try_into().expect("1088");
        let kek = pq::hybrid_kem_decaps(
            &self.vault_id(),
            &id,
            device.sk_x(),
            &device.public().pk_x,
            device.seed_ml(),
            &device.public().pk_ml,
            eph_pk_x,
            ct_ml,
        )
        .map_err(|_| Error::BadCredentials)?;
        let master = slot.open(&self.prefix, &kek).map_err(|_| Error::BadCredentials)?;
        self.finish(master)
    }

    fn check_keys(&self, keys: &VaultKeys) -> Result<()> {
        if keys.vault_id() != &self.vault_id() || !bool::from(self.compute_mac(keys).ct_eq(&self.mac)) {
            return Err(Error::HeaderTampered);
        }
        Ok(())
    }

    fn replace_slot(&mut self, slot_type: u8, slot: Slot) {
        match self.slots.iter().position(|s| s.is(slot_type)) {
            Some(i) => self.slots[i] = slot,
            None => self.slots.push(slot),
        }
    }

    fn authenticated_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(&self.prefix);
        out.push(self.slots.len() as u8);
        for slot in &self.slots {
            slot.encode_into(&mut out);
        }
        out
    }

    fn compute_mac(&self, keys: &VaultKeys) -> [u8; MAC_LEN] {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&keys.mac[..]).expect("any key length");
        mac.update(&self.authenticated_bytes());
        mac.finalize().into_bytes().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    fn small() -> KdfParams {
        KdfParams::checked(64, 1, 1).unwrap()
    }

    fn new_vault(pw: &str) -> (NewVault, ChaCha20Rng) {
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        (
            create_vault(&mut rng, &Password::new(pw).unwrap(), small()).unwrap(),
            rng,
        )
    }

    #[test]
    fn create_parse_unlock() {
        let (v, _) = new_vault("hunter2");
        let bytes = v.header.to_bytes();
        assert_eq!(bytes.len(), PREFIX_LEN + 1 + (5 + 88) + (5 + 60) + MAC_LEN);
        let h = VaultHeader::parse(bytes.as_bytes()).unwrap();
        assert!(h == v.header);
        assert_eq!(h.password_params(), Some(small()));
        let k = h
            .unlock_with_password(&Password::new("hunter2").unwrap())
            .unwrap();
        assert_eq!(*k.index_key_for_tests(), *v.keys.index_key_for_tests());
        let k = h.unlock_with_recovery(&v.recovery).unwrap();
        assert_eq!(*k.index_key_for_tests(), *v.keys.index_key_for_tests());
        assert_eq!(
            h.unlock_with_password(&Password::new("hunter3").unwrap()).err(),
            Some(Error::BadCredentials)
        );
    }

    #[test]
    fn change_password_rewrites_only_the_password_slot() {
        let (mut v, mut rng) = new_vault("old");
        let before = v.header.clone();
        let params = KdfParams::checked(128, 1, 1).unwrap();
        v.header
            .change_password(&mut rng, &v.keys, &Password::new("new").unwrap(), params)
            .unwrap();
        assert!(before.slots[1] == v.header.slots[1], "recovery slot untouched");
        assert!(before.prefix == v.header.prefix);
        let h = VaultHeader::parse(v.header.to_bytes().as_bytes()).unwrap();
        assert_eq!(
            h.unlock_with_password(&Password::new("old").unwrap()).err(),
            Some(Error::BadCredentials)
        );
        let k = h.unlock_with_password(&Password::new("new").unwrap()).unwrap();
        assert_eq!(
            *k.index_key_for_tests(),
            *v.keys.index_key_for_tests(),
            "same master key"
        );
        assert!(h.unlock_with_recovery(&v.recovery).is_ok());
    }

    #[test]
    fn rotate_recovery() {
        let (mut v, mut rng) = new_vault("pw");
        let new = v.header.rotate_recovery(&mut rng, &v.keys).unwrap();
        assert_eq!(
            v.header.unlock_with_recovery(&v.recovery).err(),
            Some(Error::BadCredentials)
        );
        assert!(v.header.unlock_with_recovery(&new).is_ok());
    }

    #[test]
    fn every_byte_is_authenticated() {
        let (v, _) = new_vault("pw");
        let good = v.header.to_bytes().as_bytes().to_vec();
        let pw = Password::new("pw").unwrap();
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0x01;
            let result = VaultHeader::parse(&bad).and_then(|h| h.unlock_with_password(&pw));
            assert!(result.is_err(), "flip at byte {i} went unnoticed");
        }
    }

    #[test]
    fn removing_the_recovery_slot_is_detected() {
        let (v, _) = new_vault("pw");
        let mut h = v.header.clone();
        h.slots.pop();
        let bytes = h.to_bytes();
        let h = VaultHeader::parse(bytes.as_bytes()).unwrap();
        assert_eq!(
            h.unlock_with_password(&Password::new("pw").unwrap()).err(),
            Some(Error::HeaderTampered)
        );
    }

    #[test]
    fn unknown_slots_are_kept_and_authenticated() {
        let (v, _) = new_vault("pw");
        let mut h = v.header.clone();
        h.slots.push(Slot {
            slot_type: 0x7f,
            suite: 9,
            body: vec![1, 2, 3],
        });
        h.mac = h.compute_mac(&v.keys);
        let parsed = VaultHeader::parse(h.to_bytes().as_bytes()).unwrap();
        assert!(parsed == h);
        assert!(parsed.unlock_with_password(&Password::new("pw").unwrap()).is_ok());
    }

    #[test]
    fn parse_rejects_bad_structure() {
        let (v, _) = new_vault("pw");
        let good = v.header.to_bytes().as_bytes().to_vec();
        let reject = |b: &[u8]| assert!(VaultHeader::parse(b).is_err());
        reject(&good[..good.len() - 1]);
        reject(&[good.as_slice(), &[0]].concat());
        let mut b = good.clone();
        b[PREFIX_LEN] = 0;
        reject(&b);
        b[PREFIX_LEN] = (MAX_SLOTS + 1) as u8;
        reject(&b);
        let mut b = good.clone();
        b[9] = 2;
        assert_eq!(VaultHeader::parse(&b).err(), Some(Error::UnsupportedVersion));
        let mut b = good.clone();
        b[11] = 0;
        assert_eq!(VaultHeader::parse(&b).err(), Some(Error::UnsupportedSuite));
        reject(&vec![0u8; MAX_HEADER_LEN + 1]);
    }

    #[test]
    fn hostile_kdf_params_rejected_before_argon2() {
        let (v, _) = new_vault("pw");
        let mut h = v.header.clone();
        h.slots[0].body[0..4].copy_from_slice(&u32::MAX.to_be_bytes());
        let err = h.unlock_with_password(&Password::new("pw").unwrap()).err();
        assert!(matches!(err, Some(Error::KdfParams(_))), "{err:?}");
    }
    fn with_verifiers(pw: &str) -> (NewVault, ChaCha20Rng) {
        let (mut v, rng) = new_vault(pw);
        let pk = v
            .header
            .public_params()
            .unwrap()
            .derive(&Password::new(pw).unwrap())
            .unwrap();
        v.header.set_verifiers(&v.keys, &pk, Some(&v.recovery)).unwrap();
        (v, rng)
    }

    fn auth(h: &VaultHeader, pw: &str) -> SecretBuf {
        h.public_params()
            .unwrap()
            .derive(&Password::new(pw).unwrap())
            .unwrap()
            .auth_key()
            .unwrap()
    }

    #[test]
    fn verifier_slots_prove_the_password() {
        let (v, _) = with_verifiers("pw");
        let bytes = v.header.to_bytes();
        assert_eq!(
            bytes.len(),
            PREFIX_LEN + 1 + (5 + 88) + (5 + 60) + 2 * (5 + 33) + MAC_LEN
        );
        let h = VaultHeader::parse(bytes.as_bytes()).unwrap();
        assert!(h == v.header);
        assert!(h.check_auth(AuthTarget::Password, auth(&h, "pw").as_slice()));
        assert!(!h.check_auth(AuthTarget::Password, auth(&h, "pW").as_slice()));
        assert!(!h.check_auth(AuthTarget::Password, &auth(&h, "pw").as_slice()[..31]));
        let rc = v.recovery.auth_key(&h.vault_id()).unwrap();
        assert!(h.check_auth(AuthTarget::Recovery, rc.as_slice()));
        assert!(
            !h.check_auth(AuthTarget::Password, rc.as_slice()),
            "targets are separate"
        );
        // One Argon2id run gives the proof and opens the slot.
        let pk = h
            .public_params()
            .unwrap()
            .derive(&Password::new("pw").unwrap())
            .unwrap();
        let k = h.unlock_with_password_keys(&pk).unwrap();
        assert_eq!(*k.index_key_for_tests(), *v.keys.index_key_for_tests());
        // Standard password unlock still works: the verifiers are just additional slots.
        assert!(h.unlock_with_password(&Password::new("pw").unwrap()).is_ok());
        // The proof is not the slot key.
        assert!(*pk.auth != *pk.slot);
    }

    #[test]
    fn a_header_without_verifiers_proves_nothing() {
        let (v, _) = new_vault("pw");
        assert!(!v.header.has_verifier(AuthTarget::Password));
        assert!(
            !v.header
                .check_auth(AuthTarget::Password, auth(&v.header, "pw").as_slice())
        );
    }

    #[test]
    fn password_change_and_rotation_replace_the_verifiers() {
        let (mut v, mut rng) = with_verifiers("old");
        let old_auth = auth(&v.header, "old");
        let old_rc = v.recovery.auth_key(&v.header.vault_id()).unwrap();
        v.header
            .change_password(&mut rng, &v.keys, &Password::new("new").unwrap(), small())
            .unwrap();
        let h = VaultHeader::parse(v.header.to_bytes().as_bytes()).unwrap();
        assert!(!h.check_auth(AuthTarget::Password, old_auth.as_slice()));
        assert!(h.check_auth(AuthTarget::Password, auth(&h, "new").as_slice()));
        assert!(
            h.check_auth(AuthTarget::Recovery, old_rc.as_slice()),
            "recovery untouched"
        );
        let new = v.header.rotate_recovery(&mut rng, &v.keys).unwrap();
        assert!(!v.header.check_auth(AuthTarget::Recovery, old_rc.as_slice()));
        assert!(v.header.check_auth(
            AuthTarget::Recovery,
            new.auth_key(&v.header.vault_id()).unwrap().as_slice()
        ));
        assert!(
            v.header
                .unlock_with_password(&Password::new("new").unwrap())
                .is_ok(),
            "MAC still valid"
        );
    }

    #[test]
    fn set_verifiers_needs_the_right_password() {
        let (mut v, _) = new_vault("pw");
        let wrong = v
            .header
            .public_params()
            .unwrap()
            .derive(&Password::new("nope").unwrap())
            .unwrap();
        assert_eq!(
            v.header.set_verifiers(&v.keys, &wrong, None).err(),
            Some(Error::BadCredentials)
        );
        assert!(!v.header.has_verifier(AuthTarget::Password));
    }

    #[test]
    fn verifier_bytes_are_authenticated_and_checked() {
        let (v, _) = with_verifiers("pw");
        let good = v.header.to_bytes().as_bytes().to_vec();
        let pw = Password::new("pw").unwrap();
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0x01;
            let result = VaultHeader::parse(&bad).and_then(|h| h.unlock_with_password(&pw));
            assert!(result.is_err(), "flip at byte {i} went unnoticed");
        }
        // Structure rules: bad target, duplicate target, wrong length.
        let mut h = v.header.clone();
        let n = h.slots.len();
        h.slots[n - 1].body[0] = 9;
        assert!(VaultHeader::parse(h.to_bytes().as_bytes()).is_err(), "target 9");
        let mut h = v.header.clone();
        h.slots[n - 1].body[0] = AuthTarget::Password as u8;
        assert!(
            VaultHeader::parse(h.to_bytes().as_bytes()).is_err(),
            "two password verifiers"
        );
        let mut h = v.header.clone();
        h.slots[n - 1].body.push(0);
        assert!(
            VaultHeader::parse(h.to_bytes().as_bytes()).is_err(),
            "34-byte verifier"
        );
    }

    #[test]
    fn public_params_round_trip_and_floor() {
        let (v, _) = new_vault("pw");
        let p = v.header.public_params().unwrap();
        assert_eq!(PublicParams::from_bytes(&p.to_bytes()).unwrap(), p);
        assert!(PublicParams::from_bytes(&p.to_bytes()[..43]).is_err());
        // The test vault uses 64 KiB: below the client floor.
        assert_eq!(p.check_floor(None), Err(Error::WeakerParams));
        let mut b = p.to_bytes();
        b[16..20].copy_from_slice(&262_144u32.to_be_bytes());
        b[20..24].copy_from_slice(&3u32.to_be_bytes());
        let real = PublicParams::from_bytes(&b).unwrap();
        assert!(real.check_floor(None).is_ok());
        let pin = |m, t| Some(KdfParams::checked(m, t, 1).unwrap());
        assert!(real.check_floor(pin(262_144, 3)).is_ok());
        assert!(real.check_floor(pin(262_144, 2)).is_ok(), "raised t is fine");
        assert_eq!(
            real.check_floor(pin(262_144, 4)),
            Err(Error::WeakerParams),
            "lower t"
        );
        assert_eq!(
            real.check_floor(pin(524_288, 3)),
            Err(Error::WeakerParams),
            "lower m"
        );
        b[24..28].copy_from_slice(&2u32.to_be_bytes());
        assert_eq!(
            PublicParams::from_bytes(&b).unwrap().check_floor(None),
            Err(Error::WeakerParams),
            "p = 2"
        );
        b[16..20].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(PublicParams::from_bytes(&b).is_err(), "read bounds");
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn device_slots_and_roster_digest_roundtrip_and_refusals() {
        let (mut v, mut rng) = with_verifiers("pw");
        let dev1 = DeviceKeyPair::generate(&mut rng).unwrap();
        let dev2 = DeviceKeyPair::generate(&mut rng).unwrap();

        v.header
            .put_device_slot(&mut rng, &v.keys, dev1.public())
            .unwrap();
        let digest = RosterDigest {
            version: 1,
            hash: [0x55; 32],
        };
        v.header.set_roster_digest(&v.keys, digest).unwrap();

        let bytes = v.header.to_bytes();
        let parsed = VaultHeader::parse(bytes.as_bytes()).unwrap();
        assert_eq!(parsed.device_ids(), vec![dev1.device_id()]);
        assert!(parsed.has_device_slot(&dev1.device_id()));
        assert!(!parsed.has_device_slot(&dev2.device_id()));
        assert_eq!(parsed.roster_digest(), Some(digest));

        // Device 1 unlocks the same master key; device 2 fails.
        let k_dev = parsed.unlock_with_device(&dev1).unwrap();
        assert_eq!(*k_dev.index_key_for_tests(), *v.keys.index_key_for_tests());
        assert_eq!(
            parsed.unlock_with_device(&dev2).err(),
            Some(Error::BadCredentials)
        );

        // Removing device 1 cuts off unlock; password still works.
        assert!(v.header.remove_device_slot(&v.keys, &dev1.device_id()).unwrap());
        assert!(!v.header.remove_device_slot(&v.keys, &dev1.device_id()).unwrap());
        assert_eq!(
            v.header.unlock_with_device(&dev1).err(),
            Some(Error::BadCredentials)
        );
        assert!(
            v.header
                .unlock_with_password(&Password::new("pw").unwrap())
                .is_ok()
        );

        // Structure checks: duplicate device_id, duplicate slot 5, version 0, wrong length.
        let mut h = parsed.clone();
        let dup = h.slots.iter().find(|s| s.is(SLOT_DEVICE)).unwrap().clone();
        h.slots.push(dup);
        assert!(
            VaultHeader::parse(h.to_bytes().as_bytes()).is_err(),
            "duplicate device slot"
        );

        let mut h = parsed.clone();
        let dup5 = h.slots.iter().find(|s| s.is(SLOT_ROSTER_DIGEST)).unwrap().clone();
        h.slots.push(dup5);
        assert!(
            VaultHeader::parse(h.to_bytes().as_bytes()).is_err(),
            "duplicate roster digest"
        );

        let mut h = parsed.clone();
        let s5 = h.slots.iter_mut().find(|s| s.is(SLOT_ROSTER_DIGEST)).unwrap();
        s5.body[..8].copy_from_slice(&0u64.to_be_bytes());
        assert!(VaultHeader::parse(h.to_bytes().as_bytes()).is_err(), "version 0");

        let mut h = parsed.clone();
        let s4 = h.slots.iter_mut().find(|s| s.is(SLOT_DEVICE)).unwrap();
        s4.body.pop();
        assert!(
            VaultHeader::parse(h.to_bytes().as_bytes()).is_err(),
            "short device slot"
        );

        // MAX_SLOTS = 32: 4 existing + 1 roster digest + 27 devices = 32; 28th fails.
        let mut h = v.header.clone(); // has 4 + 1 = 5 slots
        for _ in 0..27 {
            let d = DeviceKeyPair::generate(&mut rng).unwrap();
            h.put_device_slot(&mut rng, &v.keys, d.public()).unwrap();
        }
        assert_eq!(h.slot_count(), 32);
        let extra = DeviceKeyPair::generate(&mut rng).unwrap();
        assert_eq!(
            h.put_device_slot(&mut rng, &v.keys, extra.public()).err(),
            Some(Error::TooManySlots)
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn full_header_with_slots_7_8_hw2fa_and_16_devices_fits_limit() {
        let (mut v, mut rng) = with_verifiers("pw");
        let hw = HwFactorParams {
            prf_salt: [0x11; 32],
            cred_id: vec![0x22; HW_FACTOR_MAX_CRED_ID],
            rp_id: Some("a".repeat(HW_FACTOR_MAX_RP_ID)),
        };
        v.header
            .change_password_with_hw(
                &mut rng,
                &v.keys,
                &Password::new("pw").unwrap(),
                small(),
                &hw,
                &[0x33; 32],
            )
            .unwrap();
        v.header
            .set_roster_digest(
                &v.keys,
                RosterDigest {
                    version: 1,
                    hash: [0x44; 32],
                },
            )
            .unwrap();
        v.header.set_drop_key(&v.keys, 1).unwrap();
        let vk = v.header.set_vault_sign_key(&v.keys, 1).unwrap();
        for _ in 0..16 {
            let d = DeviceKeyPair::generate(&mut rng).unwrap();
            v.header.put_device_slot(&mut rng, &v.keys, d.public()).unwrap();
        }
        assert_eq!(v.header.slot_count(), 24);
        let bytes = v.header.to_bytes();
        assert!(
            bytes.len() <= MAX_HEADER_LEN,
            "24-slot header {} exceeds MAX_HEADER_LEN {}",
            bytes.len(),
            MAX_HEADER_LEN
        );
        let parsed = VaultHeader::parse(bytes.as_bytes()).unwrap();
        assert_eq!(parsed.vault_sign_key(), Some(vk));
        let k = parsed
            .unlock_with_password_and_hw(&Password::new("pw").unwrap(), &[0x33; 32])
            .unwrap();
        assert_eq!(*k.index_key_for_tests(), *v.keys.index_key_for_tests());

        // Swapped slot 8 with a valid header MAC must still be refused on unlock.
        let vk2 = v.keys.vault_sign_public_key(2).unwrap();
        let mut fake = vk2.to_bytes();
        fake[..4].copy_from_slice(&1u32.to_be_bytes());
        let fake_vk = VaultSignPublicKey::from_bytes(&fake).unwrap();
        let mut swapped = parsed.clone();
        swapped
            .put_raw_vault_sign_key_for_tests(&v.keys, &fake_vk)
            .unwrap();
        assert_eq!(
            swapped
                .unlock_with_password_and_hw(&Password::new("pw").unwrap(), &[0x33; 32])
                .err(),
            Some(Error::HeaderTampered)
        );
    }
}
