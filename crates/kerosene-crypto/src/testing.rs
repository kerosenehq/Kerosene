//! Deterministic constructors for test vectors and fuzzing.
//!
//! Only built with the `insecure-test-params` feature. Production code never
//! enables it: it allows Argon2id parameters below the 256 MiB floor and lets
//! the caller choose values that must otherwise be random.

use crate::header::create_vault_with;
use crate::kdf::KdfParams;
use crate::keys::FileKey;
use crate::recovery::RecoveryKey;
use crate::secret::Key32;
use crate::{BlobId, NewVault, Password, Result, VaultHeader, VaultKeys, WrappedFileKey};

fn key(bytes: &[u8; 32]) -> Result<Key32> {
    let mut k = Key32::zeroed()?;
    k.copy_from_slice(bytes);
    Ok(k)
}

/// Argon2id parameters without the 256 MiB floor (read bounds still apply).
pub fn insecure_params(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<KdfParams> {
    KdfParams::checked(m_cost_kib, t_cost, p_cost)
}

/// The Argon2id parameters of every password slot of `header`, in the order
/// `unlock_with_password` tries them; `None` where they fail to read, which
/// ends that unlock before any later slot runs Argon2id.
pub fn password_slot_params(header: &VaultHeader) -> Vec<Option<KdfParams>> {
    header.all_password_params()
}

/// A file key with chosen bytes.
pub fn file_key(bytes: &[u8; 32]) -> Result<FileKey> {
    Ok(FileKey(key(bytes)?))
}

/// A recovery key with chosen bytes.
pub fn recovery_key(bytes: &[u8; 32]) -> Result<RecoveryKey> {
    Ok(RecoveryKey(key(bytes)?))
}

/// Vault keys derived from a chosen master key.
pub fn vault_keys(vault_id: [u8; 16], master: &[u8; 32]) -> Result<VaultKeys> {
    VaultKeys::derive(vault_id, key(master)?)
}

/// The SQLCipher index key, for checking vectors.
pub fn index_key(keys: &VaultKeys) -> [u8; 32] {
    *keys.index_key_for_tests()
}

/// Wraps a file key with a chosen nonce.
pub fn wrap_file_key(keys: &VaultKeys, key: &FileKey, blob: &BlobId, nonce: [u8; 12]) -> WrappedFileKey {
    keys.wrap_file_key_with_nonce(key, blob, nonce)
}

/// Creates a vault from chosen values.
#[allow(clippy::too_many_arguments)]
pub fn create_vault(
    vault_id: [u8; 16],
    master: &[u8; 32],
    password: &Password,
    params: KdfParams,
    salt: [u8; 16],
    password_nonce: [u8; 12],
    recovery: &[u8; 32],
    recovery_nonce: [u8; 12],
) -> Result<NewVault> {
    create_vault_with(
        vault_id,
        key(master)?,
        password,
        params,
        salt,
        password_nonce,
        recovery_key(recovery)?,
        recovery_nonce,
    )
}

// --- E2EE (FORMAT.md 11) ---------------------------------------------------

/// Every E2EE subkey of FORMAT.md 11.1 derived from a chosen master key,
/// by label, for checking vectors.
pub fn e2ee_subkeys(vault_id: [u8; 16], master: &[u8; 32]) -> Result<Vec<(&'static str, [u8; 32])>> {
    use crate::keys::hkdf32;
    use crate::suite::labels;
    let m = key(master)?;
    let state = hkdf32(&vault_id, &m[..], labels::STATE)?;
    Ok(vec![
        ("meta", *hkdf32(&vault_id, &m[..], labels::META)?),
        ("name_mac", *hkdf32(&vault_id, &m[..], labels::NAME_MAC)?),
        ("state", *state),
        ("state_seal", *hkdf32(&vault_id, &state[..], labels::STATE_SEAL)?),
        ("state_tag", *hkdf32(&vault_id, &state[..], labels::STATE_TAG)?),
        ("server_index", *hkdf32(&vault_id, &m[..], labels::SERVER_INDEX)?),
    ])
}

/// The slot key and `K_auth_pw` one Argon2id run gives, for checking vectors.
pub fn password_keys(params: &crate::PublicParams, password: &Password) -> Result<([u8; 32], [u8; 32])> {
    let k = params.derive(password)?;
    let auth: [u8; 32] = k.auth_key()?.as_slice().try_into().expect("32 bytes");
    Ok((*k.slot_key_for_tests(), auth))
}

/// The slot key and `K_auth_pw` when mixed with a 32-byte hardware 2FA secret
/// (FORMAT.md 14), for checking vectors.
pub fn password_keys_with_hw(
    params: &crate::PublicParams,
    password: &Password,
    hw_secret: &[u8; 32],
) -> Result<([u8; 32], [u8; 32])> {
    let k = params.derive_with_hw(password, hw_secret)?;
    let auth: [u8; 32] = k.auth_key()?.as_slice().try_into().expect("32 bytes");
    Ok((*k.slot_key_for_tests(), auth))
}

/// Seals a record with a chosen nonce.
pub fn seal_record(
    keys: &VaultKeys,
    node: &crate::NodeId,
    record: &crate::Record,
    nonce: [u8; 24],
) -> Result<crate::Ciphertext> {
    keys.seal_record_with_nonce(node, record, nonce)
}

/// Seals the state record with a chosen nonce.
pub fn seal_state(keys: &VaultKeys, state: &crate::VaultState, nonce: [u8; 24]) -> crate::Ciphertext {
    keys.seal_state_with_nonce(state, nonce)
}

/// A state with chosen fields.
pub fn vault_state(counter: u64, digest: crate::StateDigest) -> crate::VaultState {
    crate::VaultState { counter, digest }
}

/// Seals a reload bundle with a chosen nonce.
pub fn seal_session(keys: &VaultKeys, secret: &[u8], nonce: [u8; 24]) -> Result<crate::Ciphertext> {
    keys.seal_session_with_nonce(secret, nonce)
}

// --- Post-quantum device keys (FORMAT.md 13) -------------------------------

/// Builds a [`DeviceKeyPair`] from chosen 160-byte canonical seeds.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn device_keypair(
    device_id: crate::DeviceId,
    seeds: &[u8; crate::DEVICE_SEEDS_LEN],
) -> Result<crate::DeviceKeyPair> {
    let mut buf = crate::secret::SecretBuf::new(crate::DEVICE_SEEDS_LEN)?;
    buf.extend_from_slice(seeds)?;
    crate::DeviceKeyPair::from_seeds(device_id, buf)
}

/// Seals a `device.key` file with chosen salt and nonce.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn seal_device_keyfile(
    pair: &crate::DeviceKeyPair,
    passphrase: &Password,
    params: KdfParams,
    salt: [u8; 16],
    nonce: [u8; 24],
) -> Result<crate::Ciphertext> {
    pair.seal_keyfile_with(passphrase, params, salt, nonce)
}

/// Adds a type-4 device slot with chosen ephemeral X25519 key, ML-KEM seed and AEAD nonce.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn put_device_slot(
    header: &mut crate::VaultHeader,
    keys: &VaultKeys,
    device: &crate::DevicePublicKey,
    eph_sk_x: &[u8; 32],
    ml_seed: &[u8; 32],
    nonce: [u8; 12],
) -> Result<()> {
    header.put_device_slot_with(keys, device, eph_sk_x, ml_seed, nonce)
}

/// Seals a device roster with a chosen nonce.
pub fn seal_roster(
    keys: &VaultKeys,
    roster: &crate::DeviceRoster,
    nonce: [u8; 24],
) -> Result<(crate::Ciphertext, crate::RosterDigest)> {
    keys.seal_roster_with_nonce(roster, nonce)
}

// --- Drop box and device log (FORMAT.md 16) --------------------------------

/// Seals a drop item deterministically from chosen ephemeral X25519 secret,
/// ML-KEM encapsulation seed, and AEAD nonce.
#[allow(clippy::too_many_arguments)]
pub fn seal_drop(
    vault_id: &[u8; 16],
    public: &crate::DropPublicKey,
    kind: crate::DropKind,
    payload: &[u8],
    eph_sk_x: &[u8; 32],
    ml_seed: &[u8; 32],
    nonce: [u8; 24],
) -> Result<crate::Ciphertext> {
    crate::drop::seal_drop_with(vault_id, public, kind, payload, eph_sk_x, ml_seed, nonce)
}

/// Signs and seals a kind-2 drop upload item deterministically for vectors.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(clippy::too_many_arguments)]
pub fn seal_drop_upload(
    vault_id: &[u8; 16],
    public: &crate::DropPublicKey,
    uploader: &crate::DeviceKeyPair,
    upload: &crate::DropUpload,
    eph_sk_x: &[u8; 32],
    ml_seed: &[u8; 32],
    nonce: [u8; 24],
) -> Result<crate::Ciphertext> {
    let payload = crate::drop::encode_signed_drop_upload(vault_id, uploader, upload)?;
    crate::drop::seal_drop_with(
        vault_id,
        public,
        crate::DropKind::FileUpload,
        payload.as_slice(),
        eph_sk_x,
        ml_seed,
        nonce,
    )
}

/// Replaces slot 7 with arbitrary bytes and recomputes `header_mac`, to test
/// that unlocking clients still refuse a MAC-valid header whose slot 7 does
/// not match the master-key-derived drop key.
pub fn put_raw_drop_key(
    header: &mut crate::VaultHeader,
    keys: &VaultKeys,
    public: &crate::DropPublicKey,
) -> Result<()> {
    header.put_raw_drop_key_for_tests(keys, public)
}

/// Removes slot 7 and recomputes `header_mac`, for testing slot 7 installation
/// (FORMAT.md 16.2).
pub fn remove_drop_key(header: &mut crate::VaultHeader, keys: &VaultKeys) -> Result<bool> {
    header.remove_drop_key_for_tests(keys)
}

// --- Signed online backups (FORMAT.md 17) ----------------------------------

/// Replaces slot 8 with arbitrary bytes and recomputes `header_mac`, to test
/// that unlocking clients still refuse a MAC-valid header whose slot 8 does
/// not match the master-key-derived vault signing key.
pub fn put_raw_vault_sign_key(
    header: &mut crate::VaultHeader,
    keys: &VaultKeys,
    public: &crate::VaultSignPublicKey,
) -> Result<()> {
    header.put_raw_vault_sign_key_for_tests(keys, public)
}

/// Removes slot 8 and recomputes `header_mac`, for testing slot 8 installation
/// (FORMAT.md 17.2).
pub fn remove_vault_sign_key(header: &mut crate::VaultHeader, keys: &VaultKeys) -> Result<bool> {
    header.remove_vault_sign_key_for_tests(keys)
}
