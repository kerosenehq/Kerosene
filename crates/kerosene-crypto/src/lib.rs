//! Kerosene cryptographic primitives: key hierarchy, keyslots, and chunked AEAD.
//!
//! `docs/FORMAT.md` is the normative description; this crate implements it.
//!
//! - No I/O and no async. Randomness and clocks come from the caller, so the
//!   crate builds unchanged for `wasm32-unknown-unknown`.
//! - Keys and plaintext live in locked, wipe-on-drop memory ([`secret`]).
//!   Secret types implement neither `Debug` nor `Display` nor `Clone`.
//! - Only this crate can construct a [`Ciphertext`]. Storage layers accept
//!   that type for writes, so plaintext cannot reach a file without a
//!   compile error.

#![forbid(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

#[cfg(not(any(target_os = "linux", target_os = "android", target_arch = "wasm32")))]
compile_error!("kerosene-crypto supports Linux, Android, and wasm32 for the browser build, only");

mod aead;
mod backup;
mod ciphertext;
mod device;
mod drop;
mod e2ee;
mod error;
mod header;
mod kdf;
mod keys;
mod passphrase;
mod pq;
#[cfg(any(target_arch = "wasm32", all(test, kerosene_pq_c_host)))]
mod pq_wasm;
mod record;
mod recovery;
pub mod secret;
mod stream;
mod suite;

#[cfg(feature = "insecure-test-params")]
pub mod testing;

pub use backup::{
    BACKUP_MANIFEST_LEN, BACKUP_MANIFEST_VERSION, BackupManifest, VAULT_SIGN_KEY_BODY_LEN, VaultSignKeyPair,
    VaultSignPublicKey, backup_manifest_message, hash_blob_list,
};
pub use ciphertext::Ciphertext;
pub use device::{
    DEVICE_KEYFILE_LEN, DEVICE_PUBLIC_LEN, DEVICE_SEEDS_LEN, DeviceId, DevicePublicKey, DeviceRole,
    DeviceRoster, DeviceRosterEntry, ED25519_PK_LEN, ED25519_SIG_LEN, HYBRID_SIG_LEN, HybridSignature,
    MAX_ROSTER_BODY, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN, ML_KEM_768_CT_LEN, ML_KEM_768_PK_LEN, PanicAction,
    RosterDigest, X25519_PK_LEN, check_device_name, check_panic_target, check_sealed_roster,
    drop_upload_message, verify_drop_upload_raw,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use device::{
    DeviceKeyPair, panic_message, verify_drop_auth_raw, verify_panic_raw, verify_unlock_challenge_raw,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use drop::seal_drop_upload;
pub use drop::{
    DROP_BODY_STEP, DROP_ITEM_PREFIX_LEN, DROP_KEY_BODY_LEN, DROP_UPLOAD_VERSION, DROP_VERSION, DropKeyPair,
    DropKind, DropPublicKey, DropUpload, DropUploadReject, LOG_ENTRY_LEN, LogEntry, LogEvent, MAX_DROP_BODY,
    MAX_DROP_ITEM_LEN, MAX_LOG_PAGE_ENTRIES, MIN_DROP_ITEM_LEN, OpenedDrop, check_sealed_drop_item,
    decode_log_entries, drop_reject_reason, encode_log_entries, lock_reason, open_drop,
    parse_drop_upload_payload, seal_drop, verify_drop_upload_payload,
};
pub use e2ee::{SEAL_OVERHEAD, SESSION_BUNDLE_LEN, STATE_LEN, StateDigest, VaultState};
pub use error::{Error, Result};
pub use header::{
    AuthTarget, HwFactorParams, NewVault, PasswordKeys, PublicParams, VaultHeader, create_vault,
};
pub use kdf::{KdfParams, Password};
pub use keys::{BlobId, FileKey, VaultKeys, WrappedFileKey, sqlcipher_key_of};
pub use passphrase::{PASSPHRASE_WORDS, WEAK_BITS, estimate_bits, generate_passphrase};
pub use record::{MediaKind, NodeId, NodeKind, Record, Role, check_name};
pub use recovery::{RecoveryKey, RecoveryPhrase};
pub use stream::{
    BLOB_HEADER_LEN, BlobDecryptor, BlobEncryptor, BlobLayout, CHUNK_SIZE, SEALED_CHUNK_SIZE, TAG_LEN,
    blob_file_len, check_blob_header, decrypt_blob, decrypt_blob_exact, padme,
};
pub use suite::SuiteId;
