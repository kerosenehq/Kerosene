use crate::{Error, Result};

/// A 16-bit algorithm suite identifier (FORMAT.md section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SuiteId(u16);

impl SuiteId {
    /// Suite 1: Argon2id, HKDF-SHA-256, ChaCha20-Poly1305, HMAC-SHA-256, STREAM 64 KiB.
    pub const SUITE_1: SuiteId = SuiteId(1);

    /// Accepts only suites this build implements.
    pub fn from_u16(value: u16) -> Result<Self> {
        match value {
            1 => Ok(SuiteId(1)),
            _ => Err(Error::UnsupportedSuite),
        }
    }

    /// The raw value.
    pub const fn get(self) -> u16 {
        self.0
    }

    pub(crate) const fn to_be_bytes(self) -> [u8; 2] {
        self.0.to_be_bytes()
    }
}

/// Suite 1 labels (FORMAT.md sections 3 to 7).
pub(crate) mod labels {
    pub const INDEX: &[u8] = b"kerosene/suite1/index";
    pub const FILE_KEY_WRAP: &[u8] = b"kerosene/suite1/file-key-wrap";
    pub const HEADER_MAC: &[u8] = b"kerosene/suite1/header-mac";
    pub const SLOT_PASSWORD: &[u8] = b"kerosene/suite1/slot/password";
    pub const SLOT_RECOVERY: &[u8] = b"kerosene/suite1/slot/recovery";
    pub const PAYLOAD: &[u8] = b"kerosene/suite1/payload";
    // E2EE (FORMAT.md 11.1).
    pub const META: &[u8] = b"kerosene/suite1/meta";
    pub const NAME_MAC: &[u8] = b"kerosene/suite1/name-mac";
    pub const STATE: &[u8] = b"kerosene/suite1/state";
    pub const SERVER_INDEX: &[u8] = b"kerosene/suite1/server-index";
    pub const STATE_SEAL: &[u8] = b"kerosene/suite1/state/seal";
    pub const STATE_TAG: &[u8] = b"kerosene/suite1/state/tag";
    pub const SLOT_PASSWORD_AUTH: &[u8] = b"kerosene/suite1/slot/password-auth";
    pub const SLOT_RECOVERY_AUTH: &[u8] = b"kerosene/suite1/slot/recovery-auth";
    pub const SESSION: &[u8] = b"kerosene/suite1/session";
    // Post-quantum device keys (FORMAT.md 13).
    pub const DEVICE_FP: &[u8] = b"kerosene/suite1/device-fp\0";
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const DEVICE_KEYFILE: &[u8] = b"kerosene/suite1/device-keyfile";
    pub const KEM_X25519_MLKEM768: &[u8] = b"kerosene/suite1/kem-x25519-mlkem768\0";
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const SLOT_DEVICE: &[u8] = b"kerosene/suite1/slot/device";
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const DEVICE_AUTH: &[u8] = b"kerosene/suite1/device-auth\0";
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const SYNC_MANIFEST: &[u8] = b"kerosene/suite1/sync-manifest\0";
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const PANIC: &[u8] = b"kerosene/suite1/panic\0";
    // Optional hardware second factor (FORMAT.md 14).
    pub const HW2FA_MIX: &[u8] = b"kerosene/suite1/hw2fa-mix";
    // Drop box and device log (FORMAT.md 16).
    pub const DROP: &[u8] = b"kerosene/suite1/drop";
    pub const DROP_ITEM: &[u8] = b"kerosene/suite1/drop-item";
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const DROP_AUTH: &[u8] = b"kerosene/suite1/drop-auth\0";
    pub const DROP_UPLOAD: &[u8] = b"kerosene/suite1/drop-upload\0";
    // Signed online backups (FORMAT.md 17).
    pub const VAULT_SIGN: &[u8] = b"kerosene/suite1/vault-sign";
    pub const BACKUP_MANIFEST: &[u8] = b"kerosene/suite1/backup-manifest\0";
}
