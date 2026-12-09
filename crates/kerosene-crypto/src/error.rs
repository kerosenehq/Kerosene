use core::fmt;

/// Errors from `kerosene-crypto`. None of them carries secret data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Input does not follow the format: the static string names the rule.
    Malformed(&'static str),
    /// A format version this build does not implement.
    UnsupportedVersion,
    /// A suite ID this build does not implement.
    UnsupportedSuite,
    /// Authentication failed: wrong key, or the data was modified.
    Decrypt,
    /// No keyslot opened with the given password or recovery key.
    BadCredentials,
    /// A keyslot opened but the header MAC did not verify.
    HeaderTampered,
    /// Argon2id parameters out of the allowed range.
    KdfParams(&'static str),
    /// Argon2id itself failed.
    Kdf,
    /// Memory could not be locked and the lock policy requires it.
    MemoryLock,
    /// Allocation of locked memory failed.
    OutOfMemory,
    /// The password is empty or longer than 1024 bytes after normalization.
    PasswordLength,
    /// A recovery phrase is malformed or its checksum is wrong.
    RecoveryPhrase(&'static str),
    /// A fixed-capacity secret buffer is too small.
    Capacity,
    /// A chunk counter would overflow.
    TooLarge,
    /// The records the server sent do not match the sealed vault state:
    /// one was replayed, dropped, added or moved (FORMAT.md 11.7).
    StateMismatch,
    /// The server showed an older vault state than this client has seen.
    Rollback,
    /// Public KDF parameters below the floor or below what this client has
    /// seen for the vault (FORMAT.md 11.4).
    WeakerParams,
    /// A hybrid signature failed Ed25519 or ML-DSA-65 verification (FORMAT.md 13.6).
    SignatureInvalid,
    /// The vault header already has the maximum number of keyslots (32).
    TooManySlots,
    /// The sealed device roster does not match the vault header's roster digest
    /// (FORMAT.md 13.5).
    RosterMismatch,
    /// The server showed an older device roster version than this client has seen.
    RosterRollback,
}

/// Result type of this crate.
pub type Result<T> = core::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed(what) => write!(f, "malformed data: {what}"),
            Error::UnsupportedVersion => f.write_str("unsupported format version"),
            Error::UnsupportedSuite => f.write_str("unsupported algorithm suite"),
            Error::Decrypt => f.write_str("decryption failed: wrong key or modified data"),
            Error::BadCredentials => f.write_str("wrong password or recovery key"),
            Error::HeaderTampered => f.write_str("vault header failed authentication"),
            Error::KdfParams(what) => write!(f, "invalid Argon2id parameters: {what}"),
            Error::Kdf => f.write_str("Argon2id failed"),
            Error::MemoryLock => f.write_str(
                "could not lock memory (raise RLIMIT_MEMLOCK, e.g. LimitMEMLOCK= in the systemd unit)",
            ),
            Error::OutOfMemory => f.write_str("out of memory for locked buffers"),
            Error::PasswordLength => f.write_str("password must be 1 to 1024 bytes"),
            Error::RecoveryPhrase(what) => write!(f, "invalid recovery phrase: {what}"),
            Error::Capacity => f.write_str("secret buffer capacity exceeded"),
            Error::TooLarge => f.write_str("blob too large"),
            Error::StateMismatch => f.write_str(
                "the server's records do not match the vault state: they were replayed, dropped or changed",
            ),
            Error::Rollback => {
                f.write_str("the server showed an older vault state than this device has seen")
            }
            Error::WeakerParams => {
                f.write_str("the server offered weaker password-hashing parameters than this vault uses")
            }
            Error::SignatureInvalid => f.write_str("hybrid signature verification failed"),
            Error::TooManySlots => f.write_str("vault header already has the maximum number of keyslots"),
            Error::RosterMismatch => {
                f.write_str("the device roster does not match the vault header's authenticated digest")
            }
            Error::RosterRollback => {
                f.write_str("the server showed an older device roster than this device has seen")
            }
        }
    }
}

impl std::error::Error for Error {}
