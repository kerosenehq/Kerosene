//! Error types exposed over UniFFI. Never carry secret keys or file names.

/// Errors returned by `kerosene-mobile`.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MobileError {
    /// No server has been paired yet.
    #[error("no server is paired yet")]
    NotPaired,
    /// The server's CA certificate did not match the scanned fingerprint.
    #[error("certificate fingerprint mismatch: {detail}")]
    UntrustedCertificate {
        /// Public failure detail (no secrets).
        detail: String,
    },
    /// Wrong password, recovery phrase or device key.
    #[error("wrong credentials")]
    BadCredentials,
    /// Rate limited by the server.
    #[error("too many attempts, wait a moment")]
    RateLimited,
    /// The server sent records, blobs, roster or parameters that failed verification.
    #[error("server data failed verification: {detail}")]
    Tampered {
        /// Fixed description of the failed check.
        detail: String,
    },
    /// The server showed an older vault state or roster than this device has seen.
    #[error("rollback detected: {detail}")]
    Rollback {
        /// Fixed description of the rollback.
        detail: String,
    },
    /// The server offered Argon2id parameters weaker than the floor or anchor.
    #[error("server offered weaker password-hashing parameters")]
    WeakerParams,
    /// Vault is locked; unlock first.
    #[error("vault is locked")]
    Locked,
    /// Item or folder was not found.
    #[error("not found")]
    NotFound,
    /// Name conflict or concurrent write conflict.
    #[error("conflict: {detail}")]
    Conflict {
        /// Conflict description.
        detail: String,
    },
    /// Network or TLS transport failure.
    #[error("network error: {detail}")]
    Network {
        /// Transport error summary.
        detail: String,
    },
    /// Invalid user input or malformed QR/anchor.
    #[error("invalid input: {detail}")]
    InvalidInput {
        /// Validation reason.
        detail: String,
    },
    /// Internal or local I/O error.
    #[error("internal error: {detail}")]
    Internal {
        /// Non-secret error summary.
        detail: String,
    },
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, MobileError>;

impl From<kerosene_crypto::Error> for MobileError {
    fn from(e: kerosene_crypto::Error) -> Self {
        use kerosene_crypto::Error as E;
        match e {
            E::BadCredentials | E::SignatureInvalid => MobileError::BadCredentials,
            E::Rollback | E::RosterRollback => MobileError::Rollback {
                detail: e.to_string(),
            },
            E::WeakerParams => MobileError::WeakerParams,
            E::HeaderTampered | E::StateMismatch | E::RosterMismatch | E::Decrypt => MobileError::Tampered {
                detail: e.to_string(),
            },
            E::PasswordLength | E::RecoveryPhrase(_) | E::Malformed(_) | E::KdfParams(_) => {
                MobileError::InvalidInput {
                    detail: e.to_string(),
                }
            }
            other => MobileError::Internal {
                detail: other.to_string(),
            },
        }
    }
}

impl From<kerosene_client::Error> for MobileError {
    fn from(e: kerosene_client::Error) -> Self {
        match e {
            kerosene_client::Error::Crypto(c) => MobileError::from(c),
            kerosene_client::Error::Tampered(msg) => MobileError::Tampered {
                detail: msg.to_owned(),
            },
            kerosene_client::Error::NotFound => MobileError::NotFound,
            kerosene_client::Error::Refused(msg) => {
                if msg.contains("already exists") {
                    MobileError::Conflict {
                        detail: msg.to_owned(),
                    }
                } else {
                    MobileError::InvalidInput {
                        detail: msg.to_owned(),
                    }
                }
            }
            kerosene_client::Error::InvalidName(msg) => MobileError::InvalidInput {
                detail: msg.to_owned(),
            },
            kerosene_client::Error::WrongKind | kerosene_client::Error::NotMedia => {
                MobileError::InvalidInput {
                    detail: e.to_string(),
                }
            }
            kerosene_client::Error::Corrupt(msg) => MobileError::Tampered {
                detail: msg.to_owned(),
            },
            other => MobileError::Internal {
                detail: other.to_string(),
            },
        }
    }
}
