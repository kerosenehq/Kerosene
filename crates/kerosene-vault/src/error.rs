use core::fmt;

/// Vault errors. None of them carries a file name, path inside the vault or
/// any other user data, so they are safe to log.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A cryptographic failure: wrong password, tampered data, locked memory.
    Crypto(kerosene_crypto::Error),
    /// An I/O error, with a fixed description of what was being done.
    Io {
        /// What failed, for example "write staging file".
        context: &'static str,
        /// The underlying error (errno only, no path).
        source: std::io::Error,
    },
    /// An error from the index database.
    Db(rusqlite::Error),
    /// Another Kerosene process holds this vault.
    Busy,
    /// Root refused an offline command: the vault's owner (this uid) has
    /// processes running, e.g. the service.
    OwnerBusy(u32),
    /// The directory is not a Kerosene vault.
    NotAVault,
    /// The target directory already exists and is not empty.
    NotEmpty,
    /// A file or folder name is not allowed.
    InvalidName(&'static str),
    /// No such node.
    NotFound,
    /// The node is of the wrong kind for this operation.
    WrongKind,
    /// The vault is damaged in a way that needs attention.
    Corrupt(&'static str),
    /// The index was written by a newer Kerosene.
    SchemaTooNew(u32),
    /// A backup target belongs to another vault.
    VaultMismatch,
    /// The operation was refused to protect the vault or the no-plaintext rule.
    Refused(&'static str),
    /// Only photos and videos (by [`crate::media::media_type`]) may be in
    /// the Photos root.
    NotMedia,
    /// The write was built on an older change number than the server's
    /// (which it carries): reload and try again.
    Conflict(u64),
    /// The index does not open with this key.
    WrongIndexKey,
    /// What the server (or the disk) holds failed a client check: records,
    /// name tags or blob bindings were changed, replayed or swapped.
    Tampered(&'static str),
    /// Drop-box storage quota exceeded (`--drop-quota`).
    QuotaExceeded,
    /// The newest backup snapshot (this counter) was taken by the server on
    /// a schedule and still waits for a key holder to sign it. Normal between
    /// a scheduled snapshot and the next unlock, but it cannot be trusted yet.
    BackupNotSigned(u64),
}

/// Result type of this crate.
pub type Result<T> = core::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Crypto(e) => write!(f, "{e}"),
            Error::Io { context, source } => write!(f, "{context}: {source}"),
            Error::Db(e) => write!(f, "index database: {e}"),
            Error::Busy => f.write_str("the vault is in use by another Kerosene process"),
            Error::OwnerBusy(uid) => write!(
                f,
                "refusing to run as root while the vault's owner (uid {uid}) has processes running; \
                 stop the service first (sudo systemctl stop kerosene)"
            ),
            Error::NotAVault => f.write_str("not a Kerosene vault (no vault.header)"),
            Error::NotEmpty => f.write_str("target directory exists and is not empty"),
            Error::InvalidName(why) => write!(f, "invalid name: {why}"),
            Error::NotFound => f.write_str("not found"),
            Error::WrongKind => f.write_str("wrong kind of node (file vs folder)"),
            Error::Corrupt(what) => write!(f, "vault damaged: {what}"),
            Error::SchemaTooNew(v) => write!(f, "index schema {v} is newer than this Kerosene supports"),
            Error::VaultMismatch => f.write_str("target holds a different vault"),
            Error::Refused(why) => write!(f, "refused: {why}"),
            Error::NotMedia => f.write_str("not a photo or video: Photos takes only photos and videos"),
            Error::Conflict(seq) => write!(f, "the vault changed meanwhile (now at change {seq}); try again"),
            Error::WrongIndexKey => f.write_str("the index does not open with this vault's key"),
            Error::Tampered(what) => write!(f, "refused: the stored vault failed a check: {what}"),
            Error::QuotaExceeded => f.write_str("drop-box storage quota exceeded"),
            Error::BackupNotSigned(n) => write!(
                f,
                "backup snapshot #{n} is not signed yet: unlock the vault in a browser to sign it, then verify again"
            ),
        }
    }
}

impl std::error::Error for Error {}

impl From<kerosene_crypto::Error> for Error {
    fn from(e: kerosene_crypto::Error) -> Self {
        Error::Crypto(e)
    }
}

impl From<kerosene_client::Error> for Error {
    fn from(e: kerosene_client::Error) -> Self {
        use kerosene_client::Error as C;
        match e {
            C::Crypto(e) => Error::Crypto(e),
            C::InvalidName(why) => Error::InvalidName(why),
            C::NotFound => Error::NotFound,
            C::WrongKind => Error::WrongKind,
            C::Refused(why) => Error::Refused(why),
            C::NotMedia => Error::NotMedia,
            C::Tampered(what) => Error::Tampered(what),
            C::Corrupt(what) => Error::Corrupt(what),
            _ => Error::Corrupt("unexpected client error"),
        }
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Db(e)
    }
}

/// Adds a fixed context to I/O errors.
pub(crate) trait IoContext<T> {
    fn ctx(self, context: &'static str) -> Result<T>;
}

impl<T> IoContext<T> for std::io::Result<T> {
    fn ctx(self, context: &'static str) -> Result<T> {
        self.map_err(|source| Error::Io { context, source })
    }
}
