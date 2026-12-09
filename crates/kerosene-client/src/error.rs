use core::fmt;

/// Client errors. None of them carries a name or any other user data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A cryptographic failure: wrong key, a record that does not open, a
    /// state that does not match, a rollback.
    Crypto(kerosene_crypto::Error),
    /// A file or folder name is not allowed.
    InvalidName(&'static str),
    /// No such node.
    NotFound,
    /// The node is of the wrong kind for this operation.
    WrongKind,
    /// Refused by a tree rule.
    Refused(&'static str),
    /// Only photos and videos may be in the Photos root.
    NotMedia,
    /// What the server holds failed a client check: records, name tags or
    /// blob bindings were changed, replayed or swapped.
    Tampered(&'static str),
    /// Data that does not follow the format (a feed, a ZIP request).
    Corrupt(&'static str),
}

/// Result type of this crate.
pub type Result<T> = core::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Crypto(e) => write!(f, "{e}"),
            Error::InvalidName(why) => write!(f, "invalid name: {why}"),
            Error::NotFound => f.write_str("not found"),
            Error::WrongKind => f.write_str("wrong kind of item (file vs folder)"),
            Error::Refused(why) => write!(f, "refused: {why}"),
            Error::NotMedia => f.write_str("not a photo or video: Photos takes only photos and videos"),
            Error::Tampered(what) => write!(f, "refused: the server's data failed a check: {what}"),
            Error::Corrupt(what) => write!(f, "malformed data: {what}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<kerosene_crypto::Error> for Error {
    fn from(e: kerosene_crypto::Error) -> Self {
        Error::Crypto(e)
    }
}
