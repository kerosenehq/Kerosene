//! The client side of an end-to-end encrypted Kerosene vault (FORMAT.md 11),
//! shared by the CLI and the browser (through `kerosene-wasm`): the checked
//! folder tree and its rules, the records feed, ZIP archives, MIME types.
//! No I/O, no clock: callers pass the time.

#![warn(missing_docs)]

mod error;
pub mod feed;
pub mod log;
pub mod media;
pub mod mime;
pub mod model;
pub mod photos;
pub mod search;
pub mod time;
pub mod tree;
pub mod zip;

pub use error::{Error, Result};
pub use log::{
    DropIngest, FullDropIngest, VerifiedDropUpload, apply_drop_upload_to_edit, open_drop_items,
    open_drop_items_with_roster, tree_has_blob, verify_drop_blob_head,
};
pub use model::{BlobRef, DerivativeRef, NodeRow, NodeWrite, Snapshot, Write};
pub use tree::{
    DEFAULT_KEEP_DAYS, DEFAULT_KEEP_VERSIONS, Edit, Entry, MAX_LOG_PAGE_ENTRIES, MAX_LOG_PAGES, NewFile,
    OnConflict, Prepared, Tree, VersionSettings,
};

use getrandom::SysRng;
use rand_core::UnwrapErr;

/// The platform CSPRNG (`getrandom`, or `crypto.getRandomValues` in a browser).
pub fn os_rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}
