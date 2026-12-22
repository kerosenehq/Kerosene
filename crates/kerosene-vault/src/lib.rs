//! The Kerosene vault, end-to-end encrypted: one directory holding only
//! ciphertext, and a server that holds no key to read it.
//!
//! ```text
//! kerosene-data/
//!   vault.header    keyslots, verifier slots and header MAC (docs/FORMAT.md 4, 11.3)
//!   vault.lock      empty; flock'ed by the process using the vault
//!   index.db        SQLCipher under K_server: sealed records, name tags, blob IDs
//!   blobs/ab/cd/..  one encrypted file per blob, random 128-bit name
//!   staging/        blobs being written or uploaded, already ciphertext
//! ```
//!
//! Two sides, as in docs/FORMAT.md section 11:
//!
//! - [`Store`]: what a server can do with `K_server` alone. It stores and
//!   serves ciphertext, orders writes and enforces name-tag uniqueness and
//!   blob ownership.
//! - [`Tree`] and [`Edit`] (from `kerosene-client`, shared with the
//!   browser): what a client does with the full keys. It opens
//!   records, checks them against the sealed state, applies the folder-tree
//!   rules and seals every change.
//!
//! [`Vault`] joins both for the CLI. Errors carry no names or paths.

#![warn(missing_docs)]

mod backup;
mod blobs;
pub mod devices;
pub mod drop;
mod error;
mod export;
pub mod fsutil;
mod import;
mod photos_import;
mod schema;
pub mod seen;
pub mod store;
mod tz;
mod vault;
mod verify;

pub use backup::{
    BackupGeneration, BackupReport, BackupVerifyOptions, BackupVerifyReport, DEFAULT_KEEP_GENERATIONS,
    MANIFEST_FILE, MANIFEST_SIG_FILE, RestoreOptions, RestoreReport, SNAPSHOTS_DIR, backup,
    backup_store_online, backup_with_keep, list_generations, pending_manifests, prune_generations,
    read_generation_for_signing, restore_backup, sign_pending_generation, verify_backup, write_remote_backup,
};
pub use blobs::{BlobReader, BlobStore, BlobWriter, StagedBlob, StagingFile};
pub use devices::{DeviceAuthEntry, add_blocked, read_auth_table, read_blocked, read_roster, remove_blocked};
pub use drop::{
    DEFAULT_DROP_QUOTA, DROP_DIR, DROP_MAX_BYTES, DROP_MAX_ITEMS, DropBlobStore, DropBlobWriter, DropMeta,
    DropStore, DropUploadMeta, OVERFLOW_ID,
};
pub use error::{Error, Result};
pub use export::{ExportOptions, ExportReport, export, export_all, export_all_with, export_with};
pub use import::{ImportOptions, ImportReport, import, import_many};
pub use kerosene_client::{DropIngest, Edit, Entry, NewFile, OnConflict, Tree, media, tree};
pub use store::{Store, Write};
pub use tz::{TimeZoneInfo, init_local_zone, utc_secs_to_local_wall_ms};
pub use vault::{OpenOptions, Unlock, Vault, os_rng, read_header};
pub use verify::{VerifyReport, verify};
