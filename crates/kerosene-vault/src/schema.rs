//! The E2EE index: SQLCipher keyed with `K_server` (FORMAT.md 8 and 11.1),
//! schema version 6.
//!
//! The server sees only what it needs to store blobs and order changes:
//! node IDs, change numbers, name tags, sealed records, blob IDs, wrapped
//! file keys and blob file lengths. Names, the folder tree, sizes, times and
//! media details are inside the sealed records.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use kerosene_crypto::secret::SecretBuf;
use rusqlite::{Connection, OpenFlags};

use crate::error::IoContext;
use crate::fsutil::{VaultOwner, create_private_owned, ensure_file_owner_nofollow, reject_symlink_if_exists};
use crate::{Error, Result};

const SQLITE_SIDE_SUFFIXES: [&str; 3] = ["-wal", "-shm", "-journal"];

pub(crate) fn side_file_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(db_path.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

/// Records which SQLite side files already existed before opening the database
/// so we never silently repair pre-existing broken side files.
pub(crate) fn pre_existing_side_files(db_path: &Path, owner: Option<VaultOwner>) -> [bool; 3] {
    if owner.is_none() {
        return [false; 3];
    }
    SQLITE_SIDE_SUFFIXES.map(|s| fs::symlink_metadata(side_file_path(db_path, s)).is_ok())
}

/// Ensures any SQLite side file created after open matches `owner` via
/// `O_NOFOLLOW` + `fchown`. Pre-existing side files are left untouched.
pub(crate) fn ensure_side_files_owner(
    db_path: &Path,
    owner: Option<VaultOwner>,
    preexisting: [bool; 3],
) -> Result<()> {
    let Some(owner) = owner else {
        return Ok(());
    };
    for (suffix, &was_present) in SQLITE_SIDE_SUFFIXES.iter().zip(&preexisting) {
        if was_present {
            continue;
        }
        ensure_file_owner_nofollow(&side_file_path(db_path, suffix), owner)?;
    }
    Ok(())
}

/// Index database schema version.
pub const SCHEMA_VERSION: u32 = 6;

const SCHEMA_V6: &str = "
CREATE TABLE nodes (
    id          BLOB PRIMARY KEY CHECK (length(id) = 16),
    seq         INTEGER NOT NULL,
    name_tag    BLOB NOT NULL UNIQUE CHECK (length(name_tag) = 32),
    record      BLOB NOT NULL CHECK (length(record) BETWEEN 298 AND 4138),
    blob_id     BLOB UNIQUE CHECK (blob_id IS NULL OR length(blob_id) = 16),
    file_key    BLOB CHECK (file_key IS NULL OR length(file_key) = 62),
    blob_len    INTEGER,
    needs_media INTEGER NOT NULL DEFAULT 0 CHECK (needs_media IN (0, 1)),
    CHECK ((blob_id IS NULL) = (file_key IS NULL) AND (blob_id IS NULL) = (blob_len IS NULL))
) WITHOUT ROWID;
CREATE INDEX nodes_seq ON nodes(seq);
CREATE INDEX nodes_media ON nodes(needs_media) WHERE needs_media = 1;
CREATE TABLE derivatives (
    node_id  BLOB NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    kind     INTEGER NOT NULL CHECK (kind IN (1, 2)),
    blob_id  BLOB NOT NULL UNIQUE CHECK (length(blob_id) = 16),
    file_key BLOB NOT NULL CHECK (length(file_key) = 62),
    blob_len INTEGER NOT NULL,
    PRIMARY KEY (node_id, kind)
) WITHOUT ROWID;
CREATE TABLE deleted (
    id  BLOB PRIMARY KEY CHECK (length(id) = 16),
    seq INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX deleted_seq ON deleted(seq);
CREATE TABLE state (
    one    INTEGER PRIMARY KEY CHECK (one = 1),
    seq    INTEGER NOT NULL,
    record BLOB NOT NULL
);
CREATE TABLE uploads (
    id         BLOB PRIMARY KEY CHECK (length(id) = 16),
    blob_id    BLOB NOT NULL UNIQUE CHECK (length(blob_id) = 16),
    length     INTEGER NOT NULL,
    received   INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    touched_at INTEGER NOT NULL
);
";

/// Runs SQLite's and SQLCipher's process-wide initialization to completion
/// before the first connection opens. SQLite marks itself initialized and
/// only then, outside its mutex, runs SQLCipher's initialization; a thread
/// opening its first connection in that window is told SQLite is ready, and
/// SQLCipher refuses its key with SQLITE_ERROR ("not an error"). Every
/// connection this crate opens waits here first, so none can enter that
/// window.
pub(crate) fn initialize() -> Result<()> {
    static INIT: std::sync::OnceLock<std::ffi::c_int> = std::sync::OnceLock::new();
    // SAFETY: sqlite3_initialize takes no arguments and is safe to call
    // from any thread.
    let rc = *INIT.get_or_init(|| unsafe { rusqlite::ffi::sqlite3_initialize() });
    if rc != rusqlite::ffi::SQLITE_OK {
        return Err(Error::Db(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rc),
            Some("SQLCipher failed to initialize".into()),
        )));
    }
    Ok(())
}

/// Passes a key statement value (`x'<hex>'`) straight from locked memory
/// to SQLCipher, instead of formatting it into a `PRAGMA key` string on the
/// unlocked heap.
pub(crate) fn apply_raw_key(conn: &Connection, key: &SecretBuf) -> Result<()> {
    // Return key mismatches as regular errors without SQLCipher stderr noise.
    let _ = conn.execute_batch("PRAGMA cipher_log_level = NONE;");
    // SAFETY: the handle is valid while `conn` lives; SQLCipher copies the
    // key bytes before returning.
    let rc = unsafe {
        rusqlite::ffi::sqlite3_key_v2(
            conn.handle(),
            c"main".as_ptr(),
            key.as_slice().as_ptr().cast(),
            key.len() as i32,
        )
    };
    if rc != rusqlite::ffi::SQLITE_OK {
        // Keep SQLite's code and message: with SQLCipher's log off they are
        // the only trace of why the key was refused.
        // SAFETY: sqlite3_errmsg returns a NUL-terminated string owned by
        // the connection, valid until its next call; it is copied at once.
        let msg = unsafe { std::ffi::CStr::from_ptr(rusqlite::ffi::sqlite3_errmsg(conn.handle())) }
            .to_string_lossy()
            .into_owned();
        return Err(Error::Db(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rc),
            Some(format!("SQLCipher rejected the key: {msg}")),
        )));
    }
    Ok(())
}

/// The pragmas of FORMAT.md section 8. `cipher_memory_security` stays OFF:
/// when ON it mlocks every SQLite allocation against RLIMIT_MEMLOCK and
/// munlocks whole pages on free; process-wide `mlockall` locks SQLite's heap
/// instead.
pub(crate) fn configure(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "PRAGMA cipher_compatibility = 4;
         PRAGMA temp_store = MEMORY;
         PRAGMA cache_size = -65536;
         PRAGMA secure_delete = ON;
         PRAGMA foreign_keys = ON;
         PRAGMA locking_mode = EXCLUSIVE;",
    )?;
    // Fails here, on the first page read, if the key is wrong.
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
        .map_err(|_| Error::WrongIndexKey)?;
    // WAL under EXCLUSIVE locking keeps the WAL index in heap memory: no -shm file.
    let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
    if mode != "wal" {
        return Err(Error::Corrupt("could not enable WAL"));
    }
    conn.execute_batch("PRAGMA synchronous = FULL;")?;
    Ok(())
}

/// Opens the E2EE index at `path` with `K_server` (32 raw bytes). With
/// `create`, a missing file becomes an empty index of schema 6.
pub(crate) fn open(
    path: &Path,
    server_key: &[u8],
    create: bool,
    owner: Option<VaultOwner>,
) -> Result<Connection> {
    let key: &[u8; 32] = server_key
        .try_into()
        .map_err(|_| Error::Refused("the index key must be 32 bytes"))?;
    if owner.is_some() {
        reject_symlink_if_exists(path)?;
        for suffix in SQLITE_SIDE_SUFFIXES {
            reject_symlink_if_exists(&side_file_path(path, suffix))?;
        }
    }
    let preexisting = pre_existing_side_files(path, owner);
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let sides_before = SQLITE_SIDE_SUFFIXES.map(|s| fs::symlink_metadata(side_file_path(path, s)).is_ok());
    if create {
        // Pre-create with 0600, O_NOFOLLOW, and vault owner before SQLite opens it.
        let _ = create_private_owned(path, owner).ctx("create index")?;
        flags |= OpenFlags::SQLITE_OPEN_CREATE;
    }
    let res = (|| -> Result<Connection> {
        initialize()?;
        let conn = Connection::open_with_flags(path, flags)?;
        apply_raw_key(&conn, &kerosene_crypto::sqlcipher_key_of(key)?)?;
        configure(&conn)?;
        let version: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        match version {
            0 if create => conn.execute_batch(&format!(
                "BEGIN; {SCHEMA_V6} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
            ))?,
            SCHEMA_VERSION => {}
            v if v > SCHEMA_VERSION => return Err(Error::SchemaTooNew(v)),
            _ => return Err(Error::Corrupt("unexpected index schema version")),
        }
        ensure_side_files_owner(path, owner, preexisting)?;
        Ok(conn)
    })();
    if res.is_err() && create {
        // Only reached when this call created `path` (create_new above).
        let _ = fs::remove_file(path);
        for (suffix, was_present) in SQLITE_SIDE_SUFFIXES.iter().zip(sides_before) {
            if !was_present {
                let _ = fs::remove_file(side_file_path(path, suffix));
            }
        }
    }
    res
}

/// Opens an existing E2EE index snapshot read-only with `K_server` (no WAL
/// sidecar creation, safe on read-only backup media).
pub(crate) fn open_readonly(path: &Path, server_key: &[u8]) -> Result<Connection> {
    let key: &[u8; 32] = server_key
        .try_into()
        .map_err(|_| Error::Refused("the index key must be 32 bytes"))?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    initialize()?;
    let conn = Connection::open_with_flags(path, flags)?;
    apply_raw_key(&conn, &kerosene_crypto::sqlcipher_key_of(key)?)?;
    conn.execute_batch(
        "PRAGMA cipher_compatibility = 4;
         PRAGMA temp_store = MEMORY;
         PRAGMA query_only = ON;",
    )?;
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
        .map_err(|_| Error::WrongIndexKey)?;
    let version: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    match version {
        SCHEMA_VERSION => Ok(conn),
        v if v > SCHEMA_VERSION => Err(Error::SchemaTooNew(v)),
        _ => Err(Error::Corrupt("unexpected index schema version")),
    }
}

/// Creates a fresh single-file (non-WAL) E2EE index at `path` under `K_server`,
/// used when writing a backup snapshot rebuilt from a verified records feed.
pub(crate) fn create_snapshot_db(path: &Path, server_key: &[u8]) -> Result<Connection> {
    let key: &[u8; 32] = server_key
        .try_into()
        .map_err(|_| Error::Refused("the index key must be 32 bytes"))?;
    let flags =
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    initialize()?;
    let conn = Connection::open_with_flags(path, flags)?;
    apply_raw_key(&conn, &kerosene_crypto::sqlcipher_key_of(key)?)?;
    conn.execute_batch(
        "PRAGMA cipher_compatibility = 4;
         PRAGMA temp_store = MEMORY;
         PRAGMA secure_delete = ON;
         PRAGMA foreign_keys = ON;
         PRAGMA synchronous = FULL;",
    )?;
    conn.execute_batch(&format!(
        "BEGIN; {SCHEMA_V6} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
    ))?;
    Ok(conn)
}

/// Runs SQLCipher's page HMAC check and SQLite's integrity check.
/// Returns the number of problems found.
pub(crate) fn integrity_problems(conn: &Connection) -> Result<usize> {
    let mut stmt = conn.prepare("PRAGMA cipher_integrity_check")?;
    let cipher = stmt.query_map([], |_| Ok(()))?.count();
    let mut stmt = conn.prepare("PRAGMA integrity_check")?;
    let rows: Vec<String> = stmt
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let sqlite = if rows == ["ok"] { 0 } else { rows.len() };
    Ok(cipher + sqlite)
}
