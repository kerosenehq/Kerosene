//! The blob store: `blobs/ab/cd/<id>` files, written through `staging/`.
//!
//! Write path (FORMAT.md, "Crash safety"): encrypt into a staging file,
//! fsync it, rename it into `blobs/`, and only then insert the index row.
//! The caller fsyncs the shard directory before committing that row.
//!
//! Only clients encrypt: the CLI writes padded blobs here
//! directly ([`BlobWriter`]), a browser uploads sealed chunks that the
//! server stores as they come ([`crate::store::UploadWriter`]).

use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use kerosene_crypto::secret::SecretBuf;
use kerosene_crypto::{
    BLOB_HEADER_LEN, BlobDecryptor, BlobEncryptor, BlobId, BlobLayout, CHUNK_SIZE, Ciphertext, FileKey,
    VaultKeys, WrappedFileKey,
};
use rand_core::CryptoRng;

use crate::error::IoContext;
use crate::fsutil::{
    VaultOwner, create_private_owned, fsync_dir, mkdir_private_owned, open_dir_nofollow,
    reject_symlink_or_non_dir, unlink_at,
};
use crate::{Error, Result};

/// Flush encrypted output to the staging file once this much is buffered.
const FLUSH_AT: usize = 1 << 20;

/// The `blobs/` and `staging/` directories of a vault.
#[derive(Clone)]
pub struct BlobStore {
    blobs: PathBuf,
    staging: PathBuf,
    owner: Option<VaultOwner>,
}

impl BlobStore {
    pub(crate) fn new(data_dir: &Path) -> Self {
        Self::with_owner(data_dir, None)
    }

    pub(crate) fn with_owner(data_dir: &Path, owner: Option<VaultOwner>) -> Self {
        BlobStore {
            blobs: data_dir.join("blobs"),
            staging: data_dir.join("staging"),
            owner,
        }
    }

    pub(crate) fn owner(&self) -> Option<VaultOwner> {
        self.owner
    }

    pub(crate) fn create_dirs(&self) -> Result<()> {
        mkdir_private_owned(&self.blobs, self.owner)?;
        mkdir_private_owned(&self.staging, self.owner)?;
        Ok(())
    }

    /// The file holding a blob.
    pub fn path(&self, id: &BlobId) -> PathBuf {
        self.blobs.join(id.relative_path())
    }

    /// Opens a blob's file for reading.
    pub fn open(&self, id: &BlobId) -> Result<File> {
        File::open(self.path(id)).map_err(|e| match e.kind() {
            ErrorKind::NotFound => Error::Corrupt("blob file missing"),
            _ => Error::Io {
                context: "open blob",
                source: e,
            },
        })
    }

    /// Starts a new staging file with a random name.
    pub fn stage<R: CryptoRng + ?Sized>(&self, rng: &mut R) -> Result<StagingFile> {
        if self.owner.is_some() {
            reject_symlink_or_non_dir(&self.staging)?;
        }
        let name = format!("{}.part", BlobId::generate(rng));
        let path = self.staging.join(name);
        let file = create_private_owned(&path, self.owner).ctx("create staging file")?;
        Ok(StagingFile {
            file: Some(file),
            path,
            remove_on_drop: true,
        })
    }

    pub(crate) fn remove(&self, id: &BlobId) -> Result<()> {
        self.check_shards(id)?;
        match fs::remove_file(self.path(id)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::Io {
                context: "remove blob",
                source: e,
            }),
        }
    }

    /// A file in `staging/`.
    pub(crate) fn staging_path(&self, name: &str) -> PathBuf {
        self.staging.join(name)
    }

    /// A new random `.part` path in `staging/`, refusing a symlinked
    /// `staging/` when root writes for another owner.
    pub(crate) fn new_part_path<R: CryptoRng + ?Sized>(&self, rng: &mut R) -> Result<PathBuf> {
        if self.owner.is_some() {
            reject_symlink_or_non_dir(&self.staging)?;
        }
        Ok(self.staging.join(format!("{}.part", BlobId::generate(rng))))
    }

    /// As root for another owner: `blobs/` and the blob's shard directories,
    /// where they exist, must be real directories, not symlinks.
    fn check_shards(&self, id: &BlobId) -> Result<()> {
        if self.owner.is_none() {
            return Ok(());
        }
        let shard = self
            .path(id)
            .parent()
            .expect("blob path has a parent")
            .to_path_buf();
        let top = shard.parent().expect("shard has a parent").to_path_buf();
        for dir in [&self.blobs, &top, &shard] {
            if fs::symlink_metadata(dir).is_ok() {
                reject_symlink_or_non_dir(dir)?;
            }
        }
        Ok(())
    }

    /// Deletes everything in `staging/` except the files in `keep`.
    /// Returns how many files went.
    pub(crate) fn clear_staging(&self, keep: &std::collections::HashSet<PathBuf>) -> Result<usize> {
        // As root in a directory another user owns, delete through a pinned
        // descriptor: swapping `staging/` for a symlink must not make root
        // empty some other directory.
        let pinned = match self.owner {
            Some(_) => Some(open_dir_nofollow(&self.staging).ctx("open staging directory")?),
            None => None,
        };
        let mut n = 0;
        for entry in fs::read_dir(&self.staging).ctx("read staging directory")? {
            let entry = entry.ctx("read staging directory")?;
            let path = entry.path();
            if keep.contains(&path) {
                continue;
            }
            match (&pinned, entry.file_name().to_str()) {
                (Some(dir), Some(name)) => unlink_at(dir, name).ctx("remove staging file")?,
                (Some(_), None) => continue,
                (None, _) => fs::remove_file(&path).ctx("remove staging file")?,
            }
            n += 1;
        }
        if n > 0 {
            match &pinned {
                Some(dir) => dir.sync_all().ctx("fsync directory")?,
                None => fsync_dir(&self.staging)?,
            }
        }
        Ok(n)
    }

    /// Every blob file present, and the number of entries under `blobs/`
    /// that are not blob files (left alone, reported).
    pub(crate) fn scan(&self) -> Result<(Vec<BlobId>, usize)> {
        let mut ids = Vec::new();
        let mut unknown = 0;
        let hex2 = |s: &str| {
            s.len() == 2
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if self.owner.is_some() {
            reject_symlink_or_non_dir(&self.blobs)?;
        }
        for a in fs::read_dir(&self.blobs).ctx("read blobs directory")? {
            let a = a.ctx("read blobs directory")?;
            let an = a.file_name();
            let Some(an) = an.to_str().filter(|s| hex2(s)) else {
                unknown += 1;
                continue;
            };
            if self.owner.is_some() && !a.file_type().ctx("read blobs directory")?.is_dir() {
                unknown += 1;
                continue;
            }
            for b in fs::read_dir(a.path()).ctx("read blobs directory")? {
                let b = b.ctx("read blobs directory")?;
                let bn = b.file_name();
                let Some(bn) = bn.to_str().filter(|s| hex2(s)) else {
                    unknown += 1;
                    continue;
                };
                if self.owner.is_some() && !b.file_type().ctx("read blobs directory")?.is_dir() {
                    unknown += 1;
                    continue;
                }
                for f in fs::read_dir(b.path()).ctx("read blobs directory")? {
                    let f = f.ctx("read blobs directory")?;
                    match f.file_name().to_str().and_then(|s| BlobId::from_hex(s).ok()) {
                        Some(id) if id.relative_path() == format!("{an}/{bn}/{id}") => ids.push(id),
                        _ => unknown += 1,
                    }
                }
            }
        }
        Ok((ids, unknown))
    }

    /// Moves a finished, fsynced staging file into place. Returns the shard
    /// directory, which the caller must fsync before committing the index row.
    pub(crate) fn commit(&self, staging: &Path, id: &BlobId) -> Result<PathBuf> {
        let dest = self.path(id);
        let shard = dest.parent().expect("blob path has a parent").to_path_buf();
        let top = shard.parent().expect("shard has a parent");
        if self.owner.is_some() {
            reject_symlink_or_non_dir(&self.blobs)?;
        }
        if !shard.exists() || self.owner.is_some() {
            if mkdir_private_owned(top, self.owner)? {
                fsync_dir(&self.blobs)?;
            }
            if mkdir_private_owned(&shard, self.owner)? {
                fsync_dir(top)?;
            }
        }
        if dest.exists() {
            return Err(Error::Corrupt("blob id collision"));
        }
        fs::rename(staging, &dest).ctx("move blob into place")?;
        Ok(shard)
    }
}

/// A file in `staging/` being written. It accepts only [`Ciphertext`]:
/// plaintext cannot be written through it. A temporary staging file is
/// removed on drop unless committed; an upload's file is kept for resuming.
pub struct StagingFile {
    file: Option<File>,
    path: PathBuf,
    remove_on_drop: bool,
}

impl StagingFile {
    /// Appends ciphertext.
    pub fn write(&mut self, data: &Ciphertext) -> Result<()> {
        self.file
            .as_mut()
            .expect("open until commit")
            .write_all(data.as_bytes())
            .ctx("write staging file")
    }

    fn finish(mut self, store: &BlobStore, id: &BlobId) -> Result<PathBuf> {
        let file = self.file.take().expect("open until commit");
        file.sync_all().ctx("fsync staging file")?;
        drop(file);
        let shard = store.commit(&self.path, id);
        if shard.is_ok() {
            self.path = PathBuf::new(); // nothing left to clean up
        }
        shard
    }
}

impl Drop for StagingFile {
    fn drop(&mut self) {
        if self.remove_on_drop && !self.path.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// A blob that is durable in `blobs/` but not yet in the index.
pub struct StagedBlob {
    /// Its ID.
    pub id: BlobId,
    /// Its file key, wrapped for the index row.
    pub wrapped_key: WrappedFileKey,
    /// Exact plaintext length (the blob holds its Padmé length).
    pub size: u64,
    /// Shard directory to fsync before the index commit.
    pub shard_dir: PathBuf,
}

/// Encrypts one padded blob (FORMAT.md 11.8) as plaintext arrives and
/// writes it to staging. Owns everything it needs.
pub struct BlobWriter {
    store: BlobStore,
    id: BlobId,
    key: FileKey,
    enc: BlobEncryptor,
    out: Ciphertext,
    staging: StagingFile,
}

impl BlobWriter {
    /// Starts a padded blob of exactly `exact_len` plaintext bytes, with a
    /// fresh random ID and key, in a temporary staging file.
    pub fn new<R: CryptoRng + ?Sized>(store: &BlobStore, rng: &mut R, exact_len: u64) -> Result<Self> {
        let id = BlobId::generate(rng);
        let key = FileKey::generate(rng)?;
        let staging = store.stage(rng)?;
        let mut out = Ciphertext::with_capacity(FLUSH_AT + 2 * CHUNK_SIZE);
        let enc = BlobEncryptor::new_padded(&key, &id, exact_len, &mut out)?;
        Ok(BlobWriter {
            store: store.clone(),
            id,
            key,
            enc,
            out,
            staging,
        })
    }

    /// The blob's ID.
    pub fn id(&self) -> &BlobId {
        &self.id
    }

    /// Plaintext bytes accepted so far.
    pub fn received(&self) -> u64 {
        self.enc.plaintext_len()
    }

    /// Adds plaintext.
    pub fn write(&mut self, plaintext: &[u8]) -> Result<()> {
        self.enc.update(plaintext, &mut self.out)?;
        if self.out.len() >= FLUSH_AT {
            self.staging.write(&self.out)?;
            self.out.clear();
        }
        Ok(())
    }

    /// Seals the last chunk and the padding, fsyncs and moves the blob
    /// into `blobs/`. Fails if fewer bytes arrived than declared.
    pub fn finish<R: CryptoRng + ?Sized>(mut self, keys: &VaultKeys, rng: &mut R) -> Result<StagedBlob> {
        let wrapped_key = keys.wrap_file_key(rng, &self.key, &self.id);
        let size = self.enc.plaintext_len();
        self.enc.finish(&mut self.out)?;
        self.staging.write(&self.out)?;
        let shard_dir = self.staging.finish(&self.store, &self.id)?;
        Ok(StagedBlob {
            id: self.id,
            wrapped_key,
            size,
            shard_dir,
        })
    }
}

/// Reads and decrypts a blob chunk by chunk.
pub struct BlobReader {
    file: File,
    dec: BlobDecryptor,
    sealed: Vec<u8>,
}

impl BlobReader {
    /// Opens a blob, checking its header, its length and that it holds
    /// `exact_len` plaintext bytes (padded to `padme(exact_len)` or not).
    pub fn open(
        store: &BlobStore,
        keys: &VaultKeys,
        id: &BlobId,
        wrapped: &WrappedFileKey,
        exact_len: u64,
    ) -> Result<Self> {
        let key = keys.unwrap_file_key(wrapped, id)?;
        let file = store.open(id)?;
        let len = file.metadata().ctx("stat blob")?.len();
        let mut header = [0u8; BLOB_HEADER_LEN];
        file.read_exact_at(&mut header, 0).map_err(|e| match e.kind() {
            ErrorKind::UnexpectedEof => Error::Corrupt("blob shorter than its header"),
            _ => Error::Io {
                context: "read blob",
                source: e,
            },
        })?;
        let dec = BlobDecryptor::with_exact_len(&key, id, &header, len, exact_len)
            .map_err(|_| Error::Corrupt("blob length does not match its record"))?;
        Ok(BlobReader {
            file,
            dec,
            sealed: vec![0u8; CHUNK_SIZE + 16],
        })
    }

    /// The blob's layout, padding included.
    pub fn layout(&self) -> BlobLayout {
        self.dec.layout()
    }

    /// Plaintext bytes without padding.
    pub fn exact_len(&self) -> u64 {
        self.dec.exact_len()
    }

    /// Decrypts chunk `index` into `out`, padding left out: a chunk of
    /// padding only comes out empty.
    pub fn read_chunk(&mut self, index: u64, out: &mut SecretBuf) -> Result<()> {
        let (offset, len) = self.dec.layout().chunk_range(index);
        let sealed = &mut self.sealed[..len];
        self.file
            .read_exact_at(sealed, offset)
            .map_err(|e| match e.kind() {
                ErrorKind::UnexpectedEof => Error::Corrupt("blob truncated"),
                _ => Error::Io {
                    context: "read blob",
                    source: e,
                },
            })?;
        self.dec.open_chunk(index, sealed, out)?;
        Ok(())
    }
}
