//! Blob contents: a 28-byte header and ChaCha20-Poly1305 STREAM chunks
//! (FORMAT.md 6 and 7).

use crate::keys::{BlobId, FileKey, LockedAead, aead, hkdf32, open_into};
use crate::secret::SecretBuf;
use crate::suite::{SuiteId, labels};
use crate::{Ciphertext, Error, Result};

/// Plaintext bytes per chunk in suite 1.
pub const CHUNK_SIZE: usize = 64 * 1024;
/// Poly1305 tag length.
pub const TAG_LEN: usize = 16;
/// Bytes per sealed full chunk.
pub const SEALED_CHUNK_SIZE: usize = CHUNK_SIZE + TAG_LEN;
/// Blob header length.
pub const BLOB_HEADER_LEN: usize = 28;

const MAGIC: &[u8; 4] = b"KRSB";
const VERSION: u8 = 1;
/// Blob header flag: the plaintext is padded to its Padmé length
/// (FORMAT.md 11.8).
const FLAG_PADDED: u8 = 0x01;

/// The Padmé length of `len` (FORMAT.md 11.8): at most 12% more, leaking
/// O(log log len) bits of the length.
pub fn padme(len: u64) -> u64 {
    if len < 2 {
        return len;
    }
    let e = 63 - u64::from(len.leading_zeros()); // floor(log2 len), >= 1
    let s = 64 - u64::from(e.leading_zeros()); // floor(log2 e) + 1, <= e
    let mask = (1u64 << (e - s)) - 1;
    len.saturating_add(mask) & !mask
}

fn blob_header(blob: &BlobId, flags: u8) -> [u8; BLOB_HEADER_LEN] {
    let mut h = [0u8; BLOB_HEADER_LEN];
    h[0..4].copy_from_slice(MAGIC);
    h[4] = VERSION;
    h[5] = flags;
    h[6..8].copy_from_slice(&SuiteId::SUITE_1.to_be_bytes());
    h[8..12].copy_from_slice(&(CHUNK_SIZE as u32).to_be_bytes());
    h[12..28].copy_from_slice(blob.as_bytes());
    h
}

/// Checks the 28-byte header of blob `blob` without any key (FORMAT.md 6)
/// and returns whether the blob is padded (11.8). For a server that stores
/// ciphertext it cannot open.
pub fn check_blob_header(header: &[u8], blob: &BlobId) -> Result<bool> {
    check_header(header, blob).map(|(_, padded)| padded)
}

/// The file length of a blob holding `exact_len` plaintext bytes, padded
/// (FORMAT.md 11.8) or not.
pub fn blob_file_len(exact_len: u64, padded: bool) -> u64 {
    BlobLayout::for_plaintext_len(if padded { padme(exact_len) } else { exact_len }).file_len()
}

/// Checks a blob header; returns it and whether the blob is padded.
fn check_header(header: &[u8], blob: &BlobId) -> Result<([u8; BLOB_HEADER_LEN], bool)> {
    let h: [u8; BLOB_HEADER_LEN] = header
        .get(..BLOB_HEADER_LEN)
        .ok_or(Error::Malformed("blob shorter than its header"))?
        .try_into()
        .expect("28 bytes");
    if &h[0..4] != MAGIC {
        return Err(Error::Malformed("not a Kerosene blob"));
    }
    if h[4] != VERSION {
        return Err(Error::UnsupportedVersion);
    }
    if h[5] & !FLAG_PADDED != 0 {
        return Err(Error::Malformed("reserved blob flags set"));
    }
    SuiteId::from_u16(u16::from_be_bytes([h[6], h[7]]))?;
    if u32::from_be_bytes(h[8..12].try_into().expect("4 bytes")) != CHUNK_SIZE as u32 {
        return Err(Error::Malformed("chunk size does not match suite"));
    }
    if &h[12..28] != blob.as_bytes() {
        return Err(Error::Malformed("blob id in header does not match"));
    }
    Ok((h, h[5] & FLAG_PADDED != 0))
}

fn payload_aead(key: &FileKey, header: &[u8; BLOB_HEADER_LEN]) -> Result<LockedAead> {
    aead(&hkdf32(header, &key.0[..], labels::PAYLOAD)?)
}

fn nonce(counter: u64, last: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[3..11].copy_from_slice(&counter.to_be_bytes());
    n[11] = last as u8;
    n
}

/// Sizes and offsets of a blob, derived from its plaintext length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobLayout {
    plaintext_len: u64,
    chunks: u64,
}

impl BlobLayout {
    /// The layout of a blob holding `plaintext_len` bytes.
    pub fn for_plaintext_len(plaintext_len: u64) -> Self {
        let chunks = plaintext_len.div_ceil(CHUNK_SIZE as u64).max(1);
        BlobLayout {
            plaintext_len,
            chunks,
        }
    }

    /// Recovers the layout from a file length, rejecting lengths that no
    /// plaintext produces (FORMAT.md 7).
    pub fn from_file_len(file_len: u64) -> Result<Self> {
        let body = file_len
            .checked_sub(BLOB_HEADER_LEN as u64)
            .filter(|&b| b >= TAG_LEN as u64)
            .ok_or(Error::Malformed("blob too short"))?;
        let chunks = body.div_ceil(SEALED_CHUNK_SIZE as u64);
        let plaintext_len = body - TAG_LEN as u64 * chunks;
        let full = CHUNK_SIZE as u64 * (chunks - 1);
        if plaintext_len < full || (plaintext_len == full && chunks > 1) {
            return Err(Error::Malformed("impossible blob length"));
        }
        Ok(BlobLayout {
            plaintext_len,
            chunks,
        })
    }

    /// File length of the header plus `sealed_chunks` full chunks.
    pub fn sealed_prefix_len(sealed_chunks: u64) -> u64 {
        BLOB_HEADER_LEN as u64 + sealed_chunks * SEALED_CHUNK_SIZE as u64
    }

    /// Plaintext length in bytes.
    pub fn plaintext_len(&self) -> u64 {
        self.plaintext_len
    }

    /// Number of chunks, at least 1.
    pub fn chunk_count(&self) -> u64 {
        self.chunks
    }

    /// Total file length: header plus sealed chunks.
    pub fn file_len(&self) -> u64 {
        BLOB_HEADER_LEN as u64 + self.plaintext_len + TAG_LEN as u64 * self.chunks
    }

    /// Plaintext bytes in chunk `index`.
    pub fn chunk_plaintext_len(&self, index: u64) -> usize {
        if index + 1 < self.chunks {
            CHUNK_SIZE
        } else {
            (self.plaintext_len - CHUNK_SIZE as u64 * (self.chunks - 1)) as usize
        }
    }

    /// File offset and sealed length of chunk `index`.
    pub fn chunk_range(&self, index: u64) -> (u64, usize) {
        let offset = BLOB_HEADER_LEN as u64 + index * SEALED_CHUNK_SIZE as u64;
        (offset, self.chunk_plaintext_len(index) + TAG_LEN)
    }

    /// The chunk holding plaintext byte `offset`.
    pub fn chunk_for_offset(&self, offset: u64) -> u64 {
        (offset / CHUNK_SIZE as u64).min(self.chunks - 1)
    }
}

/// Encrypts a blob from a stream of plaintext pieces of any size.
///
/// The plaintext that has not filled a chunk yet waits in a locked buffer.
/// Chunks are sealed straight from the caller's slice when possible, so
/// plaintext is never copied into unlocked memory.
pub struct BlobEncryptor {
    aead: LockedAead,
    counter: u64,
    pending: SecretBuf,
    written: u64,
    /// For a padded blob: the exact plaintext length the caller declared.
    exact: Option<u64>,
}

static ZEROS: [u8; 4096] = [0; 4096];

impl BlobEncryptor {
    /// Starts a blob and appends its header to `out`.
    pub fn new(key: &FileKey, blob: &BlobId, out: &mut Ciphertext) -> Result<Self> {
        Self::start(key, blob, None, out)
    }

    /// Starts a padded blob (FORMAT.md 11.8) of exactly `exact_len`
    /// plaintext bytes. [`finish`](Self::finish) appends the zero padding.
    pub fn new_padded(key: &FileKey, blob: &BlobId, exact_len: u64, out: &mut Ciphertext) -> Result<Self> {
        Self::start(key, blob, Some(exact_len), out)
    }

    fn start(key: &FileKey, blob: &BlobId, exact: Option<u64>, out: &mut Ciphertext) -> Result<Self> {
        let header = blob_header(blob, if exact.is_some() { FLAG_PADDED } else { 0 });
        out.extend_from_slice(&header);
        Ok(BlobEncryptor {
            aead: payload_aead(key, &header)?,
            counter: 0,
            pending: SecretBuf::new(CHUNK_SIZE)?,
            written: 0,
            exact,
        })
    }

    /// Continues a blob whose first `sealed_chunks` chunks (all full,
    /// none of them the last) are already written, for example an upload
    /// resumed after a restart. The caller has truncated the file to
    /// [`BlobLayout::sealed_prefix_len`]`(sealed_chunks)` and feeds plaintext
    /// from offset `sealed_chunks * CHUNK_SIZE`. Writes nothing to `out`.
    pub fn resume(key: &FileKey, blob: &BlobId, sealed_chunks: u64) -> Result<Self> {
        Self::resume_with(key, blob, sealed_chunks, None)
    }

    /// [`resume`](Self::resume) for a blob started with
    /// [`new_padded`](Self::new_padded).
    pub fn resume_padded(key: &FileKey, blob: &BlobId, sealed_chunks: u64, exact_len: u64) -> Result<Self> {
        Self::resume_with(key, blob, sealed_chunks, Some(exact_len))
    }

    fn resume_with(key: &FileKey, blob: &BlobId, sealed_chunks: u64, exact: Option<u64>) -> Result<Self> {
        let written = sealed_chunks
            .checked_mul(CHUNK_SIZE as u64)
            .ok_or(Error::TooLarge)?;
        if exact.is_some_and(|e| written > e) {
            return Err(Error::Malformed("resumed past the declared length"));
        }
        let flags = if exact.is_some() { FLAG_PADDED } else { 0 };
        Ok(BlobEncryptor {
            aead: payload_aead(key, &blob_header(blob, flags))?,
            counter: sealed_chunks,
            pending: SecretBuf::new(CHUNK_SIZE)?,
            written,
            exact,
        })
    }

    /// Chunks sealed and emitted so far. They are final: a file truncated
    /// to [`BlobLayout::sealed_prefix_len`] of this count can be resumed.
    pub fn sealed_chunks(&self) -> u64 {
        self.counter
    }

    /// Adds plaintext. Every chunk known not to be the last is sealed and
    /// appended to `out`. A full chunk is held back until more data or
    /// [`finish`](Self::finish) shows whether it is the last.
    pub fn update(&mut self, data: &[u8], out: &mut Ciphertext) -> Result<()> {
        if let Some(exact) = self.exact
            && self.written + data.len() as u64 > exact
        {
            return Err(Error::Malformed("more plaintext than declared"));
        }
        self.feed(data, out)
    }

    fn feed(&mut self, mut data: &[u8], out: &mut Ciphertext) -> Result<()> {
        while !data.is_empty() {
            if self.pending.len() == CHUNK_SIZE {
                let aead = &self.aead;
                Self::seal(aead, &mut self.counter, self.pending.as_slice(), false, out)?;
                self.pending.reuse(); // refilled next; wiped at finish or drop
            }
            if self.pending.is_empty() {
                // Whole chunks with more data after them go straight from `data`.
                while data.len() > CHUNK_SIZE {
                    Self::seal(&self.aead, &mut self.counter, &data[..CHUNK_SIZE], false, out)?;
                    data = &data[CHUNK_SIZE..];
                    self.written += CHUNK_SIZE as u64;
                }
            }
            let take = (CHUNK_SIZE - self.pending.len()).min(data.len());
            self.pending.extend_from_slice(&data[..take])?;
            data = &data[take..];
            self.written += take as u64;
        }
        Ok(())
    }

    /// Plaintext bytes accepted so far.
    pub fn plaintext_len(&self) -> u64 {
        self.written
    }

    /// Seals the final chunk and appends it to `out`. A padded blob must
    /// have received exactly its declared length; the zero padding is
    /// sealed here. The layout returned is that of the padded plaintext.
    pub fn finish(mut self, out: &mut Ciphertext) -> Result<BlobLayout> {
        if let Some(exact) = self.exact {
            if self.written != exact {
                return Err(Error::Malformed("less plaintext than declared"));
            }
            let mut left = padme(exact) - exact;
            while left > 0 {
                let n = left.min(ZEROS.len() as u64) as usize;
                self.feed(&ZEROS[..n], out)?;
                left -= n as u64;
            }
        }
        debug_assert!(
            self.counter == 0 || !self.pending.is_empty(),
            "never an empty last chunk after a full one"
        );
        Self::seal(&self.aead, &mut self.counter, self.pending.as_slice(), true, out)?;
        self.pending.clear();
        Ok(BlobLayout::for_plaintext_len(self.written))
    }

    fn seal(
        aead: &LockedAead,
        counter: &mut u64,
        plaintext: &[u8],
        last: bool,
        out: &mut Ciphertext,
    ) -> Result<()> {
        let n = nonce(*counter, last);
        *counter = counter.checked_add(1).ok_or(Error::TooLarge)?;
        aead.seal_append(&n, &[], plaintext, out);
        Ok(())
    }
}

/// Decrypts any chunk of a blob on its own.
pub struct BlobDecryptor {
    aead: LockedAead,
    layout: BlobLayout,
    /// Plaintext bytes before any padding.
    exact: u64,
}

impl BlobDecryptor {
    /// Checks the header and the file length. `header` is at least the first
    /// 28 bytes of the file; `file_len` its total length.
    ///
    /// Version 1 readers: a padded blob is rejected, because only its record
    /// knows the exact length. Use [`with_exact_len`](Self::with_exact_len).
    pub fn new(key: &FileKey, blob: &BlobId, header: &[u8], file_len: u64) -> Result<Self> {
        let (header, padded) = check_header(header, blob)?;
        if padded {
            return Err(Error::Malformed("padded blob opened without its exact length"));
        }
        let layout = BlobLayout::from_file_len(file_len)?;
        Ok(BlobDecryptor {
            aead: payload_aead(key, &header)?,
            layout,
            exact: layout.plaintext_len(),
        })
    }

    /// Opens a padded or unpadded blob whose exact plaintext length is
    /// `exact_len` (from its record, FORMAT.md 11.8). For a padded blob the
    /// padded length must be `padme(exact_len)`; for an unpadded one it must
    /// be `exact_len` itself.
    pub fn with_exact_len(
        key: &FileKey,
        blob: &BlobId,
        header: &[u8],
        file_len: u64,
        exact_len: u64,
    ) -> Result<Self> {
        let (header, padded) = check_header(header, blob)?;
        let layout = BlobLayout::from_file_len(file_len)?;
        let expected = if padded { padme(exact_len) } else { exact_len };
        if layout.plaintext_len() != expected {
            return Err(Error::Malformed("exact length does not match the blob"));
        }
        Ok(BlobDecryptor {
            aead: payload_aead(key, &header)?,
            layout,
            exact: exact_len,
        })
    }

    /// The blob's layout, padding included.
    pub fn layout(&self) -> BlobLayout {
        self.layout
    }

    /// Plaintext bytes without padding.
    pub fn exact_len(&self) -> u64 {
        self.exact
    }

    /// Opens chunk `index` from its sealed bytes into `out` (cleared first).
    /// `out` needs room for [`CHUNK_SIZE`] bytes. Padding is checked to be
    /// zero and left out, so `out` may be shorter than the chunk, or empty
    /// for a chunk of padding only.
    pub fn open_chunk(&self, index: u64, sealed: &[u8], out: &mut SecretBuf) -> Result<()> {
        if index >= self.layout.chunks {
            return Err(Error::Malformed("chunk index past the end"));
        }
        let (_, len) = self.layout.chunk_range(index);
        if sealed.len() != len {
            return Err(Error::Malformed("sealed chunk length"));
        }
        // Resizing wipes or zero-fills only the difference; the rest is
        // overwritten by the new plaintext, or wiped below on failure.
        out.resize(len - TAG_LEN)?;
        let last = index + 1 == self.layout.chunks;
        let result = open_into(&self.aead, &nonce(index, last), &[], sealed, out.as_mut_slice());
        if result.is_err() {
            out.clear();
            return result;
        }
        let start = index * CHUNK_SIZE as u64;
        let keep = self.exact.saturating_sub(start).min((len - TAG_LEN) as u64) as usize;
        if out.as_slice()[keep..].iter().any(|&b| b != 0) {
            out.clear();
            return Err(Error::Malformed("padding not zero"));
        }
        out.resize(keep)?;
        Ok(())
    }
}

/// Decrypts a whole blob held in memory into `out`, which must have room for
/// the plaintext. For small blobs such as thumbnails.
pub fn decrypt_blob(key: &FileKey, blob: &BlobId, file: &[u8], out: &mut SecretBuf) -> Result<()> {
    decrypt_all(BlobDecryptor::new(key, blob, file, file.len() as u64)?, file, out)
}

/// [`decrypt_blob`] for a blob that may be padded, given its exact length.
pub fn decrypt_blob_exact(
    key: &FileKey,
    blob: &BlobId,
    file: &[u8],
    exact_len: u64,
    out: &mut SecretBuf,
) -> Result<()> {
    decrypt_all(
        BlobDecryptor::with_exact_len(key, blob, file, file.len() as u64, exact_len)?,
        file,
        out,
    )
}

fn decrypt_all(dec: BlobDecryptor, file: &[u8], out: &mut SecretBuf) -> Result<()> {
    let layout = dec.layout();
    if dec.exact_len() > out.capacity() as u64 {
        return Err(Error::Capacity);
    }
    out.clear();
    let mut chunk = SecretBuf::new(CHUNK_SIZE)?;
    for i in 0..layout.chunk_count() {
        let (off, len) = layout.chunk_range(i);
        let off = off as usize;
        if let Err(e) = dec.open_chunk(i, &file[off..off + len], &mut chunk) {
            out.clear();
            return Err(e);
        }
        out.extend_from_slice(chunk.as_slice())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_core::{Rng, SeedableRng};

    fn setup() -> (ChaCha20Rng, FileKey, BlobId) {
        let mut rng = ChaCha20Rng::seed_from_u64(5);
        let key = FileKey::generate(&mut rng).unwrap();
        let id = BlobId::generate(&mut rng);
        (rng, key, id)
    }

    fn encrypt(key: &FileKey, id: &BlobId, data: &[u8], piece: usize) -> Vec<u8> {
        let mut out = Ciphertext::new();
        let mut enc = BlobEncryptor::new(key, id, &mut out).unwrap();
        for p in data.chunks(piece.max(1)) {
            enc.update(p, &mut out).unwrap();
        }
        let layout = enc.finish(&mut out).unwrap();
        assert_eq!(layout.file_len(), out.len() as u64);
        out.as_bytes().to_vec()
    }

    fn decrypt(key: &FileKey, id: &BlobId, file: &[u8]) -> Result<Vec<u8>> {
        let mut out = SecretBuf::new(file.len())?;
        decrypt_blob(key, id, file, &mut out)?;
        Ok(out.as_slice().to_vec())
    }

    #[test]
    fn roundtrip_boundary_sizes_and_piece_sizes() {
        let (mut rng, key, id) = setup();
        let c = CHUNK_SIZE;
        for len in [0, 1, c - 1, c, c + 1, 2 * c, 2 * c + 1, 3 * c - 7] {
            let mut data = vec![0u8; len];
            rng.fill_bytes(&mut data);
            let reference = encrypt(&key, &id, &data, len.max(1));
            for piece in [1, 7, 4096, c - 1, c, c + 1, 3 * c] {
                if piece == 1 && len > 2 * c {
                    continue; // slow and adds nothing over 7
                }
                assert_eq!(
                    encrypt(&key, &id, &data, piece),
                    reference,
                    "len {len} piece {piece}"
                );
            }
            assert_eq!(decrypt(&key, &id, &reference).unwrap(), data, "len {len}");
            assert_eq!(
                reference.len() as u64,
                BlobLayout::for_plaintext_len(len as u64).file_len()
            );
        }
    }

    #[test]
    fn layout_is_a_bijection_on_valid_lengths() {
        for p in (0..5 * CHUNK_SIZE as u64)
            .step_by(4093)
            .chain([0, 1, 65535, 65536, 65537, 131072])
        {
            let l = BlobLayout::for_plaintext_len(p);
            assert_eq!(BlobLayout::from_file_len(l.file_len()).unwrap(), l);
        }
        // Lengths no plaintext produces.
        for bad in [0u64, 27, 28, 43, 28 + SEALED_CHUNK_SIZE as u64 + 16] {
            assert!(BlobLayout::from_file_len(bad).is_err(), "{bad}");
        }
        assert!(BlobLayout::from_file_len(44).is_ok());
    }

    #[test]
    fn truncation_extension_reordering_and_swaps_fail() {
        let (mut rng, key, id) = setup();
        let mut data = vec![0u8; 3 * CHUNK_SIZE + 100];
        rng.fill_bytes(&mut data);
        let file = encrypt(&key, &id, &data, 9999);
        let s = SEALED_CHUNK_SIZE;
        let h = BLOB_HEADER_LEN;

        // Truncation at every chunk boundary.
        for n in 1..=3 {
            assert!(
                decrypt(&key, &id, &file[..h + n * s]).is_err(),
                "truncated to {n} chunks"
            );
        }
        // Truncation mid-chunk.
        assert!(decrypt(&key, &id, &file[..file.len() - 1]).is_err());
        // Extension: duplicate the last chunk after itself.
        let last = file[h + 3 * s..].to_vec();
        let mut ext = file[..h + 3 * s].to_vec();
        ext.extend_from_slice(&file[h + 2 * s..h + 3 * s]);
        ext.extend_from_slice(&last);
        assert!(decrypt(&key, &id, &ext).is_err());
        // Reordering chunks 0 and 1.
        let mut swapped = file.clone();
        swapped[h..h + s].copy_from_slice(&file[h + s..h + 2 * s]);
        swapped[h + s..h + 2 * s].copy_from_slice(&file[h..h + s]);
        assert!(decrypt(&key, &id, &swapped).is_err());
        // Chunk from another blob with another key, at the same position.
        let other_key = FileKey::generate(&mut rng).unwrap();
        let other = encrypt(&other_key, &id, &data, 9999);
        let mut mixed = file.clone();
        mixed[h + s..h + 2 * s].copy_from_slice(&other[h + s..h + 2 * s]);
        assert!(decrypt(&key, &id, &mixed).is_err());
        // Header tampering: every header byte.
        for i in 0..h {
            let mut bad = file.clone();
            bad[i] ^= 0x80;
            assert!(decrypt(&key, &id, &bad).is_err(), "header byte {i}");
        }
        // Wrong blob id.
        assert!(decrypt(&key, &BlobId::generate(&mut rng), &file).is_err());
        // Bit flips in tag and body.
        for i in [h, h + 100, h + s - 1, file.len() - 1] {
            let mut bad = file.clone();
            bad[i] ^= 1;
            assert_eq!(decrypt(&key, &id, &bad).err(), Some(Error::Decrypt), "byte {i}");
        }
    }

    #[test]
    fn random_access_single_chunk() {
        let (mut rng, key, id) = setup();
        let mut data = vec![0u8; 5 * CHUNK_SIZE + 3];
        rng.fill_bytes(&mut data);
        let file = encrypt(&key, &id, &data, 1 << 20);
        let dec = BlobDecryptor::new(&key, &id, &file, file.len() as u64).unwrap();
        let mut out = SecretBuf::new(CHUNK_SIZE).unwrap();
        for i in [4u64, 0, 5, 2] {
            let (off, len) = dec.layout().chunk_range(i);
            dec.open_chunk(i, &file[off as usize..off as usize + len], &mut out)
                .unwrap();
            let start = i as usize * CHUNK_SIZE;
            assert_eq!(
                out.as_slice(),
                &data[start..start + dec.layout().chunk_plaintext_len(i)]
            );
        }
        assert_eq!(dec.layout().chunk_for_offset(5 * CHUNK_SIZE as u64 + 2), 5);
        // A chunk presented at the wrong index fails.
        let (off, len) = dec.layout().chunk_range(1);
        assert!(
            dec.open_chunk(2, &file[off as usize..off as usize + len], &mut out)
                .is_err()
        );
        assert!(out.is_empty(), "failed open leaves no plaintext behind");
    }

    #[test]
    fn resume_after_interruption_gives_identical_bytes() {
        let (mut rng, key, id) = setup();
        let mut data = vec![0u8; 5 * CHUNK_SIZE + 999];
        rng.fill_bytes(&mut data);
        let whole = encrypt(&key, &id, &data, 1 << 20);
        for cut in [1, 3 * CHUNK_SIZE, 3 * CHUNK_SIZE + 5, 5 * CHUNK_SIZE, data.len()] {
            // First session: stops after `cut` bytes without finishing.
            let mut out = Ciphertext::new();
            let mut enc = BlobEncryptor::new(&key, &id, &mut out).unwrap();
            enc.update(&data[..cut], &mut out).unwrap();
            let sealed = enc.sealed_chunks();
            drop(enc);
            let keep = BlobLayout::sealed_prefix_len(sealed) as usize;
            assert!(out.len() >= keep);
            let mut file = out.as_bytes()[..keep].to_vec();
            // Second session: resumes at the sealed boundary.
            let mut out = Ciphertext::new();
            let mut enc = BlobEncryptor::resume(&key, &id, sealed).unwrap();
            enc.update(&data[sealed as usize * CHUNK_SIZE..], &mut out)
                .unwrap();
            enc.finish(&mut out).unwrap();
            file.extend_from_slice(out.as_bytes());
            assert_eq!(file, whole, "cut at {cut}");
        }
    }

    #[test]
    fn nonce_layout() {
        assert_eq!(nonce(0, false), [0; 12]);
        assert_eq!(nonce(1, true), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1]);
        assert_eq!(nonce(u64::MAX, false)[3..11], [0xff; 8]);
    }
    #[test]
    fn padme_bounds() {
        let mut prev = 0;
        for l in (0u64..5000).chain((1..40).map(|i| (1u64 << i) + 12_345 * i)) {
            let p = padme(l);
            assert!(p >= l && p >= prev, "monotone, at least L");
            assert!(p as f64 <= l as f64 * 1.12 + 1.0, "at most 12% at {l}");
            assert_eq!(padme(p), p, "idempotent at {l}");
            prev = p;
        }
        assert_eq!(
            [padme(0), padme(1), padme(2), padme(7), padme(9)],
            [0, 1, 2, 7, 10]
        );
        // e = 63, s = 6: the low 57 bits are cleared (saturating, no overflow).
        assert_eq!(padme(u64::MAX), !((1u64 << 57) - 1));
    }

    #[test]
    fn padded_round_trip_and_rules() {
        let (mut rng, key, id) = setup();
        for len in [0usize, 1, 100, 65_535, 65_536, 65_537, 200_000, (1 << 20) + 3] {
            let mut data = vec![0u8; len];
            rng.fill_bytes(&mut data);
            let mut out = Ciphertext::new();
            let mut enc = BlobEncryptor::new_padded(&key, &id, len as u64, &mut out).unwrap();
            for piece in data.chunks(40_000) {
                enc.update(piece, &mut out).unwrap();
            }
            let layout = enc.finish(&mut out).unwrap();
            let file = out.as_bytes();
            assert_eq!(layout.plaintext_len(), padme(len as u64));
            assert_eq!(
                file.len() as u64,
                BlobLayout::for_plaintext_len(padme(len as u64)).file_len()
            );
            assert_eq!(file[5], FLAG_PADDED);
            let mut back = SecretBuf::new(len.max(1)).unwrap();
            decrypt_blob_exact(&key, &id, file, len as u64, &mut back).unwrap();
            assert_eq!(back.as_slice(), &data[..], "len {len}");
            assert!(
                decrypt_blob(&key, &id, file, &mut back).is_err(),
                "unpadded reader refuses padded blob"
            );
            if padme(len as u64) != len as u64 {
                assert!(
                    decrypt_blob_exact(&key, &id, file, len as u64 + 1, &mut back).is_err(),
                    "wrong exact"
                );
            }
            let mut flipped = file.to_vec();
            flipped[5] = 0;
            assert!(
                decrypt_blob_exact(&key, &id, &flipped, padme(len as u64), &mut back).is_err(),
                "flag cleared"
            );
        }
        // Unpadded blobs open through the same path with their exact length.
        let plain = encrypt(&key, &id, &[7u8; 1000], 300);
        let mut back = SecretBuf::new(1000).unwrap();
        decrypt_blob_exact(&key, &id, &plain, 1000, &mut back).unwrap();
        assert!(decrypt_blob_exact(&key, &id, &plain, 999, &mut back).is_err());
    }

    #[test]
    fn padded_writer_enforces_the_declared_length() {
        let (_, key, id) = setup();
        let mut out = Ciphertext::new();
        let mut enc = BlobEncryptor::new_padded(&key, &id, 10, &mut out).unwrap();
        assert!(enc.update(&[1; 11], &mut out).is_err(), "longer than declared");
        enc.update(&[1; 9], &mut out).unwrap();
        assert!(enc.finish(&mut out).is_err(), "shorter than declared");
    }

    #[test]
    fn non_zero_padding_is_rejected() {
        let (_, key, id) = setup();
        let mut out = Ciphertext::new();
        let mut enc = BlobEncryptor::new_padded(&key, &id, 100, &mut out).unwrap();
        enc.update(&[5; 100], &mut out).unwrap();
        // Write the padding by hand, one byte not zero, then seal as is.
        let pad = (padme(100) - 100) as usize;
        let mut bad_pad = vec![0u8; pad];
        bad_pad[pad - 1] = 1;
        enc.feed(&bad_pad, &mut out).unwrap();
        enc.exact = None;
        enc.finish(&mut out).unwrap();
        let mut back = SecretBuf::new(200).unwrap();
        assert_eq!(
            decrypt_blob_exact(&key, &id, out.as_bytes(), 100, &mut back),
            Err(Error::Malformed("padding not zero"))
        );
        assert!(back.is_empty());
    }

    #[test]
    fn padded_resume_gives_identical_bytes() {
        let (mut rng, key, id) = setup();
        let len = 3 * CHUNK_SIZE + 777;
        let mut data = vec![0u8; len];
        rng.fill_bytes(&mut data);
        let mut whole = Ciphertext::new();
        let mut enc = BlobEncryptor::new_padded(&key, &id, len as u64, &mut whole).unwrap();
        enc.update(&data, &mut whole).unwrap();
        enc.finish(&mut whole).unwrap();
        // Same blob, written as 2 sealed chunks then resumed.
        let mut part = Ciphertext::new();
        let mut enc = BlobEncryptor::new_padded(&key, &id, len as u64, &mut part).unwrap();
        enc.update(&data[..2 * CHUNK_SIZE + 1], &mut part).unwrap();
        assert_eq!(enc.sealed_chunks(), 2);
        let mut rest = Ciphertext::new();
        let mut enc = BlobEncryptor::resume_padded(&key, &id, 2, len as u64).unwrap();
        enc.update(&data[2 * CHUNK_SIZE..], &mut rest).unwrap();
        enc.finish(&mut rest).unwrap();
        let mut joined = part.as_bytes().to_vec();
        joined.extend_from_slice(rest.as_bytes());
        assert_eq!(joined, whole.as_bytes());
    }
}
