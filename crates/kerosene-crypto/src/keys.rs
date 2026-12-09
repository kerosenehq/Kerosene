use core::fmt;

use crate::aead::{Aead, XAead};
use hkdf::Hkdf;
use rand_core::CryptoRng;
use sha2::Sha256;

use crate::secret::{Key32, Locked, SecretBuf};
use crate::suite::{SuiteId, labels};
use crate::{Error, Result};

/// `HKDF-SHA-256(salt, ikm, info)` into a locked 32-byte key.
pub(crate) fn hkdf32(salt: &[u8], ikm: &[u8], info: &[u8]) -> Result<Key32> {
    let mut out = Key32::zeroed()?;
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, &mut out[..])
        .expect("32 bytes is a valid HKDF-SHA-256 output length");
    Ok(out)
}

/// A ChaCha20-Poly1305 instance in locked memory.
pub(crate) type LockedAead = Locked<Aead>;
/// An XChaCha20-Poly1305 instance in locked memory (FORMAT.md 11.2).
pub(crate) type LockedXAead = Locked<XAead>;

pub(crate) fn aead(key: &Key32) -> Result<LockedAead> {
    Aead::new(key)
}

pub(crate) fn random32<R: CryptoRng + ?Sized>(rng: &mut R) -> Result<Key32> {
    let mut k = Key32::zeroed()?;
    rng.fill_bytes(&mut k[..]);
    Ok(k)
}

/// Seals `plaintext` into `out` (ciphertext followed by the 16-byte tag).
pub(crate) fn seal_into(aead: &Aead, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8], out: &mut [u8]) {
    aead.seal(nonce, aad, plaintext, out)
}

/// Opens `sealed` (ciphertext followed by tag) into `out`, which must be
/// `sealed.len() - 16` bytes. On failure `out` is wiped.
pub(crate) fn open_into(
    aead: &Aead,
    nonce: &[u8; 12],
    aad: &[u8],
    sealed: &[u8],
    out: &mut [u8],
) -> Result<()> {
    aead.open(nonce, aad, sealed, out)
}

// ---------------------------------------------------------------------------

/// A random 128-bit blob identifier. Not secret: it may be logged.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BlobId([u8; 16]);

impl BlobId {
    /// A new random ID.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut id = [0u8; 16];
        rng.fill_bytes(&mut id);
        BlobId(id)
    }

    /// Wraps raw bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        BlobId(bytes)
    }

    /// Parses the 32-character lowercase hex form.
    pub fn from_hex(hex: &str) -> Result<Self> {
        let bytes = hex.as_bytes();
        if bytes.len() != 32 {
            return Err(Error::Malformed("blob id length"));
        }
        let nibble = |c: u8| match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            _ => Err(Error::Malformed("blob id is not lowercase hex")),
        };
        let mut id = [0u8; 16];
        for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
            id[i] = nibble(pair[0])? << 4 | nibble(pair[1])?;
        }
        Ok(BlobId(id))
    }

    /// The raw bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// The path below `blobs/`: `ab/cd/abcd…` (FORMAT.md 5.1).
    pub fn relative_path(&self) -> String {
        let h = self.to_string();
        format!("{}/{}/{}", &h[0..2], &h[2..4], h)
    }
}

impl fmt::Display for BlobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for BlobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BlobId({self})")
    }
}

/// The random 256-bit key of one blob. No `Debug`, `Display` or `Clone`.
pub struct FileKey(pub(crate) Key32);

impl FileKey {
    /// A new random file key.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Result<Self> {
        Ok(FileKey(random32(rng)?))
    }
}

/// A file key wrapped under `K_wrap`, as stored in the index: 62 bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct WrappedFileKey([u8; WrappedFileKey::LEN]);

impl WrappedFileKey {
    /// Encoded length: suite (2) + nonce (12) + key (32) + tag (16).
    pub const LEN: usize = 62;

    /// Parses stored bytes, checking length and suite.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes: [u8; Self::LEN] = bytes
            .try_into()
            .map_err(|_| Error::Malformed("wrapped key length"))?;
        SuiteId::from_u16(u16::from_be_bytes([bytes[0], bytes[1]]))?;
        Ok(WrappedFileKey(bytes))
    }

    /// The stored form.
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl fmt::Debug for WrappedFileKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WrappedFileKey(..)")
    }
}

/// The keys of an unlocked vault: the master key and its subkeys
/// (FORMAT.md 3.1). Dropping this value wipes them. No `Debug` or `Clone`.
pub struct VaultKeys {
    vault_id: [u8; 16],
    pub(crate) master: Key32,
    index: Key32,
    wrap: LockedAead,
    pub(crate) mac: Key32,
    // E2EE subkeys (FORMAT.md 11.1).
    pub(crate) meta: LockedXAead,
    pub(crate) name: Key32,
    pub(crate) state_seal: LockedXAead,
    pub(crate) state_tag: Key32,
    pub(crate) server: Key32,
}

impl VaultKeys {
    pub(crate) fn derive(vault_id: [u8; 16], master: Key32) -> Result<Self> {
        let index = hkdf32(&vault_id, &master[..], labels::INDEX)?;
        let wrap = aead(&hkdf32(&vault_id, &master[..], labels::FILE_KEY_WRAP)?)?;
        let mac = hkdf32(&vault_id, &master[..], labels::HEADER_MAC)?;
        let meta = XAead::new(&*hkdf32(&vault_id, &master[..], labels::META)?)?;
        let name = hkdf32(&vault_id, &master[..], labels::NAME_MAC)?;
        let state = hkdf32(&vault_id, &master[..], labels::STATE)?;
        let state_seal = XAead::new(&*hkdf32(&vault_id, &state[..], labels::STATE_SEAL)?)?;
        let state_tag = hkdf32(&vault_id, &state[..], labels::STATE_TAG)?;
        let server = hkdf32(&vault_id, &master[..], labels::SERVER_INDEX)?;
        Ok(VaultKeys {
            vault_id,
            master,
            index,
            wrap,
            mac,
            meta,
            name,
            state_seal,
            state_tag,
            server,
        })
    }

    #[cfg(any(test, feature = "insecure-test-params"))]
    pub(crate) fn index_key_for_tests(&self) -> &[u8; 32] {
        &self.index
    }

    /// The vault ID these keys belong to.
    pub fn vault_id(&self) -> &[u8; 16] {
        &self.vault_id
    }

    /// The SQLCipher key statement value, `x'<64 hex>'`, in locked memory
    /// (FORMAT.md 8).
    pub fn sqlcipher_key(&self) -> Result<SecretBuf> {
        sqlcipher_key_of(&self.index)
    }

    /// `K_server`, the one key an E2EE client hands the server (FORMAT.md
    /// 11.1), as 32 raw bytes in locked memory.
    pub fn server_key(&self) -> Result<SecretBuf> {
        SecretBuf::from_slice(&self.server[..])
    }

    /// Wraps `key` for storage in the index row of `blob` (FORMAT.md 5.2).
    pub fn wrap_file_key<R: CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        key: &FileKey,
        blob: &BlobId,
    ) -> WrappedFileKey {
        let mut nonce = [0u8; 12];
        rng.fill_bytes(&mut nonce);
        self.wrap_file_key_with_nonce(key, blob, nonce)
    }

    pub(crate) fn wrap_file_key_with_nonce(
        &self,
        key: &FileKey,
        blob: &BlobId,
        nonce: [u8; 12],
    ) -> WrappedFileKey {
        let suite = SuiteId::SUITE_1.to_be_bytes();
        let mut out = [0u8; WrappedFileKey::LEN];
        out[0..2].copy_from_slice(&suite);
        out[2..14].copy_from_slice(&nonce);
        seal_into(&self.wrap, &nonce, &wrap_aad(blob), &key.0[..], &mut out[14..]);
        WrappedFileKey(out)
    }

    /// Unwraps a stored file key. Fails if it belongs to another blob or
    /// another vault, or was modified.
    pub fn unwrap_file_key(&self, wrapped: &WrappedFileKey, blob: &BlobId) -> Result<FileKey> {
        let w = &wrapped.0;
        let nonce: [u8; 12] = w[2..14].try_into().expect("12 bytes");
        let mut key = Key32::zeroed()?;
        open_into(&self.wrap, &nonce, &wrap_aad(blob), &w[14..], &mut key[..])?;
        Ok(FileKey(key))
    }
}

/// The SQLCipher key statement value for a raw 32-byte key: `x'<64 hex>'`.
pub fn sqlcipher_key_of(key: &[u8; 32]) -> Result<SecretBuf> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = SecretBuf::new(67)?;
    out.extend_from_slice(b"x'")?;
    for &b in key.iter() {
        out.extend_from_slice(&[HEX[(b >> 4) as usize], HEX[(b & 15) as usize]])?;
    }
    out.extend_from_slice(b"'")?;
    Ok(out)
}

fn wrap_aad(blob: &BlobId) -> [u8; 18] {
    let mut aad = [0u8; 18];
    aad[0..2].copy_from_slice(&SuiteId::SUITE_1.to_be_bytes());
    aad[2..].copy_from_slice(blob.as_bytes());
    aad
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    fn keys(seed: u8) -> VaultKeys {
        let mut m = Key32::zeroed().unwrap();
        m.fill(seed);
        VaultKeys::derive([seed; 16], m).unwrap()
    }

    #[test]
    fn blob_id_hex_roundtrip_and_path() {
        let id = BlobId::from_bytes([0xab, 0xcd, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 0xff]);
        let hex = id.to_string();
        assert_eq!(hex, "abcd0102030405060708090a0b0c0dff");
        assert_eq!(BlobId::from_hex(&hex).unwrap(), id);
        assert_eq!(id.relative_path(), format!("ab/cd/{hex}"));
        assert!(BlobId::from_hex("ABCD0102030405060708090a0b0c0dff").is_err());
        assert!(BlobId::from_hex("abcd").is_err());
    }

    #[test]
    fn file_key_wrap_binds_blob_and_vault() {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let k = keys(1);
        let a = BlobId::generate(&mut rng);
        let b = BlobId::generate(&mut rng);
        let fk = FileKey::generate(&mut rng).unwrap();
        let w = k.wrap_file_key(&mut rng, &fk, &a);
        assert_eq!(*k.unwrap_file_key(&w, &a).unwrap().0, *fk.0);
        assert_eq!(k.unwrap_file_key(&w, &b).err(), Some(Error::Decrypt));
        assert_eq!(keys(2).unwrap_file_key(&w, &a).err(), Some(Error::Decrypt));
        let mut bad = *w.as_bytes();
        bad[20] ^= 1;
        let bad = WrappedFileKey::from_bytes(&bad).unwrap();
        assert_eq!(k.unwrap_file_key(&bad, &a).err(), Some(Error::Decrypt));
        let mut suite0 = *w.as_bytes();
        suite0[1] = 0;
        assert_eq!(
            WrappedFileKey::from_bytes(&suite0).err(),
            Some(Error::UnsupportedSuite)
        );
    }

    #[test]
    fn subkeys_are_distinct() {
        let k = keys(7);
        assert_ne!(*k.index, *k.mac);
        assert_ne!(*k.index, *k.master);
        let sql = k.sqlcipher_key().unwrap();
        assert_eq!(sql.len(), 67);
        assert!(sql.as_slice().starts_with(b"x'") && sql.as_slice().ends_with(b"'"));
    }
}
