//! Signed online backup primitives (FORMAT.md section 17).
//!
//! A vault's signing keypair (`Ed25519 + ML-DSA-65`) is deterministically
//! derived from the master key `M` and an epoch number. Its public half sits
//! MAC-covered in header slot type 8 so servers and offline verifiers can check
//! hybrid backup manifest signatures, while every unlocking client re-derives
//! slot 8 from `M` and refuses a mismatch.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::device::{ED25519_PK_LEN, HybridSignature, ML_DSA_65_PK_LEN};
use crate::keys::{BlobId, VaultKeys};
use crate::pq;
use crate::secret::{Key32, SecretBuf};
use crate::suite::labels;
use crate::{Error, Result};

/// Wire version of a backup manifest body (FORMAT.md 17.3).
pub const BACKUP_MANIFEST_VERSION: u8 = 1;

/// Length of header slot type 8 body: `epoch (4) || pk_ed (32) || pk_mldsa (1952)`.
pub const VAULT_SIGN_KEY_BODY_LEN: usize = 4 + ED25519_PK_LEN + ML_DSA_65_PK_LEN;

/// Fixed wire length of a [`BackupManifest`] body (FORMAT.md 17.3):
/// `version (1) || vault_id (16) || created (8) || state_counter (8) || state_digest (32)
///  || roster_version (8) || header_sha256 (32) || index_sha256 (32)
///  || blob_count (8) || blobs_sha256 (32)`.
pub const BACKUP_MANIFEST_LEN: usize = 1 + 16 + 8 + 8 + 32 + 8 + 32 + 32 + 8 + 32;

/// Public half of a vault's hybrid signing key, stored MAC-covered in header
/// slot type 8 (`epoch (4) || pk_ed (32) || pk_mldsa (1952)`, FORMAT.md 17.2).
#[derive(Clone, PartialEq, Eq)]
pub struct VaultSignPublicKey {
    /// Epoch number, starting at 1.
    pub epoch: u32,
    /// Ed25519 public key (32 bytes).
    pub pk_ed: [u8; ED25519_PK_LEN],
    /// ML-DSA-65 public key (1,952 bytes).
    pub pk_mldsa: Box<[u8; ML_DSA_65_PK_LEN]>,
}

impl VaultSignPublicKey {
    /// Serializes to the 1,988-byte slot-8 body.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(VAULT_SIGN_KEY_BODY_LEN);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.pk_ed);
        out.extend_from_slice(&self.pk_mldsa[..]);
        out
    }

    /// Parses a 1,988-byte slot-8 body. Rejects epoch 0.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != VAULT_SIGN_KEY_BODY_LEN {
            return Err(Error::Malformed("vault signing key slot length"));
        }
        let epoch = u32::from_be_bytes(bytes[..4].try_into().expect("4"));
        if epoch == 0 {
            return Err(Error::Malformed("vault signing key epoch is 0"));
        }
        let pk_ed: [u8; ED25519_PK_LEN] = bytes[4..4 + ED25519_PK_LEN].try_into().expect("32");
        let pk_mldsa = Box::new(bytes[4 + ED25519_PK_LEN..].try_into().expect("1952"));
        Ok(VaultSignPublicKey {
            epoch,
            pk_ed,
            pk_mldsa,
        })
    }

    /// Constant-time comparison used when verifying slot 8 on unlock.
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.epoch == other.epoch
            && bool::from(self.pk_ed.ct_eq(&other.pk_ed))
            && bool::from(self.pk_mldsa[..].ct_eq(&other.pk_mldsa[..]))
    }

    /// Verifies a hybrid backup manifest signature (FORMAT.md 17.4).
    /// Rejects if either Ed25519 or ML-DSA-65 fails.
    pub fn verify_manifest(&self, manifest: &BackupManifest, sig: &HybridSignature) -> Result<()> {
        let body = manifest.to_bytes();
        self.verify_manifest_bytes(&manifest.vault_id, &body, sig)
    }

    /// Verifies a hybrid backup manifest signature over raw `body` bytes.
    pub fn verify_manifest_bytes(
        &self,
        vault_id: &[u8; 16],
        body: &[u8],
        sig: &HybridSignature,
    ) -> Result<()> {
        let msg = backup_manifest_message(vault_id, body);
        pq::hybrid_verify(&self.pk_ed, &self.pk_mldsa, &msg, sig)
    }
}

impl core::fmt::Debug for VaultSignPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VaultSignPublicKey")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// Derived hybrid `Ed25519 + ML-DSA-65` vault signing keypair. Never stored on
/// disk; re-derived on demand from `M` and `epoch`. No `Debug` or `Clone`.
pub struct VaultSignKeyPair {
    public: VaultSignPublicKey,
    seed_ed: Key32,
    seed_mldsa: Key32,
}

impl VaultSignKeyPair {
    /// Derives the deterministic vault signing keypair for `(vault_id, master, epoch)`
    /// (`FORMAT.md` 17.1):
    /// `seed = HKDF-SHA-256(vault_id, M, "kerosene/suite1/vault-sign" || epoch_be4, 64)`.
    pub(crate) fn derive(vault_id: &[u8; 16], master: &Key32, epoch: u32) -> Result<Self> {
        if epoch == 0 {
            return Err(Error::Malformed("vault signing key epoch is 0"));
        }
        let mut info = [0u8; 30];
        info[..26].copy_from_slice(labels::VAULT_SIGN);
        info[26..30].copy_from_slice(&epoch.to_be_bytes());
        let mut seed = SecretBuf::new(64)?;
        seed.resize(64)?;
        Hkdf::<Sha256>::new(Some(vault_id), &master[..])
            .expand(&info, seed.as_mut_slice())
            .expect("64 bytes is a valid HKDF-SHA-256 length");

        let mut seed_ed = Key32::zeroed()?;
        seed_ed.copy_from_slice(&seed.as_slice()[..32]);
        let mut seed_mldsa = Key32::zeroed()?;
        seed_mldsa.copy_from_slice(&seed.as_slice()[32..64]);

        let pk_ed = pq::ed25519_public_from_seed(&seed_ed)?;
        let pk_mldsa = Box::new(pq::mldsa65_public_from_seed(&seed_mldsa)?);

        Ok(VaultSignKeyPair {
            public: VaultSignPublicKey {
                epoch,
                pk_ed,
                pk_mldsa,
            },
            seed_ed,
            seed_mldsa,
        })
    }

    /// The public key placed in header slot type 8.
    pub fn public(&self) -> &VaultSignPublicKey {
        &self.public
    }

    /// The epoch number.
    pub fn epoch(&self) -> u32 {
        self.public.epoch
    }

    /// Produces the hybrid Ed25519 + ML-DSA-65 signature over `manifest` (FORMAT.md 17.4).
    pub fn sign_manifest(&self, manifest: &BackupManifest) -> Result<HybridSignature> {
        let body = manifest.to_bytes();
        self.sign_manifest_bytes(&manifest.vault_id, &body)
    }

    /// Produces the hybrid signature over raw manifest `body` bytes.
    pub fn sign_manifest_bytes(&self, vault_id: &[u8; 16], body: &[u8]) -> Result<HybridSignature> {
        let msg = backup_manifest_message(vault_id, body);
        pq::hybrid_sign(&self.seed_ed, &self.seed_mldsa, &msg)
    }
}

impl VaultKeys {
    /// Derives the vault's hybrid signing keypair for `epoch` (starting at 1).
    pub fn vault_sign_keypair(&self, epoch: u32) -> Result<VaultSignKeyPair> {
        VaultSignKeyPair::derive(self.vault_id(), &self.master, epoch)
    }

    /// Derives the vault's public signing key for `epoch` (slot type 8).
    pub fn vault_sign_public_key(&self, epoch: u32) -> Result<VaultSignPublicKey> {
        Ok(self.vault_sign_keypair(epoch)?.public)
    }
}

/// The domain-separated message signed for a backup manifest (FORMAT.md 17.4):
/// `"kerosene/suite1/backup-manifest" || 0x00 || vault_id (16) || body`.
pub fn backup_manifest_message(vault_id: &[u8; 16], body: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(labels::BACKUP_MANIFEST.len() + 16 + body.len());
    msg.extend_from_slice(labels::BACKUP_MANIFEST);
    msg.extend_from_slice(vault_id);
    msg.extend_from_slice(body);
    msg
}

/// Computes `(blob_count, blobs_sha256)` over the sorted `(blob_id || file_length)`
/// list (FORMAT.md 17.3). Rejects duplicate blob IDs.
pub fn hash_blob_list(blobs: &[(BlobId, u64)]) -> Result<(u64, [u8; 32])> {
    let mut sorted = blobs.to_vec();
    sorted.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    for pair in sorted.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(Error::Malformed("duplicate blob id in backup manifest"));
        }
    }
    let mut h = Sha256::new();
    for (id, len) in &sorted {
        h.update(id.as_bytes());
        h.update(len.to_be_bytes());
    }
    Ok((sorted.len() as u64, h.finalize().into()))
}

/// A backup generation's manifest body (FORMAT.md 17.3, 177 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupManifest {
    /// Vault ID (16 bytes).
    pub vault_id: [u8; 16],
    /// Snapshot creation time, Unix milliseconds (signed 64-bit big-endian).
    pub created: i64,
    /// State counter of the snapshot (`>= 1`).
    pub state_counter: u64,
    /// 32-byte XOR state digest at `state_counter` (all zeros only in an unsigned pending manifest).
    pub state_digest: [u8; 32],
    /// Device roster version from slot 5 (`0` when no device roster exists).
    pub roster_version: u64,
    /// `SHA-256(vault.header)` of this snapshot.
    pub header_sha256: [u8; 32],
    /// `SHA-256(index.db)` of this snapshot.
    pub index_sha256: [u8; 32],
    /// Number of referenced blobs in this snapshot.
    pub blob_count: u64,
    /// `SHA-256` over the sorted `(blob_id (16) || file_length (8, big-endian))` list.
    pub blobs_sha256: [u8; 32],
}

impl BackupManifest {
    /// Serializes to the 177-byte canonical wire form (FORMAT.md 17.3).
    pub fn to_bytes(&self) -> [u8; BACKUP_MANIFEST_LEN] {
        let mut out = [0u8; BACKUP_MANIFEST_LEN];
        out[0] = BACKUP_MANIFEST_VERSION;
        out[1..17].copy_from_slice(&self.vault_id);
        out[17..25].copy_from_slice(&self.created.to_be_bytes());
        out[25..33].copy_from_slice(&self.state_counter.to_be_bytes());
        out[33..65].copy_from_slice(&self.state_digest);
        out[65..73].copy_from_slice(&self.roster_version.to_be_bytes());
        out[73..105].copy_from_slice(&self.header_sha256);
        out[105..137].copy_from_slice(&self.index_sha256);
        out[137..145].copy_from_slice(&self.blob_count.to_be_bytes());
        out[145..177].copy_from_slice(&self.blobs_sha256);
        out
    }

    /// Parses a 177-byte manifest body. Rejects wrong length, unknown version,
    /// or `state_counter == 0`.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != BACKUP_MANIFEST_LEN {
            return Err(Error::Malformed("backup manifest length"));
        }
        if bytes[0] != BACKUP_MANIFEST_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let vault_id: [u8; 16] = bytes[1..17].try_into().expect("16");
        let created = i64::from_be_bytes(bytes[17..25].try_into().expect("8"));
        let state_counter = u64::from_be_bytes(bytes[25..33].try_into().expect("8"));
        if state_counter == 0 {
            return Err(Error::Malformed("backup manifest state counter is 0"));
        }
        let state_digest: [u8; 32] = bytes[33..65].try_into().expect("32");
        let roster_version = u64::from_be_bytes(bytes[65..73].try_into().expect("8"));
        let header_sha256: [u8; 32] = bytes[73..105].try_into().expect("32");
        let index_sha256: [u8; 32] = bytes[105..137].try_into().expect("32");
        let blob_count = u64::from_be_bytes(bytes[137..145].try_into().expect("8"));
        let blobs_sha256: [u8; 32] = bytes[145..177].try_into().expect("32");
        Ok(BackupManifest {
            vault_id,
            created,
            state_counter,
            state_digest,
            roster_version,
            header_sha256,
            index_sha256,
            blob_count,
            blobs_sha256,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keys(seed: u8) -> VaultKeys {
        let mut m = Key32::zeroed().unwrap();
        m.fill(seed);
        VaultKeys::derive([seed; 16], m).unwrap()
    }

    #[test]
    fn vault_sign_key_manifest_sign_verify_and_half_tamper() {
        let k = test_keys(0x5a);
        let kp1 = k.vault_sign_keypair(1).unwrap();
        let pk1 = kp1.public();
        assert_eq!(VaultSignPublicKey::from_bytes(&pk1.to_bytes()).unwrap(), *pk1);
        assert!(VaultSignPublicKey::from_bytes(&[0u8; VAULT_SIGN_KEY_BODY_LEN]).is_err());

        // Different epochs yield distinct signing keys.
        let pk2 = k.vault_sign_public_key(2).unwrap();
        assert!(!pk1.ct_eq(&pk2));

        let b1 = BlobId::from_bytes([0x02; 16]);
        let b2 = BlobId::from_bytes([0x01; 16]);
        let (count, blobs_hash) = hash_blob_list(&[(b1, 100), (b2, 200)]).unwrap();
        let (count_rev, blobs_hash_rev) = hash_blob_list(&[(b2, 200), (b1, 100)]).unwrap();
        assert_eq!(count, 2);
        assert_eq!((count, blobs_hash), (count_rev, blobs_hash_rev));
        assert!(hash_blob_list(&[(b1, 100), (b1, 100)]).is_err());

        let m = BackupManifest {
            vault_id: *k.vault_id(),
            created: 1_764_500_000_000,
            state_counter: 7,
            state_digest: [0xaa; 32],
            roster_version: 2,
            header_sha256: [0xbb; 32],
            index_sha256: [0xcc; 32],
            blob_count: count,
            blobs_sha256: blobs_hash,
        };
        let bytes = m.to_bytes();
        assert_eq!(bytes.len(), BACKUP_MANIFEST_LEN);
        assert_eq!(BackupManifest::parse(&bytes).unwrap(), m);

        let sig = kp1.sign_manifest(&m).unwrap();
        assert!(pk1.verify_manifest(&m, &sig).is_ok());
        assert!(pk2.verify_manifest(&m, &sig).is_err());

        // Tampering any manifest byte fails verification.
        for pos in [0, 1, 17, 25, 33, 65, 73, 105, 137, 145, BACKUP_MANIFEST_LEN - 1] {
            let mut bad = bytes;
            bad[pos] ^= 1;
            assert!(pk1.verify_manifest_bytes(&m.vault_id, &bad, &sig).is_err());
        }

        // Only Ed25519 valid (ML-DSA corrupted) -> refused.
        let mut bad_ml = sig.to_bytes();
        bad_ml[64] ^= 0x80;
        let bad_ml_sig = HybridSignature::from_bytes(&bad_ml).unwrap();
        assert_eq!(pk1.verify_manifest(&m, &bad_ml_sig), Err(Error::SignatureInvalid));

        // Only ML-DSA valid (Ed25519 corrupted) -> refused.
        let mut bad_ed = sig.to_bytes();
        bad_ed[0] ^= 0x01;
        let bad_ed_sig = HybridSignature::from_bytes(&bad_ed).unwrap();
        assert_eq!(pk1.verify_manifest(&m, &bad_ed_sig), Err(Error::SignatureInvalid));
    }
}
