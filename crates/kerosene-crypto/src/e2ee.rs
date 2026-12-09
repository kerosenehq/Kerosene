//! E2EE records, name tags and the state record (FORMAT.md 11.5 to 11.7).

use hmac::{Hmac, KeyInit, Mac};
use rand_core::CryptoRng;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::keys::VaultKeys;
use crate::record::{NodeId, Record, check_name};
use crate::secret::SecretBuf;
use crate::suite::SuiteId;
use crate::{Ciphertext, Error, Result};

const NONCE: usize = 24;
const TAG: usize = 16;
/// Bytes a sealed record or state adds to its body: suite, nonce, tag.
pub const SEAL_OVERHEAD: usize = 2 + NONCE + TAG;
const STATE_BODY: usize = 48;
/// Length of a sealed state record.
pub const STATE_LEN: usize = STATE_BODY + SEAL_OVERHEAD;

fn hmac(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn record_aad(node: &NodeId) -> [u8; 18] {
    let mut aad = [0u8; 18];
    aad[..2].copy_from_slice(&SuiteId::SUITE_1.to_be_bytes());
    aad[2..].copy_from_slice(node.as_bytes());
    aad
}

fn state_aad(vault_id: &[u8; 16]) -> [u8; 23] {
    let mut aad = [0u8; 23];
    aad[..2].copy_from_slice(&SuiteId::SUITE_1.to_be_bytes());
    aad[2..18].copy_from_slice(vault_id);
    aad[18..].copy_from_slice(b"state");
    aad
}

/// Splits `suite || nonce || sealed` and checks the suite.
fn envelope(bytes: &[u8]) -> Result<([u8; NONCE], &[u8])> {
    if bytes.len() < SEAL_OVERHEAD {
        return Err(Error::Malformed("sealed record too short"));
    }
    SuiteId::from_u16(u16::from_be_bytes([bytes[0], bytes[1]]))?;
    let nonce = bytes[2..2 + NONCE].try_into().expect("24 bytes");
    Ok((nonce, &bytes[2 + NONCE..]))
}

/// The counter, record count and digest of a vault (FORMAT.md 11.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultState {
    /// Starts at 1 and grows by exactly 1 with every accepted write.
    pub counter: u64,
    /// The XOR of every record's tag, and how many there are.
    pub digest: StateDigest,
}

/// The XOR of record tags and their number. Adding and removing a tag are
/// the same constant-time operation; the count tells them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StateDigest {
    count: u64,
    xor: [u8; 32],
}

impl StateDigest {
    /// The digest of an empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// XORs in the tag of a record that joins the set.
    pub fn add(&mut self, tag: &[u8; 32]) {
        self.count += 1;
        self.xor.iter_mut().zip(tag).for_each(|(a, b)| *a ^= b);
    }

    /// XORs out the tag of a record that leaves the set.
    pub fn remove(&mut self, tag: &[u8; 32]) -> Result<()> {
        self.count = self.count.checked_sub(1).ok_or(Error::StateMismatch)?;
        self.xor.iter_mut().zip(tag).for_each(|(a, b)| *a ^= b);
        Ok(())
    }

    /// Number of records.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// The 32-byte XOR.
    pub fn xor(&self) -> &[u8; 32] {
        &self.xor
    }

    fn matches(&self, other: &StateDigest) -> bool {
        bool::from(self.xor.ct_eq(&other.xor)) && self.count == other.count
    }
}

impl VaultState {
    /// The rollback check of FORMAT.md 11.7: the records a client received
    /// must give this state's digest, and its counter must not be below the
    /// highest the client has seen for the vault.
    pub fn check(&self, received: &StateDigest, highest_seen: Option<u64>) -> Result<()> {
        if !self.digest.matches(received) {
            return Err(Error::StateMismatch);
        }
        if highest_seen.is_some_and(|h| self.counter < h) {
            return Err(Error::Rollback);
        }
        Ok(())
    }
}

impl VaultKeys {
    /// Seals a record for `node` (FORMAT.md 11.5) with a random nonce.
    pub fn seal_record<R: CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        node: &NodeId,
        record: &Record,
    ) -> Result<Ciphertext> {
        let mut nonce = [0u8; NONCE];
        rng.fill_bytes(&mut nonce);
        self.seal_record_with_nonce(node, record, nonce)
    }

    pub(crate) fn seal_record_with_nonce(
        &self,
        node: &NodeId,
        record: &Record,
        nonce: [u8; NONCE],
    ) -> Result<Ciphertext> {
        let body = record.encode()?;
        let mut out = vec![0u8; body.len() + SEAL_OVERHEAD];
        out[..2].copy_from_slice(&SuiteId::SUITE_1.to_be_bytes());
        out[2..2 + NONCE].copy_from_slice(&nonce);
        self.meta
            .seal(&nonce, &record_aad(node), body.as_slice(), &mut out[2 + NONCE..]);
        let mut ct = Ciphertext::with_capacity(out.len());
        ct.extend_from_slice(&out);
        Ok(ct)
    }

    /// Opens and validates the record of `node`.
    pub fn open_record(&self, node: &NodeId, record: &[u8]) -> Result<Record> {
        let (nonce, sealed) = envelope(record)?;
        let len = sealed.len() - TAG;
        if len == 0 || len > crate::record::MAX_BODY {
            return Err(Error::Malformed("record body length"));
        }
        let mut body = SecretBuf::new(len)?;
        body.resize(len)?;
        self.meta
            .open(&nonce, &record_aad(node), sealed, body.as_mut_slice())?;
        Record::decode(body.as_slice())
    }

    /// The live name tag: `HMAC(K_name, 0x01 || parent || name)` for an NFC
    /// name (FORMAT.md 11.6).
    pub fn live_name_tag(&self, parent: &NodeId, name: &str) -> Result<[u8; 32]> {
        check_name(name)?;
        Ok(hmac(&self.name, &[&[0x01], parent.as_bytes(), name.as_bytes()]))
    }

    /// The unnamed tag of a node in the trash or a root:
    /// `HMAC(K_name, 0x02 || node_id)`.
    pub fn unnamed_name_tag(&self, node: &NodeId) -> [u8; 32] {
        hmac(&self.name, &[&[0x02], node.as_bytes()])
    }

    /// The name tag `node` must carry given its record.
    pub fn name_tag(&self, node: &NodeId, record: &Record) -> Result<[u8; 32]> {
        match (&record.parent, &record.name) {
            (Some(parent), Some(name)) if record.is_live_named() => self.live_name_tag(parent, name),
            _ => Ok(self.unnamed_name_tag(node)),
        }
    }

    /// The state tag of one stored record: `HMAC(K_state_tag, node_id || record)`.
    pub fn record_tag(&self, node: &NodeId, record: &[u8]) -> [u8; 32] {
        hmac(&self.state_tag, &[node.as_bytes(), record])
    }

    /// Seals the state record (FORMAT.md 11.7) with a random nonce.
    pub fn seal_state<R: CryptoRng + ?Sized>(&self, rng: &mut R, state: &VaultState) -> Ciphertext {
        let mut nonce = [0u8; NONCE];
        rng.fill_bytes(&mut nonce);
        self.seal_state_with_nonce(state, nonce)
    }

    pub(crate) fn seal_state_with_nonce(&self, state: &VaultState, nonce: [u8; NONCE]) -> Ciphertext {
        let mut body = [0u8; STATE_BODY];
        body[..8].copy_from_slice(&state.counter.to_be_bytes());
        body[8..16].copy_from_slice(&state.digest.count.to_be_bytes());
        body[16..].copy_from_slice(&state.digest.xor);
        let mut out = [0u8; STATE_LEN];
        out[..2].copy_from_slice(&SuiteId::SUITE_1.to_be_bytes());
        out[2..2 + NONCE].copy_from_slice(&nonce);
        self.state_seal
            .seal(&nonce, &state_aad(self.vault_id()), &body, &mut out[2 + NONCE..]);
        let mut ct = Ciphertext::with_capacity(STATE_LEN);
        ct.extend_from_slice(&out);
        ct
    }

    /// Opens the state record.
    pub fn open_state(&self, bytes: &[u8]) -> Result<VaultState> {
        if bytes.len() != STATE_LEN {
            return Err(Error::Malformed("state record length"));
        }
        let (nonce, sealed) = envelope(bytes)?;
        let mut body = [0u8; STATE_BODY];
        self.state_seal
            .open(&nonce, &state_aad(self.vault_id()), sealed, &mut body)?;
        let counter = u64::from_be_bytes(body[..8].try_into().expect("8"));
        if counter == 0 {
            return Err(Error::Malformed("state counter is 0"));
        }
        Ok(VaultState {
            counter,
            digest: StateDigest {
                count: u64::from_be_bytes(body[8..16].try_into().expect("8")),
                xor: body[16..].try_into().expect("32"),
            },
        })
    }
}

/// Length of a reload bundle (FORMAT.md 11.10).
pub const SESSION_BUNDLE_LEN: usize = 2 + 16 + NONCE + 32 + TAG;

fn session_aad(vault_id: &[u8; 16]) -> [u8; 25] {
    let mut aad = [0u8; 25];
    aad[..2].copy_from_slice(&SuiteId::SUITE_1.to_be_bytes());
    aad[2..18].copy_from_slice(vault_id);
    aad[18..].copy_from_slice(b"session");
    aad
}

impl VaultKeys {
    /// Seals the master key under a session secret `S` (FORMAT.md 11.10).
    pub fn seal_session<R: CryptoRng + ?Sized>(&self, rng: &mut R, secret: &[u8]) -> Result<Ciphertext> {
        let mut nonce = [0u8; NONCE];
        rng.fill_bytes(&mut nonce);
        self.seal_session_with_nonce(secret, nonce)
    }

    pub(crate) fn seal_session_with_nonce(&self, secret: &[u8], nonce: [u8; NONCE]) -> Result<Ciphertext> {
        let vault_id = *self.vault_id();
        let k = crate::aead::XAead::new(&*crate::keys::hkdf32(
            &vault_id,
            secret,
            crate::suite::labels::SESSION,
        )?)?;
        let mut out = [0u8; SESSION_BUNDLE_LEN];
        out[..2].copy_from_slice(&SuiteId::SUITE_1.to_be_bytes());
        out[2..18].copy_from_slice(&vault_id);
        out[18..18 + NONCE].copy_from_slice(&nonce);
        k.seal(
            &nonce,
            &session_aad(&vault_id),
            &self.master[..],
            &mut out[18 + NONCE..],
        );
        let mut ct = Ciphertext::with_capacity(SESSION_BUNDLE_LEN);
        ct.extend_from_slice(&out);
        Ok(ct)
    }

    /// Opens a reload bundle with the session secret and derives every key
    /// again (FORMAT.md 11.10).
    pub fn open_session(secret: &[u8], bundle: &[u8]) -> Result<VaultKeys> {
        if bundle.len() != SESSION_BUNDLE_LEN {
            return Err(Error::Malformed("session bundle length"));
        }
        SuiteId::from_u16(u16::from_be_bytes([bundle[0], bundle[1]]))?;
        let vault_id: [u8; 16] = bundle[2..18].try_into().expect("16");
        let nonce: [u8; NONCE] = bundle[18..18 + NONCE].try_into().expect("24");
        let k = crate::aead::XAead::new(&*crate::keys::hkdf32(
            &vault_id,
            secret,
            crate::suite::labels::SESSION,
        )?)?;
        let mut master = crate::secret::Key32::zeroed()?;
        k.open(
            &nonce,
            &session_aad(&vault_id),
            &bundle[18 + NONCE..],
            &mut master[..],
        )?;
        VaultKeys::derive(vault_id, master)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::NodeKind;
    use crate::secret::Key32;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    fn keys(seed: u8) -> VaultKeys {
        let mut m = Key32::zeroed().unwrap();
        m.fill(seed);
        VaultKeys::derive([seed; 16], m).unwrap()
    }

    fn file(parent: NodeId, name: &str) -> Record {
        let mut r = Record::new(NodeKind::File, 1, 2);
        r.parent = Some(parent);
        r.name = Some(name.into());
        r.size = Some(10);
        r.blob = Some([9; 16]);
        r
    }

    #[test]
    fn record_is_bound_to_its_node_and_vault() {
        let k = keys(1);
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let (a, b) = (NodeId::from_bytes([1; 16]), NodeId::from_bytes([2; 16]));
        let sealed = k.seal_record(&mut rng, &a, &file(b, "x.txt")).unwrap();
        assert!(k.open_record(&a, sealed.as_bytes()).unwrap() == file(b, "x.txt"));
        assert_eq!(
            k.open_record(&b, sealed.as_bytes()).err(),
            Some(Error::Decrypt),
            "copied to another node"
        );
        assert_eq!(
            keys(2).open_record(&a, sealed.as_bytes()).err(),
            Some(Error::Decrypt),
            "another vault"
        );
        let mut bad = sealed.as_bytes().to_vec();
        for i in [0, 1, 2, 30, bad.len() - 1] {
            bad[i] ^= 1;
            assert!(k.open_record(&a, &bad).is_err(), "byte {i}");
            bad[i] ^= 1;
        }
        // Two seals of the same record differ (random nonce).
        let again = k.seal_record(&mut rng, &a, &file(b, "x.txt")).unwrap();
        assert_ne!(again.as_bytes(), sealed.as_bytes());
    }

    #[test]
    fn session_bundle_reopens_the_same_keys() {
        let k = keys(1);
        let mut rng = ChaCha20Rng::seed_from_u64(3);
        let b = k.seal_session(&mut rng, &[5; 32]).unwrap();
        assert_eq!(b.len(), SESSION_BUNDLE_LEN);
        let back = VaultKeys::open_session(&[5; 32], b.as_bytes()).unwrap();
        assert_eq!(back.vault_id(), k.vault_id());
        assert_eq!(*back.index_key_for_tests(), *k.index_key_for_tests());
        assert!(
            VaultKeys::open_session(&[6; 32], b.as_bytes()).is_err(),
            "wrong secret"
        );
        let mut bad = b.as_bytes().to_vec();
        bad[5] ^= 1; // the vault ID is bound
        assert!(VaultKeys::open_session(&[5; 32], &bad).is_err());
    }

    #[test]
    fn name_tags() {
        let k = keys(1);
        let p = NodeId::from_bytes([1; 16]);
        let n = NodeId::from_bytes([3; 16]);
        let live = k.name_tag(&n, &file(p, "a")).unwrap();
        assert_eq!(live, k.live_name_tag(&p, "a").unwrap());
        assert_ne!(live, k.live_name_tag(&p, "A").unwrap(), "no case folding");
        assert_ne!(live, k.live_name_tag(&NodeId::from_bytes([2; 16]), "a").unwrap());
        assert!(k.live_name_tag(&p, "e\u{301}").is_err(), "NFD refused");
        let mut trashed = file(p, "a");
        trashed.trashed = Some((5, n));
        assert_eq!(k.name_tag(&n, &trashed).unwrap(), k.unnamed_name_tag(&n));
        assert_ne!(k.unnamed_name_tag(&n), k.unnamed_name_tag(&p));
    }

    #[test]
    fn state_detects_replay_drop_and_rollback() {
        let k = keys(1);
        let mut rng = ChaCha20Rng::seed_from_u64(2);
        let p = NodeId::from_bytes([1; 16]);
        let nodes: Vec<NodeId> = (10..14).map(|i| NodeId::from_bytes([i; 16])).collect();
        let mut stored: Vec<Vec<u8>> = nodes
            .iter()
            .enumerate()
            .map(|(i, n)| {
                k.seal_record(&mut rng, n, &file(p, &format!("f{i}")))
                    .unwrap()
                    .as_bytes()
                    .to_vec()
            })
            .collect();
        let mut digest = StateDigest::new();
        for (n, r) in nodes.iter().zip(&stored) {
            digest.add(&k.record_tag(n, r));
        }
        let s1 = VaultState { counter: 1, digest };
        let sealed1 = k.seal_state(&mut rng, &s1);
        assert_eq!(k.open_state(sealed1.as_bytes()).unwrap(), s1);

        // Rename f0: XOR out the old tag, XOR in the new one.
        let old = stored[0].clone();
        stored[0] = k
            .seal_record(&mut rng, &nodes[0], &file(p, "renamed"))
            .unwrap()
            .as_bytes()
            .to_vec();
        let mut d2 = digest;
        d2.remove(&k.record_tag(&nodes[0], &old)).unwrap();
        d2.add(&k.record_tag(&nodes[0], &stored[0]));
        let s2 = VaultState {
            counter: 2,
            digest: d2,
        };

        let received = |records: &[(NodeId, Vec<u8>)]| {
            let mut d = StateDigest::new();
            records.iter().for_each(|(n, r)| d.add(&k.record_tag(n, r)));
            d
        };
        let current: Vec<(NodeId, Vec<u8>)> = nodes.iter().copied().zip(stored.iter().cloned()).collect();
        assert!(s2.check(&received(&current), Some(1)).is_ok());

        let mut replayed = current.clone();
        replayed[0].1 = old;
        assert_eq!(
            s2.check(&received(&replayed), None),
            Err(Error::StateMismatch),
            "replayed record"
        );
        assert_eq!(
            s2.check(&received(&current[1..]), None),
            Err(Error::StateMismatch),
            "dropped record"
        );
        let mut moved = current.clone();
        moved[1].1 = current[2].1.clone();
        assert_eq!(
            s2.check(&received(&moved), None),
            Err(Error::StateMismatch),
            "record on another node"
        );
        assert_eq!(s1.check(&digest, Some(2)), Err(Error::Rollback), "older state");

        let mut bad = sealed1.as_bytes().to_vec();
        bad[40] ^= 1;
        assert!(k.open_state(&bad).is_err());
        assert!(keys(2).open_state(sealed1.as_bytes()).is_err(), "another vault");
    }
}
