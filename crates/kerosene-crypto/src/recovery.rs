use std::sync::OnceLock;

use rand_core::CryptoRng;
use sha2::{Digest, Sha256};

use crate::keys::random32;
use crate::secret::{Key32, Locked};
use crate::{Error, Result};

const WORDLIST: &str = include_str!("wordlist/bip39-english.txt");
const WORDS: usize = 24;

pub(crate) fn wordlist() -> &'static [&'static str] {
    static LIST: OnceLock<Vec<&'static str>> = OnceLock::new();
    LIST.get_or_init(|| {
        let list: Vec<_> = WORDLIST.lines().collect();
        assert_eq!(list.len(), 2048, "BIP-39 list must have 2048 words");
        list
    })
}

/// The 256-bit recovery key (FORMAT.md 5.3). No `Debug`, `Display` or `Clone`.
pub struct RecoveryKey(pub(crate) Key32);

/// The 24 words of a recovery key, as word-list indices in locked memory.
pub struct RecoveryPhrase(Locked<[u16; WORDS]>);

impl RecoveryPhrase {
    /// The words, in order, for showing once at `init`.
    pub fn words(&self) -> impl Iterator<Item = &'static str> + '_ {
        let list = wordlist();
        self.0.iter().map(move |&i| list[i as usize])
    }
}

impl RecoveryKey {
    /// A new random recovery key.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Result<Self> {
        Ok(RecoveryKey(random32(rng)?))
    }

    /// The 24-word encoding: 256 key bits then the first 8 bits of
    /// SHA-256(key), in 11-bit groups.
    pub fn phrase(&self) -> Result<RecoveryPhrase> {
        let mut bits = Locked::new([0u8; 33])?;
        bits[..32].copy_from_slice(&self.0[..]);
        bits[32] = Sha256::digest(&self.0[..])[0];
        let mut out = Locked::new([0u16; WORDS])?;
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = read_11(&bits, i * 11);
        }
        Ok(RecoveryPhrase(out))
    }

    /// Parses a phrase typed by a person. Words are separated by whitespace,
    /// matched case-insensitively, and may be cut to their first four letters.
    pub fn from_phrase(input: &str) -> Result<Self> {
        let mut bits = Locked::new([0u8; 33])?;
        let mut count = 0;
        for word in input.split_whitespace() {
            if count == WORDS {
                return Err(Error::RecoveryPhrase("more than 24 words"));
            }
            let index = lookup(word).ok_or(Error::RecoveryPhrase("unknown word"))?;
            write_11(&mut bits, count * 11, index);
            count += 1;
        }
        if count != WORDS {
            return Err(Error::RecoveryPhrase("fewer than 24 words"));
        }
        let mut key = Key32::zeroed()?;
        key.copy_from_slice(&bits[..32]);
        if Sha256::digest(&key[..])[0] != bits[32] {
            return Err(Error::RecoveryPhrase("checksum mismatch, a word is wrong"));
        }
        Ok(RecoveryKey(key))
    }
}

fn read_11(bits: &[u8; 33], start: usize) -> u16 {
    (0..11).fold(0u16, |acc, k| {
        let bit = start + k;
        (acc << 1) | ((bits[bit / 8] >> (7 - bit % 8)) & 1) as u16
    })
}

fn write_11(bits: &mut [u8; 33], start: usize, value: u16) {
    for k in 0..11 {
        let bit = start + k;
        if (value >> (10 - k)) & 1 == 1 {
            bits[bit / 8] |= 1 << (7 - bit % 8);
        }
    }
}

fn lookup(word: &str) -> Option<u16> {
    // No lowercase copy: the typed words are secret and must not land in
    // unlocked heap memory.
    if !word.is_ascii() || word.is_empty() {
        return None;
    }
    let list = wordlist();
    if let Some(i) = list.iter().position(|w| w.eq_ignore_ascii_case(word)) {
        return Some(i as u16);
    }
    if word.len() < 4 {
        return None;
    }
    // BIP-39 words are unique in their first four letters, so a typed word
    // of four or more letters that is a prefix of exactly one word selects it.
    let is_prefix = |w: &str| w.len() >= word.len() && w[..word.len()].eq_ignore_ascii_case(word);
    let mut hits = list.iter().enumerate().filter(|(_, w)| is_prefix(w));
    let (i, _) = hits.next()?;
    hits.next().is_none().then_some(i as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;
    use sha2::Digest;

    #[test]
    fn wordlist_is_canonical() {
        let digest = Sha256::digest(WORDLIST.as_bytes());
        assert_eq!(
            hex::encode(digest),
            "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
        );
        let list = wordlist();
        assert!(list.windows(2).all(|w| w[0] < w[1]), "sorted, for binary search");
        // Four-letter prefixes are unique.
        let mut p: Vec<_> = list.iter().map(|w| &w[..w.len().min(4)]).collect();
        p.dedup();
        assert_eq!(p.len(), 2048);
    }

    #[test]
    fn bip39_reference_vectors() {
        // From the BIP-39 reference vectors (trezor/python-mnemonic, 256-bit entropy).
        let cases = [
            (
                "0000000000000000000000000000000000000000000000000000000000000000",
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
            ),
            (
                "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
                "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
            ),
            (
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
            ),
        ];
        for (entropy, phrase) in cases {
            let mut k = Key32::zeroed().unwrap();
            k.copy_from_slice(&hex::decode(entropy).unwrap());
            let key = RecoveryKey(k);
            let words: Vec<_> = key.phrase().unwrap().words().collect();
            assert_eq!(words.join(" "), phrase);
            assert_eq!(*RecoveryKey::from_phrase(phrase).unwrap().0, *key.0);
        }
    }

    #[test]
    fn roundtrip_prefixes_case_and_errors() {
        let mut rng = ChaCha20Rng::seed_from_u64(9);
        let key = RecoveryKey::generate(&mut rng).unwrap();
        let words: Vec<_> = key.phrase().unwrap().words().collect();
        let short: Vec<String> = words.iter().map(|w| w[..w.len().min(4)].to_uppercase()).collect();
        assert_eq!(*RecoveryKey::from_phrase(&short.join("\n  ")).unwrap().0, *key.0);

        let mut wrong = words.clone();
        wrong.swap(0, 1);
        if wrong != words {
            assert!(RecoveryKey::from_phrase(&wrong.join(" ")).is_err());
        }
        assert!(RecoveryKey::from_phrase(&words[..23].join(" ")).is_err());
        assert!(RecoveryKey::from_phrase(&format!("{} zoo", words.join(" "))).is_err());
        assert!(RecoveryKey::from_phrase(&words.join(" ").replacen(words[0], "notaword", 1)).is_err());
        assert_eq!(lookup("abandonx"), None);
        assert_eq!(lookup("aban"), Some(0));
        assert_eq!(lookup("zoo"), Some(2047));
        assert_eq!(lookup("ağır"), None);
    }
}
