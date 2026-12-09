//! Generated passphrases and a rough password strength estimate.
//!
//! Argon2id's cost is fixed (FORMAT.md 4): what stops a well-funded
//! guesser is the password itself. Kerosene offers a passphrase of
//! [`PASSPHRASE_WORDS`] words drawn uniformly from the BIP-39 list (11
//! bits each, 77 bits for seven), and asks a second time before keeping a
//! password [`estimate_bits`] rates below [`WEAK_BITS`].

use rand_core::CryptoRng;

use crate::recovery::wordlist;
use crate::secret::SecretBuf;
use crate::{Error, Result};

/// Words in a generated passphrase: 77 bits.
pub const PASSPHRASE_WORDS: usize = 7;
/// Below this estimate a password needs a second confirmation.
pub const WEAK_BITS: u32 = 64;

/// A new passphrase of `words` words (at least 7), separated by spaces, in
/// locked memory.
pub fn generate_passphrase<R: CryptoRng + ?Sized>(rng: &mut R, words: usize) -> Result<SecretBuf> {
    if words < PASSPHRASE_WORDS {
        return Err(Error::Malformed("a passphrase has at least 7 words"));
    }
    let list = wordlist();
    let mut out = SecretBuf::new(words * 9)?;
    for i in 0..words {
        let mut b = [0u8; 2];
        rng.fill_bytes(&mut b);
        // 2048 words: 11 of the 16 random bits, no bias.
        let w = list[(u16::from_le_bytes(b) & 0x7ff) as usize];
        if i > 0 {
            out.extend_from_slice(b" ")?;
        }
        out.extend_from_slice(w.as_bytes())?;
        b.fill(0);
    }
    Ok(out)
}

/// A deliberately cautious estimate of a password's strength, in bits.
///
/// Four or more words all from the BIP-39 list (separated by spaces,
/// hyphens or dots) count 11 bits each, as if drawn at random. Anything
/// else counts half of what its length and character classes would give
/// a random string: people choose patterns, and this cannot see them.
pub fn estimate_bits(password: &str) -> u32 {
    let words: Vec<String> = password
        .split(|c: char| c.is_whitespace() || c == '-' || c == '.')
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect();
    let list = wordlist();
    if words.len() >= 4 && words.iter().all(|w| list.binary_search(&w.as_str()).is_ok()) {
        let mut unique = words.clone();
        unique.sort();
        unique.dedup();
        return 11 * unique.len() as u32;
    }
    let mut pool = 0u32;
    let has = |f: fn(char) -> bool| password.chars().any(f);
    if has(|c| c.is_ascii_lowercase()) {
        pool += 26;
    }
    if has(|c| c.is_ascii_uppercase()) {
        pool += 26;
    }
    if has(|c| c.is_ascii_digit()) {
        pool += 10;
    }
    if has(|c| c.is_ascii_punctuation() || c == ' ') {
        pool += 33;
    }
    if has(|c| !c.is_ascii()) {
        pool += 100;
    }
    let chars = password.chars().count() as f64;
    (chars * f64::from(pool.max(1)).log2() / 2.0).floor() as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passphrases() {
        use rand_core::SeedableRng;
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(7);
        let p = generate_passphrase(&mut rng, 7).unwrap();
        let text = std::str::from_utf8(p.as_slice()).unwrap();
        assert_eq!(text.split(' ').count(), 7);
        assert!(estimate_bits(text) >= 70, "{}", estimate_bits(text));
        assert!(generate_passphrase(&mut rng, 6).is_err());
        let q = generate_passphrase(&mut rng, 7).unwrap();
        assert_ne!(p.as_slice(), q.as_slice());
    }

    #[test]
    fn estimates() {
        assert!(estimate_bits("Password123!") < WEAK_BITS);
        assert!(estimate_bits("hunter2") < WEAK_BITS);
        assert!(
            estimate_bits("abandon ability able about") < WEAK_BITS,
            "4 words: 44 bits"
        );
        assert!(estimate_bits("abandon ability able about above absent absorb") >= WEAK_BITS);
        // A repeated word counts once.
        assert_eq!(estimate_bits("able able able able able able able"), 11);
        assert!(estimate_bits("kx7#Qm2$vL9!pR4&wT8@zN") >= WEAK_BITS);
    }
}
