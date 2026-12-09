//! Any string as a recovery phrase: never panic; anything accepted must
//! re-encode to a phrase that decodes to the same key.
#![no_main]
use kerosene_crypto::{RecoveryKey, VaultHeader};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &str| {
    let Ok(key) = RecoveryKey::from_phrase(input) else {
        return;
    };
    let words: Vec<_> = key.phrase().unwrap().words().collect();
    let again = RecoveryKey::from_phrase(&words.join(" ")).unwrap();
    let w2: Vec<_> = again.phrase().unwrap().words().collect();
    assert_eq!(words, w2);
    let _ = VaultHeader::parse(&[]);
});
