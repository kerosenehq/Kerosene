//! A real vault header followed by fuzzed slots (FORMAT.md 11.3): parsing
//! must never panic, must round-trip, and a verifier check with any key
//! must not panic or accept a key it was not made from.
#![no_main]
use kerosene_crypto::{AuthTarget, Password, VaultHeader, testing};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fn base() -> &'static Vec<u8> {
    static B: OnceLock<Vec<u8>> = OnceLock::new();
    B.get_or_init(|| {
        let v = testing::create_vault(
            [1; 16],
            &[2; 32],
            &Password::new("pw").unwrap(),
            testing::insecure_params(8, 1, 1).unwrap(),
            [3; 16],
            [4; 12],
            &[5; 32],
            [6; 12],
        )
        .unwrap();
        v.header.to_bytes().as_bytes().to_vec()
    })
}

fuzz_target!(|data: &[u8]| {
    // Splice: prefix and the two base slots, then the fuzzer's slots, then a MAC.
    let b = base();
    let slots_end = b.len() - 32;
    let extra = data.first().copied().unwrap_or(0) % 15;
    let mut h = b[..slots_end].to_vec();
    h[28] = 2 + extra;
    h.extend_from_slice(data.get(1..).unwrap_or(&[]));
    h.extend_from_slice(&[0; 32]);
    let Ok(header) = VaultHeader::parse(&h) else {
        return;
    };
    assert_eq!(header.to_bytes().as_bytes(), &h[..], "parse/serialize must round-trip");
    let key = data.get(1..33).unwrap_or(&[0; 32]);
    for t in [AuthTarget::Password, AuthTarget::Recovery] {
        if header.check_auth(t, key) {
            // Only possible if the fuzzer wrote SHA-256(key) into a verifier.
            assert!(header.has_verifier(t));
        }
    }
    let _ = header.public_params();
});
