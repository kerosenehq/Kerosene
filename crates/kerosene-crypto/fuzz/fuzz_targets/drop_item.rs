//! Any bytes as a drop item or slot-7 body (FORMAT.md 16.2, 16.3): opening
//! must fail cleanly and never panic, a parsed drop public key must
//! re-serialize to the same bytes, and the fuzzer's bytes sealed as a
//! payload under the vault's drop key must open to exactly those bytes.
#![no_main]
use kerosene_crypto::{DropKind, DropPublicKey, MAX_DROP_BODY, open_drop, testing};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let vault_id = [3u8; 16];
    let keys = testing::vault_keys(vault_id, &[4; 32]).unwrap();
    assert!(open_drop(&keys, data).is_err(), "forged drop item accepted");
    if let Ok(pk) = DropPublicKey::from_bytes(data) {
        assert_eq!(pk.to_bytes(), data, "slot 7 body must round-trip");
    }
    if data.len() + 4 <= MAX_DROP_BODY {
        let public = keys.drop_public_key(1).unwrap();
        let kind = match data.first().map(|b| b % 3) {
            Some(1) => DropKind::FileUpload,
            Some(2) => DropKind::Panic,
            _ => DropKind::ServerEvent,
        };
        let item = testing::seal_drop(&vault_id, &public, kind, data, &[5; 32], &[6; 32], [7; 24]).unwrap();
        let opened = open_drop(&keys, item.as_bytes()).expect("own item opens");
        assert_eq!(opened.kind, kind);
        assert_eq!(opened.payload.as_slice(), data);
        // A single flipped bit anywhere is refused.
        let mut bad = item.as_bytes().to_vec();
        let at = data.len() * 7919 % bad.len();
        bad[at] ^= 1 << (data.len() % 8);
        assert!(open_drop(&keys, &bad).is_err(), "tampered drop item accepted");
    }
});
