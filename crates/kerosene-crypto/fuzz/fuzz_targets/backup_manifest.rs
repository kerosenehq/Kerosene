//! Any bytes as a backup manifest, slot-8 body, or hybrid signature
//! (FORMAT.md 17): parsing must never panic, parsed values must round-trip,
//! and forged signatures must never verify.
#![no_main]
use kerosene_crypto::{
    BackupManifest, HybridSignature, VaultSignPublicKey, testing,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = BackupManifest::parse(data) {
        assert_eq!(m.to_bytes().as_slice(), data, "manifest must round-trip");
    }
    if let Ok(vk) = VaultSignPublicKey::from_bytes(data) {
        assert_eq!(vk.to_bytes().as_slice(), data, "slot 8 body must round-trip");
    }
    if let Ok(sig) = HybridSignature::from_bytes(data) {
        assert_eq!(sig.to_bytes().as_slice(), data, "signature must round-trip");
        let keys = testing::vault_keys([9u8; 16], &[8u8; 32]).unwrap();
        let pk = keys.vault_sign_public_key(1).unwrap();
        assert!(pk.verify_manifest_bytes(&[9u8; 16], b"manifest", &sig).is_err());
    }
});
