//! Any bytes as a wrapped file key: unwrapping must fail cleanly.
#![no_main]
use kerosene_crypto::{BlobId, WrappedFileKey, testing};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let keys = testing::vault_keys([4; 16], &[5; 32]).unwrap();
    let Ok(w) = WrappedFileKey::from_bytes(data) else {
        return;
    };
    assert!(
        keys.unwrap_file_key(&w, &BlobId::from_bytes([6; 16])).is_err(),
        "forged wrapped key opened"
    );
});
