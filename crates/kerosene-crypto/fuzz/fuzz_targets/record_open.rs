//! Any bytes as a sealed record or state record: opening must fail cleanly
//! and never panic. A record sealed by the fuzzer's own body must open.
#![no_main]
use kerosene_crypto::{NodeId, Record, testing};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let keys = testing::vault_keys([3; 16], &[4; 32]).unwrap();
    let node = NodeId::from_bytes([5; 16]);
    assert!(keys.open_record(&node, data).is_err(), "forged record accepted");
    assert!(keys.open_state(data).is_err(), "forged state accepted");
    let mut body = data.to_vec();
    body.resize(body.len().div_ceil(256).max(1) * 256, 0);
    if let Ok(r) = Record::decode(&body) {
        let sealed = testing::seal_record(&keys, &node, &r, [6; 24]).unwrap();
        assert!(keys.open_record(&node, sealed.as_bytes()).unwrap() == r);
    }
});
