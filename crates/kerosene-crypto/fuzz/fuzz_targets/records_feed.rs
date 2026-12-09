//! Any bytes as a records feed (`GET /api/records.bin`): decoding must
//! never panic or over-allocate, and a feed that decodes must re-encode to
//! exactly the same bytes.
#![no_main]
use kerosene_client::feed;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(snap) = feed::decode(data) {
        assert_eq!(feed::encode(&snap), data, "decode/encode must round-trip");
    }
});
