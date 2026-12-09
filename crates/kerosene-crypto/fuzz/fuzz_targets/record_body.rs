//! Any bytes as a record body (FORMAT.md 11.5): decoding must never panic,
//! and a body that decodes must re-encode to exactly the same bytes (the
//! encoding is deterministic, padding included).
#![no_main]
use kerosene_crypto::Record;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Pad short inputs so the fuzzer reaches the map decoder, not only the
    // length check.
    let mut body = data.to_vec();
    if !body.is_empty() && body.len() < 256 {
        body.resize(256, 0);
    }
    for b in [data, &body[..]] {
        if let Ok(r) = Record::decode(b) {
            let again = r.encode().expect("a decoded record encodes");
            assert_eq!(again.as_slice(), b, "decode/encode must round-trip");
        }
    }
});
