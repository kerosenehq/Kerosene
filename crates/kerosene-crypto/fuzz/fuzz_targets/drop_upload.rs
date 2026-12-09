#![no_main]

use kerosene_crypto::{DropUpload, parse_drop_upload_payload};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(up) = DropUpload::decode_body(data) {
        let re = up.encode_body().expect("decoded DropUpload re-encodes");
        assert_eq!(re.as_slice(), data, "canonical CBOR round-trip");
    }
    let _ = parse_drop_upload_payload(data);
});
