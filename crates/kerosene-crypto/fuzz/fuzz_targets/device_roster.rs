#![no_main]

use kerosene_crypto::DeviceRoster;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(roster) = DeviceRoster::decode(data) {
        let re = roster.encode().expect("decoded roster must re-encode");
        assert_eq!(re.as_slice(), data, "canonical roster encoding");
    }
});
