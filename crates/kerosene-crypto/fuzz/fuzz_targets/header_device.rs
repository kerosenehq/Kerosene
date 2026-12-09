#![no_main]

use kerosene_crypto::{DEVICE_SEEDS_LEN, DeviceId, VaultHeader, testing};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(header) = VaultHeader::parse(data) {
        let _ = header.device_ids();
        let _ = header.roster_digest();
        let dev = testing::device_keypair(DeviceId::from_bytes([1; 16]), &[2u8; DEVICE_SEEDS_LEN])
            .unwrap();
        let _ = header.unlock_with_device(&dev);
    }
});
