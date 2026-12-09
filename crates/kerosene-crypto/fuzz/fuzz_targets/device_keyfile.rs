#![no_main]

use kerosene_crypto::{DeviceKeyPair, Password};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = DeviceKeyPair::parse_keyfile_public(data);
    if let Ok(pw) = Password::new("fuzz") {
        // Rejects hostile KDF params before Argon2id; only small params run KDF.
        if let Ok((_, params)) = DeviceKeyPair::parse_keyfile_public(data)
            && params.m_cost_kib() <= 1024
            && params.t_cost() <= 2
            && params.p_cost() == 1
        {
            let _ = DeviceKeyPair::open_keyfile(data, &pw);
        }
    }
});
