//! Any bytes as `vault.header`: parsing and unlocking must never panic, and a
//! parsed header must serialize back to exactly the input.
#![no_main]
use kerosene_crypto::{Password, VaultHeader, testing};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(header) = VaultHeader::parse(data) else {
        return;
    };
    assert_eq!(
        header.to_bytes().as_bytes(),
        data,
        "parse/serialize must round-trip"
    );
    let rk = testing::recovery_key(&[7; 32]).unwrap();
    assert!(header.unlock_with_recovery(&rk).is_err(), "random header opened");
    // Run Argon2id only for cheap parameters; the read bounds cap the rest.
    if header
        .password_params()
        .is_some_and(|p| p.m_cost_kib() <= 256 && p.t_cost() <= 2)
    {
        assert!(header.unlock_with_password(&Password::new("x").unwrap()).is_err());
    }
});
