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
    // Run Argon2id only when every password slot the unlock would try has
    // cheap parameters: a header may carry several, and the read bounds
    // allow up to 4 GiB each, past libFuzzer's memory limit.
    let slots = testing::password_slot_params(&header);
    if slots
        .iter()
        .map_while(Option::as_ref)
        .all(|p| p.m_cost_kib() <= 256 && p.t_cost() <= 2)
    {
        assert!(header.unlock_with_password(&Password::new("x").unwrap()).is_err());
    }
});
