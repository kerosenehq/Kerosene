//! Any bytes as a panic request (FORMAT.md 13.6): `device_id (16) ||
//! challenge (32) || action (1) || target (16) || signature`. Parsing and
//! verifying must fail cleanly and never panic; a forged signature is never
//! accepted; the device's own signature over the fuzzed fields verifies
//! only as a panic, and only for exactly those fields.
#![no_main]
use kerosene_crypto::{
    DeviceId, HybridSignature, PanicAction, check_panic_target, testing, verify_panic_raw,
    verify_unlock_challenge_raw,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 65 {
        return;
    }
    let vault_id = [3u8; 16];
    let id = DeviceId::from_bytes([0x11; 16]);
    let dev = testing::device_keypair(id, &[0x42; 160]).unwrap();
    let pk = dev.public();
    let claimed = DeviceId::from_bytes(data[0..16].try_into().unwrap());
    let challenge: [u8; 32] = data[16..48].try_into().unwrap();
    let Ok(action) = PanicAction::from_u8(data[48]) else {
        return;
    };
    let target = DeviceId::from_bytes(data[49..65].try_into().unwrap());
    let valid_pair = check_panic_target(&id, action, &target).is_ok();

    if let Ok(sig) = HybridSignature::from_bytes(&data[65..]) {
        assert!(
            verify_panic_raw(
                &pk.pk_ed,
                &pk.pk_mldsa,
                &vault_id,
                &claimed,
                &challenge,
                action,
                &target,
                &sig
            )
            .is_err(),
            "forged panic signature accepted"
        );
    }
    if !valid_pair {
        assert!(dev.sign_panic(&vault_id, &challenge, action, &target).is_err());
        return;
    }
    let sig = dev.sign_panic(&vault_id, &challenge, action, &target).unwrap();
    verify_panic_raw(
        &pk.pk_ed,
        &pk.pk_mldsa,
        &vault_id,
        &id,
        &challenge,
        action,
        &target,
        &sig,
    )
    .expect("own panic signature verifies");
    assert!(
        verify_unlock_challenge_raw(&pk.pk_ed, &pk.pk_mldsa, &vault_id, &id, &challenge, &sig).is_err(),
        "panic signature accepted as an unlock"
    );
    let mut other = challenge;
    other[data.len() % 32] ^= 1;
    assert!(
        verify_panic_raw(
            &pk.pk_ed,
            &pk.pk_mldsa,
            &vault_id,
            &id,
            &other,
            action,
            &target,
            &sig
        )
        .is_err(),
        "panic signature accepted for another challenge"
    );
});
