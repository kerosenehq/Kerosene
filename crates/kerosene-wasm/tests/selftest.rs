//! The native build of the browser crate passes the self-test against the
//! suite 1 vectors.

use kerosene_crypto::secret::{LockPolicy, set_lock_policy};

const VECTORS: &str = include_str!("../../kerosene-crypto/tests/vectors/suite1.json");

#[test]
fn selftest_passes_natively() {
    set_lock_policy(LockPolicy::BestEffort);
    let n = kerosene_wasm::selftest::selftest_inner(VECTORS).unwrap();
    assert!(n >= 20, "only {n} checks ran");
}

const E2EE_VECTORS: &str = include_str!("../../kerosene-crypto/tests/vectors/suite1-e2ee.json");

#[test]
fn e2ee_selftest_passes_natively() {
    set_lock_policy(LockPolicy::BestEffort);
    let n = kerosene_wasm::selftest::selftest_e2ee_inner(E2EE_VECTORS).unwrap();
    assert!(n >= 70, "only {n} checks ran");
}

#[test]
fn e2ee_selftest_rejects_a_changed_record() {
    set_lock_policy(LockPolicy::BestEffort);
    let mut v: serde_json::Value = serde_json::from_str(E2EE_VECTORS).unwrap();
    let rec = v["records"][3]["record"].as_str().unwrap().to_string();
    let flipped = format!("{}{}", &rec[..60], if &rec[60..61] == "0" { "1" } else { "0" });
    v["records"][3]["record"] = format!("{flipped}{}", &rec[61..]).into();
    assert!(kerosene_wasm::selftest::selftest_e2ee_inner(&v.to_string()).is_err());
}

#[test]
fn selftest_rejects_a_changed_vector() {
    set_lock_policy(LockPolicy::BestEffort);
    // Flip one hex digit of the first blob case's sha256.
    let mut v: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    let sha = v["blobs"]["cases"][1]["sha256"].as_str().unwrap().to_string();
    let flipped = format!("{}{}", if sha.starts_with('0') { '1' } else { '0' }, &sha[1..]);
    v["blobs"]["cases"][1]["sha256"] = flipped.into();
    assert!(kerosene_wasm::selftest::selftest_inner(&v.to_string()).is_err());
}
