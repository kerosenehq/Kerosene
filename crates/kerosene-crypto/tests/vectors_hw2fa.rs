//! Test vectors for FORMAT.md section 14 (optional hardware second factor:
//! WebAuthn PRF / FIDO2 hmac-secret slot type 6 and HKDF key mixing).

#![cfg(feature = "insecure-test-params")]

use kerosene_crypto::{AuthTarget, HwFactorParams, Password, VaultHeader, testing};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/suite1-hw2fa.json");

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn generate() -> Value {
    let vault_id = [0x42u8; 16];
    let master = [0x11u8; 32];
    let pw = Password::new("hardware-2fa-test-password").unwrap();
    let params = testing::insecure_params(64, 1, 1).unwrap();
    let salt = [0x22u8; 16];
    let pw_nonce = [0x33u8; 12];
    let recovery = [0x55u8; 32];
    let rc_nonce = [0x66u8; 12];

    let mut nv = testing::create_vault(
        vault_id, &master, &pw, params, salt, pw_nonce, &recovery, rc_nonce,
    )
    .unwrap();
    let base_pub = nv.header.public_params().unwrap();
    let base_pk = base_pub.derive(&pw).unwrap();
    nv.header
        .set_verifiers(&nv.keys, &base_pk, Some(&nv.recovery))
        .unwrap();

    let prf_salt = [0x77u8; 32];
    let cred_id = b"kerosene-webauthn-cred-0123456789".to_vec();
    let rp_id = Some("kerosene.local".to_owned());
    let hw_params = HwFactorParams {
        prf_salt,
        cred_id: cred_id.clone(),
        rp_id: rp_id.clone(),
    };
    let hw_secret = [0x99u8; 32];

    let mut rng = ChaCha20Rng::from_seed([0xaau8; 32]);
    nv.header
        .change_password_with_hw(&mut rng, &nv.keys, &pw, params, &hw_params, &hw_secret)
        .unwrap();

    let hdr_bytes = nv.header.to_bytes();
    let new_pub = nv.header.public_params().unwrap();
    let (slot_key, auth_key) = testing::password_keys_with_hw(&new_pub, &pw, &hw_secret).unwrap();

    json!({
        "format": "FORMAT.md section 14 (optional hardware second factor)",
        "vault_id": hex(&vault_id),
        "master_key": hex(&master),
        "password": "hardware-2fa-test-password",
        "recovery_key": hex(&recovery),
        "hw_secret": hex(&hw_secret),
        "hw_params": {
            "prf_salt": hex(&prf_salt),
            "cred_id": hex(&cred_id),
            "rp_id": rp_id,
            "slot6_body": hex(&hw_params.to_bytes().unwrap()),
        },
        "kdf": {
            "m_cost_kib": new_pub.kdf().m_cost_kib(),
            "t_cost": new_pub.kdf().t_cost(),
            "p_cost": new_pub.kdf().p_cost(),
            "salt": hex(&new_pub.to_bytes()[28..44]),
        },
        "derived": {
            "k_slot_pw": hex(&slot_key),
            "k_auth_pw": hex(&auth_key),
            "verifier_sha256": hex(&Sha256::digest(auth_key)),
        },
        "header": {
            "bytes": hex(hdr_bytes.as_bytes()),
            "sha256": hex(&Sha256::digest(hdr_bytes.as_bytes())),
        }
    })
}

#[test]
fn suite1_hw2fa_vectors_match() {
    let actual = generate();
    if std::env::var_os("UPDATE_VECTORS").is_some() {
        let mut s = serde_json::to_string_pretty(&actual).unwrap();
        s.push('\n');
        std::fs::write(PATH, s).unwrap();
    }
    let committed: Value = serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap();
    assert_eq!(actual, committed);
}

#[test]
fn committed_hw2fa_header_enforces_2fa_and_keeps_recovery_independent() {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap();
    let raw = hex_decode(v["header"]["bytes"].as_str().unwrap());
    let hdr = VaultHeader::parse(&raw).unwrap();
    assert!(hdr.has_hw_factor());
    let parsed_hw = hdr.hw_factor().unwrap();
    assert_eq!(
        parsed_hw.prf_salt.as_slice(),
        hex_decode(v["hw_params"]["prf_salt"].as_str().unwrap()).as_slice()
    );
    assert_eq!(
        parsed_hw.cred_id,
        hex_decode(v["hw_params"]["cred_id"].as_str().unwrap())
    );
    assert_eq!(parsed_hw.rp_id.as_deref(), v["hw_params"]["rp_id"].as_str());

    let pw = Password::new(v["password"].as_str().unwrap()).unwrap();
    let hw_secret: [u8; 32] = hex_decode(v["hw_secret"].as_str().unwrap()).try_into().unwrap();
    let wrong_hw = [0x12u8; 32];

    // Password alone MUST fail (neither verifier nor slot key matches).
    let pub_params = hdr.public_params().unwrap();
    let pw_only = pub_params.derive(&pw).unwrap();
    assert!(!hdr.check_auth(AuthTarget::Password, pw_only.auth_key().unwrap().as_slice()));
    assert!(hdr.unlock_with_password(&pw).is_err());

    // Wrong hardware secret MUST fail.
    assert!(hdr.unlock_with_password_and_hw(&pw, &wrong_hw).is_err());

    // Password + correct hardware secret MUST succeed and pass verifier.
    let pk_hw = pub_params.derive_with_hw(&pw, &hw_secret).unwrap();
    assert!(hdr.check_auth(AuthTarget::Password, pk_hw.auth_key().unwrap().as_slice()));
    let keys = hdr.unlock_with_password_keys(&pk_hw).unwrap();
    assert_eq!(keys.vault_id(), &hdr.vault_id());

    // Recovery key MUST remain completely independent of hardware 2FA!
    let rec_bytes: [u8; 32] = hex_decode(v["recovery_key"].as_str().unwrap())
        .try_into()
        .unwrap();
    let rk = testing::recovery_key(&rec_bytes).unwrap();
    let rec_keys = hdr.unlock_with_recovery(&rk).unwrap();
    assert_eq!(rec_keys.vault_id(), &hdr.vault_id());

    // Resetting password via recovery clears slot 6 and restores password-only unlock.
    let mut recovered = hdr.clone();
    let mut rng = ChaCha20Rng::from_seed([0xbbu8; 32]);
    let kdf = testing::insecure_params(64, 1, 1).unwrap();
    recovered.change_password(&mut rng, &rec_keys, &pw, kdf).unwrap();
    assert!(!recovered.has_hw_factor());
    assert!(recovered.unlock_with_password(&pw).is_ok());
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
