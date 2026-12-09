//! Suite 1 post-quantum device key test vectors (FORMAT.md section 13).
//!
//! Built from fixed inputs and compared with `tests/vectors/suite1-pq.json`.
//! `tools/verify_vectors.py` independently re-implements section 13 using
//! Python's `cryptography` (OpenSSL 4 underneath) and cross-verifies every
//! value, including ML-KEM-768 and ML-DSA-65.
//!
//! Regenerate:
//! `KEROSENE_REGEN_VECTORS=1 cargo test -p kerosene-crypto --test vectors_pq`

#![cfg(target_os = "linux")]

use kerosene_crypto::{
    AuthTarget, DEVICE_KEYFILE_LEN, DEVICE_PUBLIC_LEN, DEVICE_SEEDS_LEN, DeviceId, DeviceKeyPair,
    DevicePublicKey, DeviceRole, DeviceRoster, DeviceRosterEntry, HYBRID_SIG_LEN, HybridSignature,
    PanicAction, Password, RosterDigest, VaultHeader, panic_message, testing, verify_panic_raw,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/suite1-pq.json");

fn seq<const N: usize>(start: u8) -> [u8; N] {
    core::array::from_fn(|i| start.wrapping_add(i as u8))
}

const PASSWORD: &str = "Kerosene g\u{00fc}zel g\u{0306}";
const DEV_PASSPHRASE: &str = "laptop-key-g\u{00fc}zel-g\u{0306}";

fn build() -> Value {
    let vault_id: [u8; 16] = seq(0x00);
    let master: [u8; 32] = seq(0x40);
    let salt: [u8; 16] = seq(0x80);
    let pw_nonce: [u8; 12] = seq(0xa0);
    let recovery: [u8; 32] = seq(0xc0);
    let rc_nonce: [u8; 12] = seq(0xe0);
    let (m, t, p) = (64, 2, 1);

    let password = Password::new(PASSWORD).unwrap();
    let params = testing::insecure_params(m, t, p).unwrap();
    let mut vault = testing::create_vault(
        vault_id, &master, &password, params, salt, pw_nonce, &recovery, rc_nonce,
    )
    .unwrap();
    let pw_keys = vault.header.public_params().unwrap().derive(&password).unwrap();
    vault
        .header
        .set_verifiers(&vault.keys, &pw_keys, Some(&vault.recovery))
        .unwrap();

    // Device 1: interactive client with unlock slot.
    let dev1_id = DeviceId::from_bytes(seq(0x11));
    let dev1_seeds: [u8; DEVICE_SEEDS_LEN] = seq(0x21);
    let dev1 = testing::device_keypair(dev1_id, &dev1_seeds).unwrap();

    // Device 2: sync peer without unlock slot.
    let dev2_id = DeviceId::from_bytes(seq(0x22));
    let dev2_seeds: [u8; DEVICE_SEEDS_LEN] = seq(0x61);
    let dev2 = testing::device_keypair(dev2_id, &dev2_seeds).unwrap();

    // Encrypted device.key (KRSD) for device 1.
    let dev_pw = Password::new(DEV_PASSPHRASE).unwrap();
    let kf_salt: [u8; 16] = seq(0x70);
    let kf_nonce: [u8; 24] = seq(0x90);
    let keyfile = testing::seal_device_keyfile(&dev1, &dev_pw, params, kf_salt, kf_nonce).unwrap();
    assert_eq!(keyfile.len(), DEVICE_KEYFILE_LEN);

    // Sealed device roster.
    let mut roster = DeviceRoster::new(1).unwrap();
    roster
        .upsert(DeviceRosterEntry {
            public: dev1.public().clone(),
            role: DeviceRole::Client,
            can_unlock: true,
            created: 1_732_400_000_000,
            name: "ThinkPad".into(),
        })
        .unwrap();
    roster
        .upsert(DeviceRosterEntry {
            public: dev2.public().clone(),
            role: DeviceRole::Sync,
            can_unlock: false,
            created: 1_732_400_005_000,
            name: "Backup Pi".into(),
        })
        .unwrap();
    let roster_nonce: [u8; 24] = seq(0xb0);
    let (sealed_roster, roster_digest) = testing::seal_roster(&vault.keys, &roster, roster_nonce).unwrap();

    // Add device 1 unlock slot (type 4) and roster digest slot (type 5).
    let eph_sk_x: [u8; 32] = seq(0x31);
    let ml_enc_seed: [u8; 32] = seq(0x51);
    let dev_slot_nonce: [u8; 12] = seq(0xd1);
    testing::put_device_slot(
        &mut vault.header,
        &vault.keys,
        dev1.public(),
        &eph_sk_x,
        &ml_enc_seed,
        dev_slot_nonce,
    )
    .unwrap();
    vault
        .header
        .set_roster_digest(&vault.keys, roster_digest)
        .unwrap();
    let header_bytes = vault.header.to_bytes();

    // Hybrid signatures (challenge-response unlock + sync manifest).
    let challenge: [u8; 32] = seq(0xf0);
    let auth_sig = dev1.sign_unlock_challenge(&vault_id, &challenge).unwrap();
    assert_eq!(auth_sig.to_bytes().len(), HYBRID_SIG_LEN);
    let sync_body = b"{\"counter\":42,\"vault\":\"sync\"}";
    let sync_sig = dev2.sign_sync_manifest(&vault_id, sync_body).unwrap();
    // Panic: device 1 locks and blocks device 2 (FORMAT.md 13.6).
    let panic_challenge: [u8; 32] = seq(0xd0);
    let panic_msg = panic_message(
        &vault_id,
        &dev1_id,
        &panic_challenge,
        PanicAction::LockAndBlock,
        &dev2_id,
    )
    .unwrap();
    let panic_sig = dev1
        .sign_panic(&vault_id, &panic_challenge, PanicAction::LockAndBlock, &dev2_id)
        .unwrap();

    json!({
        "comment": "Kerosene format v1, suite 1 post-quantum device keys. See docs/FORMAT.md section 13.",
        "vault": {
            "vault_id": hex::encode(vault_id),
            "master_key": hex::encode(master),
            "password": PASSWORD,
            "m_cost_kib": m, "t_cost": t, "p_cost": p,
            "salt": hex::encode(salt),
            "password_nonce": hex::encode(pw_nonce),
            "recovery_key": hex::encode(recovery),
            "recovery_nonce": hex::encode(rc_nonce),
        },
        "device1": {
            "device_id": dev1_id.to_string(),
            "seeds": hex::encode(dev1_seeds),
            "pk_x": hex::encode(dev1.public().pk_x),
            "pk_ml_sha256": hex::encode(Sha256::digest(&dev1.public().pk_ml[..])),
            "pk_ed": hex::encode(dev1.public().pk_ed),
            "pk_mldsa_sha256": hex::encode(Sha256::digest(&dev1.public().pk_mldsa[..])),
            "public_bundle_sha256": hex::encode(Sha256::digest(dev1.public().to_bytes())),
            "public_bundle_len": DEVICE_PUBLIC_LEN,
            "fingerprint": hex::encode(dev1.public().fingerprint()),
            "fingerprint_short": dev1.public().fingerprint_short(),
        },
        "device2": {
            "device_id": dev2_id.to_string(),
            "seeds": hex::encode(dev2_seeds),
            "fingerprint": hex::encode(dev2.public().fingerprint()),
        },
        "keyfile": {
            "passphrase": DEV_PASSPHRASE,
            "m_cost_kib": m, "t_cost": t, "p_cost": p,
            "salt": hex::encode(kf_salt),
            "nonce": hex::encode(kf_nonce),
            "len": keyfile.len(),
            "sha256": hex::encode(Sha256::digest(keyfile.as_bytes())),
            "bytes": hex::encode(keyfile.as_bytes()),
        },
        "device_slot": {
            "eph_sk_x": hex::encode(eph_sk_x),
            "ml_enc_seed": hex::encode(ml_enc_seed),
            "nonce": hex::encode(dev_slot_nonce),
        },
        "roster": {
            "version": 1,
            "nonce": hex::encode(roster_nonce),
            "digest_hash": hex::encode(roster_digest.hash),
            "sealed_len": sealed_roster.len(),
            "sealed_sha256": hex::encode(Sha256::digest(sealed_roster.as_bytes())),
            "sealed": hex::encode(sealed_roster.as_bytes()),
        },
        "header": {
            "len": header_bytes.len(),
            "sha256": hex::encode(Sha256::digest(header_bytes.as_bytes())),
            "bytes": hex::encode(header_bytes.as_bytes()),
        },
        "signatures": {
            "challenge": hex::encode(challenge),
            "auth_sig_ed25519": hex::encode(auth_sig.ed25519()),
            "auth_sig_mldsa65": hex::encode(auth_sig.ml_dsa_65()),
            "sync_body": hex::encode(sync_body),
            "sync_sig_ed25519": hex::encode(sync_sig.ed25519()),
            "sync_sig_mldsa65": hex::encode(sync_sig.ml_dsa_65()),
            "panic_challenge": hex::encode(panic_challenge),
            "panic_action": PanicAction::LockAndBlock as u8,
            "panic_target": dev2_id.to_string(),
            "panic_message": hex::encode(&panic_msg),
            "panic_sig_ed25519": hex::encode(panic_sig.ed25519()),
            "panic_sig_mldsa65": hex::encode(panic_sig.ml_dsa_65()),
        },
    })
}

#[test]
fn suite1_pq_vectors_match() {
    let built = build();
    if std::env::var_os("KEROSENE_REGEN_VECTORS").is_some() {
        std::fs::write(VECTORS, serde_json::to_string_pretty(&built).unwrap() + "\n").unwrap();
    }
    let committed: Value = serde_json::from_str(&std::fs::read_to_string(VECTORS).unwrap()).unwrap();
    // ML-DSA-65 signing in AWS-LC is hedged (randomized) by default per FIPS 204,
    // so compare everything deterministic byte-for-byte and verify signatures
    // cryptographically.
    let mut b_det = built.clone();
    let mut c_det = committed.clone();
    for v in [&mut b_det, &mut c_det] {
        let s = v["signatures"].as_object_mut().unwrap();
        s.remove("auth_sig_mldsa65");
        s.remove("sync_sig_mldsa65");
        s.remove("panic_sig_mldsa65");
    }
    assert_eq!(
        b_det, c_det,
        "deterministic PQ format output changed; see header of this file"
    );
}

#[test]
fn committed_pq_vectors_open_and_verify() {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(VECTORS).unwrap()).unwrap();
    let h = |s: &Value| hex::decode(s.as_str().unwrap()).unwrap();

    // Open device.key and verify public bundle & fingerprint.
    let kf_bytes = h(&v["keyfile"]["bytes"]);
    let dev_pw = Password::new(v["keyfile"]["passphrase"].as_str().unwrap()).unwrap();
    let dev1 = DeviceKeyPair::open_keyfile(&kf_bytes, &dev_pw).unwrap();
    assert_eq!(
        hex::encode(dev1.public().fingerprint()),
        v["device1"]["fingerprint"]
    );
    assert_eq!(
        DevicePublicKey::from_bytes(&dev1.public().to_bytes()).unwrap(),
        *dev1.public()
    );

    // Parse header and unlock via device 1 (slot 4), password (slot 1), recovery (slot 2).
    let header = VaultHeader::parse(&h(&v["header"]["bytes"])).unwrap();
    assert_eq!(header.slot_count(), 6);
    assert!(header.has_verifier(AuthTarget::Password));
    assert!(header.has_verifier(AuthTarget::Recovery));
    assert!(header.has_device_slot(&dev1.device_id()));
    let keys_dev = header.unlock_with_device(&dev1).unwrap();
    let keys_pw = header
        .unlock_with_password(&Password::new(PASSWORD).unwrap())
        .unwrap();
    assert_eq!(testing::index_key(&keys_dev), testing::index_key(&keys_pw));

    // Open sealed roster and verify against slot 5 digest.
    let digest = header.roster_digest().unwrap();
    assert_eq!(
        digest,
        RosterDigest {
            version: 1,
            hash: h(&v["roster"]["digest_hash"]).try_into().unwrap(),
        }
    );
    let roster = keys_dev.open_roster(&h(&v["roster"]["sealed"]), &digest).unwrap();
    assert_eq!(roster.entries.len(), 2);
    assert_eq!(roster.entries[0].name, "ThinkPad");
    assert_eq!(roster.entries[1].name, "Backup Pi");
    assert_eq!(roster.entries[0].public, *dev1.public());

    // Verify both committed hybrid signatures (including hedged ML-DSA-65).
    let vault_id = header.vault_id();
    let challenge: [u8; 32] = h(&v["signatures"]["challenge"]).try_into().unwrap();
    let auth_sig = HybridSignature::from_parts(
        h(&v["signatures"]["auth_sig_ed25519"]).try_into().unwrap(),
        h(&v["signatures"]["auth_sig_mldsa65"]).try_into().unwrap(),
    );
    dev1.public()
        .verify_unlock_challenge(&vault_id, &challenge, &auth_sig)
        .unwrap();

    let dev2_pub = &roster.entries[1].public;
    let sync_body = h(&v["signatures"]["sync_body"]);
    let sync_sig = HybridSignature::from_parts(
        h(&v["signatures"]["sync_sig_ed25519"]).try_into().unwrap(),
        h(&v["signatures"]["sync_sig_mldsa65"]).try_into().unwrap(),
    );
    dev2_pub
        .verify_sync_manifest(&vault_id, &sync_body, &sync_sig)
        .unwrap();

    // Panic signature: verifies as a panic, never as an unlock, and not
    // with a changed action or target.
    let panic_ch: [u8; 32] = h(&v["signatures"]["panic_challenge"]).try_into().unwrap();
    let target = DeviceId::from_hex(v["signatures"]["panic_target"].as_str().unwrap()).unwrap();
    let action = PanicAction::from_u8(v["signatures"]["panic_action"].as_u64().unwrap() as u8).unwrap();
    let panic_sig = HybridSignature::from_parts(
        h(&v["signatures"]["panic_sig_ed25519"]).try_into().unwrap(),
        h(&v["signatures"]["panic_sig_mldsa65"]).try_into().unwrap(),
    );
    let pk = dev1.public();
    let dev1_id = pk.device_id;
    verify_panic_raw(
        &pk.pk_ed,
        &pk.pk_mldsa,
        &vault_id,
        &dev1_id,
        &panic_ch,
        action,
        &target,
        &panic_sig,
    )
    .unwrap();
    assert!(
        pk.verify_unlock_challenge(&vault_id, &panic_ch, &panic_sig)
            .is_err()
    );
    assert!(
        verify_panic_raw(
            &pk.pk_ed,
            &pk.pk_mldsa,
            &vault_id,
            &dev1_id,
            &panic_ch,
            PanicAction::Lock,
            &DeviceId::from_bytes([0; 16]),
            &panic_sig
        )
        .is_err()
    );
    assert_eq!(
        panic_message(&vault_id, &dev1_id, &panic_ch, action, &target).unwrap(),
        h(&v["signatures"]["panic_message"])
    );
}
