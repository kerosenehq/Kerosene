//! Suite 1 signed online backup test vectors (FORMAT.md section 17).
//!
//! Built from fixed inputs and compared with `tests/vectors/suite1-backup.json`.
//! `tools/verify_vectors.py` re-implements section 17 with Python's
//! `cryptography` (OpenSSL underneath: Ed25519, ML-DSA-65, HKDF, HMAC, SHA-256).
//!
//! To regenerate after an intentional change:
//! `KEROSENE_REGEN_VECTORS=1 cargo test -p kerosene-crypto --test vectors_backup`

#![cfg(target_os = "linux")]

use hkdf::Hkdf;
use kerosene_crypto::{
    BACKUP_MANIFEST_LEN, BackupManifest, BlobId, Error, HybridSignature, Password, RecoveryKey, VaultHeader,
    VaultKeys, VaultSignPublicKey, backup_manifest_message, hash_blob_list, testing,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/suite1-backup.json");

fn seq<const N: usize>(start: u8) -> [u8; N] {
    core::array::from_fn(|i| start.wrapping_add(i as u8))
}

const PASSWORD: &str = "Kerosene g\u{00fc}zel g\u{0306}";

fn vault_sign_seed(vault_id: &[u8; 16], master: &[u8; 32], epoch: u32) -> [u8; 64] {
    let mut info = b"kerosene/suite1/vault-sign".to_vec();
    info.extend_from_slice(&epoch.to_be_bytes());
    let mut seed = [0u8; 64];
    Hkdf::<Sha256>::new(Some(vault_id), master)
        .expand(&info, &mut seed)
        .unwrap();
    seed
}

fn build() -> Value {
    let vault_id: [u8; 16] = seq(0x00);
    let master: [u8; 32] = seq(0x40);
    let recovery: [u8; 32] = seq(0xc0);
    let password = Password::new(PASSWORD).unwrap();
    let mut vault = testing::create_vault(
        vault_id,
        &master,
        &password,
        testing::insecure_params(64, 2, 1).unwrap(),
        seq(0x80),
        seq(0xa0),
        &recovery,
        seq(0xe0),
    )
    .unwrap();
    let keys = &vault.keys;
    let pk = vault.header.public_params().unwrap().derive(&password).unwrap();
    vault
        .header
        .set_verifiers(keys, &pk, Some(&vault.recovery))
        .unwrap();
    vault.header.set_drop_key(keys, 1).unwrap();
    vault.header.set_vault_sign_key(keys, 1).unwrap();
    let header = vault.header.to_bytes();

    // A MAC-valid header whose slot 8 carries epoch 1 with epoch 2's keys.
    let vk2 = keys.vault_sign_public_key(2).unwrap();
    let mut swapped_body = vk2.to_bytes();
    swapped_body[..4].copy_from_slice(&1u32.to_be_bytes());
    let swapped = VaultSignPublicKey::from_bytes(&swapped_body).unwrap();
    let mut swapped_header = vault.header.clone();
    testing::put_raw_vault_sign_key(&mut swapped_header, keys, &swapped).unwrap();

    let words: Vec<_> = vault.recovery.phrase().unwrap().words().collect();

    let sign_keys: Vec<Value> = [1u32, 2]
        .iter()
        .map(|&epoch| {
            let public = keys.vault_sign_public_key(epoch).unwrap();
            json!({
                "epoch": epoch,
                "seed": hex::encode(vault_sign_seed(&vault_id, &master, epoch)),
                "pk_ed": hex::encode(public.pk_ed),
                "pk_mldsa": hex::encode(&public.pk_mldsa[..]),
                "slot_body": hex::encode(public.to_bytes()),
            })
        })
        .collect();

    let blobs = [
        (BlobId::from_bytes(seq(0x30)), 65_580u64),
        (BlobId::from_bytes(seq(0x10)), 1_068u64),
        (BlobId::from_bytes(seq(0x20)), 299_124u64),
    ];
    let (blob_count, blobs_sha256) = hash_blob_list(&blobs).unwrap();
    let header_sha256: [u8; 32] = Sha256::digest(header.as_bytes()).into();
    let index_sha256: [u8; 32] = Sha256::digest(b"example sqlcipher index snapshot").into();
    let state_digest: [u8; 32] = seq(0x90);

    let manifest = BackupManifest {
        vault_id,
        created: 1_764_600_000_000,
        state_counter: 42,
        state_digest,
        roster_version: 3,
        header_sha256,
        index_sha256,
        blob_count,
        blobs_sha256,
    };
    let manifest_body = manifest.to_bytes();
    assert_eq!(manifest_body.len(), BACKUP_MANIFEST_LEN);
    let message = backup_manifest_message(&vault_id, &manifest_body);

    let kp1 = keys.vault_sign_keypair(1).unwrap();
    let sig = kp1.sign_manifest(&manifest).unwrap();

    json!({
        "comment": "Kerosene suite 1, signed online backups (docs/FORMAT.md section 17). The vault is that of suite1.json.",
        "vault": {
            "vault_id": hex::encode(vault_id),
            "master_key": hex::encode(master),
            "password": PASSWORD,
            "recovery_key": hex::encode(recovery),
            "recovery_words": words.join(" "),
        },
        "header": {
            "bytes": hex::encode(header.as_bytes()),
            "swapped_slot8": hex::encode(swapped_header.to_bytes().as_bytes()),
        },
        "vault_sign_keys": sign_keys,
        "manifest": {
            "created": manifest.created,
            "state_counter": manifest.state_counter,
            "state_digest": hex::encode(manifest.state_digest),
            "roster_version": manifest.roster_version,
            "header_sha256": hex::encode(manifest.header_sha256),
            "index_sha256": hex::encode(manifest.index_sha256),
            "blobs": blobs.iter().map(|(id, len)| json!({
                "id": id.to_string(),
                "len": len,
            })).collect::<Vec<_>>(),
            "blob_count": blob_count,
            "blobs_sha256": hex::encode(blobs_sha256),
            "body": hex::encode(manifest_body),
            "message": hex::encode(&message),
            "sig_ed25519": hex::encode(sig.ed25519()),
            "sig_mldsa65": hex::encode(sig.ml_dsa_65()),
            "signature": hex::encode(sig.to_bytes()),
        },
    })
}

#[test]
fn backup_vectors_match() {
    let built = build();
    if std::env::var_os("KEROSENE_REGEN_VECTORS").is_some() {
        std::fs::write(VECTORS, serde_json::to_string_pretty(&built).unwrap() + "\n").unwrap();
    }
    let committed: Value = serde_json::from_str(&std::fs::read_to_string(VECTORS).unwrap()).unwrap();
    // ML-DSA-65 signing in AWS-LC is hedged (randomized), so verify the
    // deterministic fields for exact equality and cryptographically verify the
    // committed signature instead of byte-comparing ML-DSA-65 randomness.
    let mut built_det = built.clone();
    let mut committed_det = committed.clone();
    for v in [&mut built_det, &mut committed_det] {
        v["manifest"]["sig_mldsa65"] = Value::Null;
        v["manifest"]["signature"] = Value::Null;
    }
    assert_eq!(
        built_det, committed_det,
        "backup format output changed; see the header of this file"
    );
}

#[test]
fn committed_backup_vectors_open() {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(VECTORS).unwrap()).unwrap();
    let h = |s: &Value| hex::decode(s.as_str().unwrap()).unwrap();
    let rk = RecoveryKey::from_phrase(v["vault"]["recovery_words"].as_str().unwrap()).unwrap();

    // The header unlocks and its slot 8 matches the derived key.
    let header = VaultHeader::parse(&h(&v["header"]["bytes"])).unwrap();
    let keys: VaultKeys = header.unlock_with_recovery(&rk).unwrap();
    let vk = header.vault_sign_key().unwrap();
    assert_eq!(vk.epoch, 1);
    assert_eq!(vk, keys.vault_sign_public_key(1).unwrap());
    assert_eq!(vk.to_bytes(), h(&v["vault_sign_keys"][0]["slot_body"]));

    // Swapped slot 8 with valid header MAC must be refused.
    let swapped = VaultHeader::parse(&h(&v["header"]["swapped_slot8"])).unwrap();
    assert!(matches!(
        swapped.unlock_with_recovery(&rk),
        Err(Error::HeaderTampered)
    ));

    // Manifest parses and hybrid signature verifies.
    let body = h(&v["manifest"]["body"]);
    let manifest = BackupManifest::parse(&body).unwrap();
    assert_eq!(manifest.to_bytes().as_slice(), body.as_slice());
    let sig = HybridSignature::from_bytes(&h(&v["manifest"]["signature"])).unwrap();
    assert!(vk.verify_manifest(&manifest, &sig).is_ok());

    // Tampering manifest or either signature half is refused.
    let mut bad_body = body.clone();
    bad_body[25] ^= 1;
    assert_eq!(
        vk.verify_manifest_bytes(&manifest.vault_id, &bad_body, &sig),
        Err(Error::SignatureInvalid)
    );
    let mut bad_ed = sig.to_bytes();
    bad_ed[0] ^= 1;
    assert_eq!(
        vk.verify_manifest(&manifest, &HybridSignature::from_bytes(&bad_ed).unwrap()),
        Err(Error::SignatureInvalid)
    );
    let mut bad_ml = sig.to_bytes();
    bad_ml[64] ^= 1;
    assert_eq!(
        vk.verify_manifest(&manifest, &HybridSignature::from_bytes(&bad_ml).unwrap()),
        Err(Error::SignatureInvalid)
    );
}
