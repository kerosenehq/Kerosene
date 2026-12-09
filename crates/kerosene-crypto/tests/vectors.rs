//! Suite 1 test vectors.
//!
//! The vectors are built from fixed inputs and compared with the committed
//! `tests/vectors/suite1.json`. `tools/verify_vectors.py` rebuilds the same
//! values independently from docs/FORMAT.md.
//!
//! To regenerate after an intentional format change (which needs a new
//! Regenerate only on an intentional format revision:
//! `KEROSENE_REGEN_VECTORS=1 cargo test -p kerosene-crypto --test vectors`

use kerosene_crypto::secret::SecretBuf;
use kerosene_crypto::{
    BlobDecryptor, BlobEncryptor, BlobId, BlobLayout, Ciphertext, Password, VaultHeader, decrypt_blob,
    testing,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/suite1.json");

fn seq<const N: usize>(start: u8) -> [u8; N] {
    core::array::from_fn(|i| start.wrapping_add(i as u8))
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

// "Kerosene güzel ğ" with the ğ typed decomposed (g + U+0306), to pin NFC.
const PASSWORD: &str = "Kerosene g\u{00fc}zel g\u{0306}";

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
    let vault = testing::create_vault(
        vault_id, &master, &password, params, salt, pw_nonce, &recovery, rc_nonce,
    )
    .unwrap();
    let header = vault.header.to_bytes();
    let words: Vec<_> = vault.recovery.phrase().unwrap().words().collect();

    let blob_id = BlobId::from_bytes(seq(0x10));
    let file_key: [u8; 32] = seq(0x30);
    let wrap_nonce: [u8; 12] = seq(0x50);
    let fk = testing::file_key(&file_key).unwrap();
    let wrapped = testing::wrap_file_key(&vault.keys, &fk, &blob_id, wrap_nonce);

    let blobs: Vec<Value> = [0usize, 1, 65535, 65536, 65537, 200_000]
        .iter()
        .map(|&len| {
            let mut out = Ciphertext::new();
            let mut enc = BlobEncryptor::new(&fk, &blob_id, &mut out).unwrap();
            enc.update(&pattern(len), &mut out).unwrap();
            enc.finish(&mut out).unwrap();
            let ct = out.as_bytes();
            let mut v = json!({
                "plaintext_len": len,
                "file_len": ct.len(),
                "sha256": hex::encode(Sha256::digest(ct)),
                "first_64": hex::encode(&ct[..ct.len().min(64)]),
                "last_64": hex::encode(&ct[ct.len().saturating_sub(64)..]),
            });
            if ct.len() <= 64 {
                v["ciphertext"] = json!(hex::encode(ct));
            }
            v
        })
        .collect();

    json!({
        "comment": "Kerosene format v1, suite 1. See docs/FORMAT.md. Plaintext byte i of a blob is i mod 251.",
        "vault": {
            "vault_id": hex::encode(vault_id),
            "master_key": hex::encode(master),
            "password": PASSWORD,
            "password_nfc_utf8": hex::encode("Kerosene g\u{00fc}zel \u{011f}".as_bytes()),
            "m_cost_kib": m, "t_cost": t, "p_cost": p,
            "salt": hex::encode(salt),
            "password_nonce": hex::encode(pw_nonce),
            "recovery_key": hex::encode(recovery),
            "recovery_words": words.join(" "),
            "recovery_nonce": hex::encode(rc_nonce),
            "index_key": hex::encode(testing::index_key(&vault.keys)),
            "header": hex::encode(header.as_bytes()),
        },
        "file_key_wrap": {
            "blob_id": blob_id.to_string(),
            "file_key": hex::encode(file_key),
            "nonce": hex::encode(wrap_nonce),
            "wrapped": hex::encode(wrapped.as_bytes()),
        },
        "blobs": {
            "blob_id": blob_id.to_string(),
            "file_key": hex::encode(file_key),
            "cases": blobs,
        },
        "invalid_file_lengths": [0, 27, 28, 43, 28 + 65552 + 16, 28 + 2 * 65552 + 16],
    })
}

#[test]
fn suite1_vectors_match() {
    let built = build();
    if std::env::var_os("KEROSENE_REGEN_VECTORS").is_some() {
        std::fs::create_dir_all(std::path::Path::new(VECTORS).parent().unwrap()).unwrap();
        std::fs::write(VECTORS, serde_json::to_string_pretty(&built).unwrap() + "\n").unwrap();
    }
    let committed: Value = serde_json::from_str(&std::fs::read_to_string(VECTORS).unwrap()).unwrap();
    assert_eq!(
        built, committed,
        "format output changed; see the header of this file"
    );
}

/// Reads the committed vectors back through the public API.
#[test]
fn committed_vectors_open() {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(VECTORS).unwrap()).unwrap();
    let h = |s: &Value| hex::decode(s.as_str().unwrap()).unwrap();

    let header = VaultHeader::parse(&h(&v["vault"]["header"])).unwrap();
    let keys = header
        .unlock_with_password(&Password::new(PASSWORD).unwrap())
        .unwrap();
    assert_eq!(testing::index_key(&keys).to_vec(), h(&v["vault"]["index_key"]));
    let rk =
        kerosene_crypto::RecoveryKey::from_phrase(v["vault"]["recovery_words"].as_str().unwrap()).unwrap();
    assert!(header.unlock_with_recovery(&rk).is_ok());

    let blob_id = BlobId::from_hex(v["file_key_wrap"]["blob_id"].as_str().unwrap()).unwrap();
    let wrapped = kerosene_crypto::WrappedFileKey::from_bytes(&h(&v["file_key_wrap"]["wrapped"])).unwrap();
    let fk = keys.unwrap_file_key(&wrapped, &blob_id).unwrap();

    for case in v["blobs"]["cases"].as_array().unwrap() {
        if let Some(ct) = case.get("ciphertext") {
            let ct = h(ct);
            let mut out = SecretBuf::new(ct.len()).unwrap();
            decrypt_blob(&fk, &blob_id, &ct, &mut out).unwrap();
            assert_eq!(
                out.as_slice(),
                pattern(case["plaintext_len"].as_u64().unwrap() as usize)
            );
            let dec = BlobDecryptor::new(&fk, &blob_id, &ct, ct.len() as u64).unwrap();
            assert_eq!(
                dec.layout().plaintext_len(),
                case["plaintext_len"].as_u64().unwrap()
            );
        }
    }
    for bad in v["invalid_file_lengths"].as_array().unwrap() {
        assert!(BlobLayout::from_file_len(bad.as_u64().unwrap()).is_err());
    }
}
