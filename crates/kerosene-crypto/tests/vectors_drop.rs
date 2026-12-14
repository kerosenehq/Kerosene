//! Suite 1 drop box and device log test vectors (FORMAT.md section 16).
//!
//! Built from fixed inputs and compared with `tests/vectors/suite1-drop.json`.
//! `tools/verify_vectors.py` re-implements section 16 with Python's
//! `cryptography` (OpenSSL underneath: ML-KEM-768, X25519, HKDF) and its own
//! XChaCha20-Poly1305 and CBOR, and `tools/drop_wasm_vectors.mjs` replays the
//! vault through the shipped `kerosene-wasm` build (recovery unlock, slot 7
//! re-derivation through the pure-Rust wasm ML-KEM, drop item, log page).
//!
//! To regenerate after an intentional change:
//! `KEROSENE_REGEN_VECTORS=1 cargo test -p kerosene-crypto --test vectors_drop`

#![cfg(target_os = "linux")]

use hkdf::Hkdf;
use kerosene_crypto::{
    BlobId, DeviceId, DeviceRole, DeviceRoster, DeviceRosterEntry, DropKind, DropPublicKey, DropUpload,
    Error, HybridSignature, LogEntry, LogEvent, MediaKind, NodeId, NodeKind, Password, Record, RecoveryKey,
    StateDigest, VaultHeader, VaultKeys, decode_log_entries, drop_upload_message, encode_log_entries,
    lock_reason, open_drop, parse_drop_upload_payload, testing, verify_drop_auth_raw,
    verify_drop_upload_payload,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/suite1-drop.json");

fn seq<const N: usize>(start: u8) -> [u8; N] {
    core::array::from_fn(|i| start.wrapping_add(i as u8))
}

// The same vault as suite1.json.
const PASSWORD: &str = "Kerosene g\u{00fc}zel g\u{0306}";

fn drop_seed(vault_id: &[u8; 16], master: &[u8; 32], epoch: u32) -> [u8; 96] {
    let mut info = b"kerosene/suite1/drop".to_vec();
    info.extend_from_slice(&epoch.to_be_bytes());
    let mut seed = [0u8; 96];
    Hkdf::<Sha256>::new(Some(vault_id), master)
        .expand(&info, &mut seed)
        .unwrap();
    seed
}

fn entries() -> Vec<LogEntry> {
    vec![
        LogEntry {
            time: 1_764_300_000_000,
            event: LogEvent::ServerStarted,
            device_id: [0; 16],
            detail: 0,
        },
        LogEntry {
            time: 1_764_300_060_000,
            event: LogEvent::FailedUnlocks,
            device_id: [0; 16],
            detail: 1000,
        },
        LogEntry {
            time: 1_764_300_120_000,
            event: LogEvent::Lock,
            device_id: [0; 16],
            detail: lock_reason::AUTO,
        },
    ]
}

fn page_entries() -> Vec<LogEntry> {
    let mut out = vec![LogEntry {
        time: 1_764_299_000_000,
        event: LogEvent::DeviceEnrolled,
        device_id: seq(0x11),
        detail: 1,
    }];
    out.extend(entries());
    out
}

/// One feed node as `tools/drop_wasm_vectors.mjs` writes it (kerosene-client
/// `feed.rs`): no blob, no derivatives.
fn feed_node(out: &mut Vec<u8>, id: &NodeId, seq: u64, name_tag: &[u8; 32], record: &[u8]) {
    out.extend_from_slice(id.as_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(name_tag);
    out.extend_from_slice(&(record.len() as u16).to_be_bytes());
    out.extend_from_slice(record);
    out.push(0);
    out.push(0);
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
    let drop1 = vault.header.set_drop_key(keys, 1).unwrap();
    let header = vault.header.to_bytes();

    // A MAC-valid header whose slot 7 carries epoch 1 with epoch 2's keys.
    let drop2 = keys.drop_public_key(2).unwrap();
    let mut swapped_body = drop2.to_bytes();
    swapped_body[..4].copy_from_slice(&1u32.to_be_bytes());
    let swapped = DropPublicKey::from_bytes(&swapped_body).unwrap();
    let mut swapped_header = vault.header.clone();
    testing::put_raw_drop_key(&mut swapped_header, keys, &swapped).unwrap();

    let words: Vec<_> = vault.recovery.phrase().unwrap().words().collect();

    let keypairs: Vec<Value> = [1u32, 2]
        .iter()
        .map(|&epoch| {
            let public = keys.drop_public_key(epoch).unwrap();
            json!({
                "epoch": epoch,
                "seed": hex::encode(drop_seed(&vault_id, &master, epoch)),
                "pk_x": hex::encode(public.pk_x),
                "pk_ml": hex::encode(&public.pk_ml[..]),
                "slot_body": hex::encode(public.to_bytes()),
            })
        })
        .collect();

    // Drop item: kind 1 server event batch.
    let payload = encode_log_entries(&entries()).unwrap();
    let eph_sk_x: [u8; 32] = seq(0x31);
    let ml_seed: [u8; 32] = seq(0x51);
    let item_nonce: [u8; 24] = seq(0x71);
    let item = testing::seal_drop(
        &vault_id,
        &drop1,
        DropKind::ServerEvent,
        &payload,
        &eph_sk_x,
        &ml_seed,
        item_nonce,
    )
    .unwrap();

    // Log page (record kind 6) plus the two roots, so a client can load the
    // three records as a whole vault.
    let files_root = NodeId::from_bytes(seq(0x60));
    let photos_root = NodeId::from_bytes(seq(0x70));
    let page_id = NodeId::from_bytes(seq(0xd0));
    let mut root_f = Record::new(NodeKind::Folder, 0, 0);
    root_f.role = Some(kerosene_crypto::Role::Files);
    let mut root_p = Record::new(NodeKind::Folder, 0, 0);
    root_p.role = Some(kerosene_crypto::Role::Photos);
    let mut page = Record::new(NodeKind::LogPage, 1_764_300_200_000, 1_764_300_200_000);
    page.log_first = Some(0);
    page.log_entries = Some(page_entries());

    let mut digest = StateDigest::new();
    let mut feed_nodes = Vec::new();
    let mut recs = Vec::new();
    for (i, (what, node, r)) in [
        ("files root", files_root, root_f),
        ("photos root", photos_root, root_p),
        ("log page", page_id, page),
    ]
    .into_iter()
    .enumerate()
    {
        let nonce: [u8; 24] = seq(0x10 * i as u8 + 0x81);
        let body = r.encode().unwrap();
        let sealed = testing::seal_record(keys, &node, &r, nonce).unwrap();
        let tag = keys.record_tag(&node, sealed.as_bytes());
        let name_tag = keys.name_tag(&node, &r).unwrap();
        digest.add(&tag);
        feed_node(&mut feed_nodes, &node, i as u64 + 1, &name_tag, sealed.as_bytes());
        let mut fields = vec![
            json!([0, "uint", r.kind as u8]),
            json!([5, "int", r.created]),
            json!([6, "int", r.modified]),
        ];
        if let Some(role) = r.role {
            fields.insert(1, json!([1, "uint", role as u8]));
        }
        if let (Some(first), Some(list)) = (r.log_first, &r.log_entries) {
            fields.push(json!([26, "uint", first]));
            fields.push(json!([
                27,
                "bytes",
                hex::encode(encode_log_entries(list).unwrap())
            ]));
        }
        recs.push(json!({
            "what": what,
            "node_id": hex::encode(node.as_bytes()),
            "fields": fields,
            "body": hex::encode(body.as_slice()),
            "nonce": hex::encode(nonce),
            "record": hex::encode(sealed.as_bytes()),
            "name_tag": hex::encode(name_tag),
            "state_tag": hex::encode(tag),
        }));
    }
    let state = testing::vault_state(3, digest);
    let state_nonce: [u8; 24] = seq(0xf1);
    let sealed_state = testing::seal_state(keys, &state, state_nonce);

    let mut feed = b"KRF1".to_vec();
    feed.extend_from_slice(&3u64.to_be_bytes());
    feed.extend_from_slice(&(sealed_state.as_bytes().len() as u16).to_be_bytes());
    feed.extend_from_slice(sealed_state.as_bytes());
    feed.extend_from_slice(&3u32.to_be_bytes());
    feed.extend_from_slice(&0u32.to_be_bytes());
    feed.extend_from_slice(&feed_nodes);

    let entry_json = |e: &LogEntry| {
        json!({
            "time": e.time,
            "event": e.event as u8,
            "device_id": hex::encode(e.device_id),
            "detail": e.detail,
        })
    };

    // Section 16.5: role-3 uploader, drop-auth challenge, kind-2 DropUpload body + signature +
    // sealed drop item.
    let uploader_id = DeviceId::from_bytes(seq(0x21));
    let uploader_seeds: [u8; 160] = seq(0x33);
    let uploader = testing::device_keypair(uploader_id, &uploader_seeds).unwrap();
    let mut uploader_roster = DeviceRoster::new(1).unwrap();
    uploader_roster
        .upsert(DeviceRosterEntry {
            public: uploader.public().clone(),
            role: DeviceRole::Uploader,
            can_unlock: false,
            created: 1_764_300_000_000,
            name: "Test Phone uploader".into(),
        })
        .unwrap();
    let (sealed_roster, roster_digest) = testing::seal_roster(keys, &uploader_roster, seq(0x61)).unwrap();

    let drop_challenge: [u8; 32] = seq(0x41);
    let drop_auth_sig = uploader.sign_drop_auth(&vault_id, &drop_challenge).unwrap();
    let up_file_key = testing::file_key(&seq(0x91)).unwrap();
    let up_thumb_key = testing::file_key(&seq(0xa1)).unwrap();
    let drop_upload = DropUpload {
        device_id: uploader_id,
        blob: BlobId::from_bytes(seq(0xb1)),
        file_key: up_file_key,
        thumb: Some((BlobId::from_bytes(seq(0xc1)), up_thumb_key, 8_192)),
        name: "IMG_20261202_220000.jpg".into(),
        size: 1_234_567,
        modified: 1_764_300_500_000,
        media: MediaKind::Photo,
        taken: Some(1_764_300_400_000),
        width: Some(4000),
        height: Some(3000),
        duration: None,
        camera: Some("Test Phone".into()),
        position: Some((410_082_000, 289_784_000)),
        thumbhash: Some(vec![0x10, 0x20, 0x30, 0x40, 0x50]),
        mime: Some("image/jpeg".into()),
    };
    let up_body = drop_upload.encode_body().unwrap();
    let up_msg = drop_upload_message(&vault_id, &uploader_id, up_body.as_slice());
    let up_sig = uploader.sign_drop_upload(&vault_id, up_body.as_slice()).unwrap();
    let mut up_payload = up_body.as_slice().to_vec();
    up_payload.extend_from_slice(&up_sig.to_bytes());
    let up_eph_sk_x: [u8; 32] = seq(0x35);
    let up_ml_seed: [u8; 32] = seq(0x55);
    let up_nonce: [u8; 24] = seq(0x75);
    let up_item = testing::seal_drop(
        &vault_id,
        &drop1,
        DropKind::FileUpload,
        &up_payload,
        &up_eph_sk_x,
        &up_ml_seed,
        up_nonce,
    )
    .unwrap();

    json!({
        "comment": "Kerosene suite 1, drop box and device log (docs/FORMAT.md section 16). The vault is that of suite1.json.",
        "vault": {
            "vault_id": hex::encode(vault_id),
            "master_key": hex::encode(master),
            "password": PASSWORD,
            "recovery_key": hex::encode(recovery),
            "recovery_words": words.join(" "),
        },
        "header": {
            "bytes": hex::encode(header.as_bytes()),
            "swapped_slot7": hex::encode(swapped_header.to_bytes().as_bytes()),
        },
        "drop_keys": keypairs,
        "item": {
            "kind": DropKind::ServerEvent as u8,
            "epoch": 1,
            "entries": entries().iter().map(entry_json).collect::<Vec<_>>(),
            "payload": hex::encode(&payload),
            "eph_sk_x": hex::encode(eph_sk_x),
            "ml_seed": hex::encode(ml_seed),
            "nonce": hex::encode(item_nonce),
            "bytes": hex::encode(item.as_bytes()),
        },
        "records": recs,
        "page_entries": page_entries().iter().map(entry_json).collect::<Vec<_>>(),
        "state": {
            "counter": state.counter,
            "count": state.digest.count(),
            "digest": hex::encode(state.digest.xor()),
            "nonce": hex::encode(state_nonce),
            "state": hex::encode(sealed_state.as_bytes()),
        },
        "feed": hex::encode(&feed),
        "feed_sha256": hex::encode(Sha256::digest(&feed)),
        "drop_upload": {
            "device_id": hex::encode(uploader_id.as_bytes()),
            "seeds": hex::encode(uploader_seeds),
            "pk_ed": hex::encode(uploader.public().pk_ed),
            "pk_mldsa": hex::encode(&uploader.public().pk_mldsa[..]),
            "roster_version": roster_digest.version,
            "roster_hash": hex::encode(roster_digest.hash),
            "sealed_roster": hex::encode(sealed_roster.as_bytes()),
            "challenge": hex::encode(drop_challenge),
            "drop_auth_sig_ed25519": hex::encode(drop_auth_sig.ed25519()),
            "drop_auth_sig": hex::encode(drop_auth_sig.to_bytes()),
            "body": hex::encode(up_body.as_slice()),
            "body_sha256": hex::encode(Sha256::digest(up_body.as_slice())),
            "message": hex::encode(&up_msg),
            "sig_ed25519": hex::encode(up_sig.ed25519()),
            "signature": hex::encode(up_sig.to_bytes()),
            "epoch": 1,
            "eph_sk_x": hex::encode(up_eph_sk_x),
            "ml_seed": hex::encode(up_ml_seed),
            "nonce": hex::encode(up_nonce),
            "item_bytes": hex::encode(up_item.as_bytes()),
        },
    })
}

#[test]
fn drop_vectors_match() {
    let built = build();
    if std::env::var_os("KEROSENE_REGEN_VECTORS").is_some() {
        std::fs::write(VECTORS, serde_json::to_string_pretty(&built).unwrap() + "\n").unwrap();
    }
    let committed: Value = serde_json::from_str(&std::fs::read_to_string(VECTORS).unwrap()).unwrap();
    // ML-DSA-65 signing in AWS-LC is hedged (randomized), so compare every
    // deterministic field (including Ed25519 halves) and verify the committed
    // hybrid signatures and kind-2 item cryptographically in committed_drop_vectors_open.
    let mut built_det = built.clone();
    let mut committed_det = committed.clone();
    for v in [&mut built_det, &mut committed_det] {
        v["drop_upload"]["drop_auth_sig"] = Value::Null;
        v["drop_upload"]["signature"] = Value::Null;
        v["drop_upload"]["item_bytes"] = Value::Null;
    }
    assert_eq!(
        built_det, committed_det,
        "drop/log format output changed; see the header of this file"
    );
}

/// Reads the committed vectors back through the public API.
#[test]
fn committed_drop_vectors_open() {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(VECTORS).unwrap()).unwrap();
    let h = |s: &Value| hex::decode(s.as_str().unwrap()).unwrap();
    let rk = RecoveryKey::from_phrase(v["vault"]["recovery_words"].as_str().unwrap()).unwrap();

    // The header opens and its slot 7 matches the derived key.
    let header = VaultHeader::parse(&h(&v["header"]["bytes"])).unwrap();
    let keys: VaultKeys = header.unlock_with_recovery(&rk).unwrap();
    let dk = header.drop_key().unwrap();
    assert_eq!(dk.epoch, 1);
    assert_eq!(dk.to_bytes(), h(&v["drop_keys"][0]["slot_body"]));

    // A swapped slot 7 is refused even though the header MAC is valid.
    let swapped = VaultHeader::parse(&h(&v["header"]["swapped_slot7"])).unwrap();
    assert!(matches!(
        swapped.unlock_with_recovery(&rk),
        Err(Error::HeaderTampered)
    ));

    // The drop item opens to the log entries it carries.
    let opened = open_drop(&keys, &h(&v["item"]["bytes"])).unwrap();
    assert_eq!(opened.kind, DropKind::ServerEvent);
    assert_eq!(opened.epoch, 1);
    let got = decode_log_entries(opened.payload.as_slice()).unwrap();
    assert_eq!(got, entries());

    // One flipped byte anywhere in the item is refused.
    let item = h(&v["item"]["bytes"]);
    for at in [1usize, 5, 6, 40, 1200, item.len() - 1] {
        let mut bad = item.clone();
        bad[at] ^= 1;
        assert!(open_drop(&keys, &bad).is_err(), "flip at {at} accepted");
    }

    // Records, including the kind-6 log page.
    let mut digest = StateDigest::new();
    for r in v["records"].as_array().unwrap() {
        let node = NodeId::from_bytes(h(&r["node_id"]).try_into().unwrap());
        let sealed = h(&r["record"]);
        let rec = keys.open_record(&node, &sealed).unwrap();
        assert_eq!(rec.encode().unwrap().as_slice(), &h(&r["body"])[..]);
        assert_eq!(keys.name_tag(&node, &rec).unwrap().to_vec(), h(&r["name_tag"]));
        if rec.kind == NodeKind::LogPage {
            assert_eq!(rec.log_first, Some(0));
            assert_eq!(rec.log_entries.as_deref(), Some(&page_entries()[..]));
        }
        digest.add(&keys.record_tag(&node, &sealed));
    }
    let state = keys.open_state(&h(&v["state"]["state"])).unwrap();
    assert!(state.check(&digest, Some(3)).is_ok());

    // Section 16.5: role-3 uploader, drop-auth challenge, and kind-2 drop upload item.
    let du = &v["drop_upload"];
    let roster_digest = kerosene_crypto::RosterDigest {
        version: du["roster_version"].as_u64().unwrap(),
        hash: h(&du["roster_hash"]).try_into().unwrap(),
    };
    let roster = keys
        .open_roster(&h(&du["sealed_roster"]), &roster_digest)
        .unwrap();
    let uploader_id = DeviceId::from_bytes(h(&du["device_id"]).try_into().unwrap());
    let entry = roster.get(&uploader_id).unwrap();
    assert_eq!(entry.role, DeviceRole::Uploader);
    assert!(!entry.can_unlock);

    let challenge: [u8; 32] = h(&du["challenge"]).try_into().unwrap();
    let auth_sig = HybridSignature::from_bytes(&h(&du["drop_auth_sig"])).unwrap();
    verify_drop_auth_raw(
        &entry.public.pk_ed,
        &entry.public.pk_mldsa,
        keys.vault_id(),
        &uploader_id,
        &challenge,
        &auth_sig,
    )
    .unwrap();

    let opened_up = open_drop(&keys, &h(&du["item_bytes"])).unwrap();
    assert_eq!(opened_up.kind, DropKind::FileUpload);
    assert_eq!(opened_up.epoch, 1);
    let (parsed, body, sig) = parse_drop_upload_payload(opened_up.payload.as_slice()).unwrap();
    assert_eq!(body, h(&du["body"]).as_slice());
    assert_eq!(sig.to_bytes(), h(&du["signature"]));
    assert_eq!(parsed.name, "IMG_20261202_220000.jpg");
    let verified = verify_drop_upload_payload(keys.vault_id(), Some(&roster), opened_up.payload.as_slice())
        .expect("committed drop upload vector verifies");
    assert_eq!(verified.size, 1_234_567);
}
