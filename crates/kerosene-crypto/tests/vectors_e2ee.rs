//! Suite 1 E2EE test vectors (FORMAT.md section 11).
//!
//! Built from fixed inputs and compared with the committed
//! `tests/vectors/suite1-e2ee.json`. `tools/verify_vectors.py` rebuilds every
//! value independently from docs/FORMAT.md, and the browser build checks
//! them too (kerosene-wasm's self-test).
//!
//! To regenerate after an intentional change:
//! `KEROSENE_REGEN_VECTORS=1 cargo test -p kerosene-crypto --test vectors_e2ee`

use kerosene_crypto::secret::SecretBuf;
use kerosene_crypto::{
    AuthTarget, BlobEncryptor, BlobId, Ciphertext, MediaKind, NodeId, NodeKind, Password, PublicParams,
    Record, Role, StateDigest, VaultHeader, decrypt_blob_exact, padme, testing,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/suite1-e2ee.json");

fn seq<const N: usize>(start: u8) -> [u8; N] {
    core::array::from_fn(|i| start.wrapping_add(i as u8))
}

// The same vault as suite1.json.
const PASSWORD: &str = "Kerosene g\u{00fc}zel g\u{0306}";

/// A record field as the vectors spell it, for the Python encoder:
/// `[key, type, value]`, value hex for bytes.
fn fields(r: &Record) -> Value {
    let mut f: Vec<Value> = vec![json!([0, "uint", r.kind as u64])];
    if let Some(x) = r.role {
        f.push(json!([1, "uint", x as u64]));
    }
    if let Some(p) = &r.parent {
        f.push(json!([2, "bytes", hex::encode(p.as_bytes())]));
    }
    if let Some(n) = &r.name {
        f.push(json!([3, "text", n]));
    }
    if let Some(s) = r.size {
        f.push(json!([4, "uint", s]));
    }
    f.push(json!([5, "int", r.created]));
    f.push(json!([6, "int", r.modified]));
    if let Some((t, g)) = &r.trashed {
        f.push(json!([7, "int", t]));
        f.push(json!([8, "bytes", hex::encode(g.as_bytes())]));
    }
    if let Some(b) = &r.blob {
        f.push(json!([9, "bytes", hex::encode(b)]));
    }
    if let Some((b, s)) = &r.thumb {
        f.push(json!([10, "bytes", hex::encode(b)]));
        f.push(json!([11, "uint", s]));
    }
    if let Some((b, s)) = &r.preview {
        f.push(json!([12, "bytes", hex::encode(b)]));
        f.push(json!([13, "uint", s]));
    }
    if let Some(m) = r.media {
        f.push(json!([14, "uint", m as u64]));
    }
    if let Some(t) = r.taken {
        f.push(json!([15, "int", t]));
    }
    for (k, v) in [(16, r.width), (17, r.height), (18, r.duration)] {
        if let Some(v) = v {
            f.push(json!([k, "uint", v]));
        }
    }
    if let Some(c) = &r.camera {
        f.push(json!([19, "text", c]));
    }
    if let Some((lat, lon)) = r.position {
        f.push(json!([20, "int", lat]));
        f.push(json!([21, "int", lon]));
    }
    if let Some(h) = &r.thumbhash {
        f.push(json!([22, "bytes", hex::encode(h)]));
    }
    if let Some(m) = &r.mime {
        f.push(json!([23, "text", m]));
    }
    if let Some(t) = &r.target {
        f.push(json!([24, "bytes", hex::encode(t.as_bytes())]));
    }
    if let Some(c) = &r.cover {
        f.push(json!([25, "bytes", hex::encode(c.as_bytes())]));
    }
    if let Some(x) = &r.version_of {
        f.push(json!([28, "bytes", hex::encode(x.as_bytes())]));
    }
    if let Some(x) = r.keep_versions {
        f.push(json!([29, "uint", x]));
    }
    if let Some(x) = r.keep_days {
        f.push(json!([30, "uint", x]));
    }
    if let Some(x) = r.favorite {
        f.push(json!([32, "int", x]));
    }
    Value::Array(f)
}

fn records() -> Vec<(&'static str, NodeId, Record)> {
    let files_root = NodeId::from_bytes(seq(0x60));
    let photos_root = NodeId::from_bytes(seq(0x70));
    let folder = NodeId::from_bytes(seq(0x80));
    let mut out = Vec::new();

    let mut r = Record::new(NodeKind::Folder, 0, 0);
    r.role = Some(Role::Files);
    out.push(("files root", files_root, r));

    let mut r = Record::new(NodeKind::Folder, 0, 0);
    r.role = Some(Role::Photos);
    out.push(("photos root", photos_root, r));

    let mut r = Record::new(NodeKind::Folder, 1_700_000_000_000, 1_700_000_000_000);
    r.parent = Some(files_root);
    r.name = Some("Belgeler".into());
    out.push(("folder", folder, r));

    let mut r = Record::new(NodeKind::File, 1_700_000_100_000, 1_699_999_000_123);
    r.parent = Some(folder);
    r.name = Some("çiçek ğüş İ.txt".into());
    r.size = Some(100_000);
    r.blob = Some(seq(0x10));
    r.mime = Some("text/plain".into());
    out.push(("file", NodeId::from_bytes(seq(0x90)), r));

    let mut r = Record::new(NodeKind::File, 1_700_000_200_000, 1_700_000_200_000);
    r.parent = Some(photos_root);
    r.name = Some("IMG_0001.jpg".into());
    r.size = Some(3_456_789);
    r.blob = Some(seq(0x20));
    r.thumb = Some((seq(0x30), 9_876));
    r.preview = Some((seq(0x40), 345_678));
    r.media = Some(MediaKind::Photo);
    r.taken = Some(-86_400_000);
    r.width = Some(4032);
    r.height = Some(3024);
    r.camera = Some("Test Phone".into());
    r.position = Some((-339_249_000, -1_791_234_567));
    r.thumbhash = Some(seq::<25>(0xa0).to_vec());
    r.mime = Some("image/jpeg".into());
    out.push(("photo", NodeId::from_bytes(seq(0xa0)), r));

    let mut r = Record::new(NodeKind::File, 1, 2);
    r.parent = Some(folder);
    r.name = Some("old.txt".into());
    r.size = Some(0);
    r.blob = Some(seq(0x50));
    r.trashed = Some((1_700_000_300_000, NodeId::from_bytes(seq(0xb0))));
    out.push(("trashed file", NodeId::from_bytes(seq(0xb0)), r));

    let mut r = Record::new(NodeKind::Folder, 5, 5);
    r.parent = Some(files_root);
    r.name = Some("ü".repeat(127)); // 254 bytes: the body takes two steps
    out.push(("long name", NodeId::from_bytes(seq(0xc0)), r));
    out
}

/// Bodies a reader must reject (FORMAT.md 11.5), each padded to 256 bytes
/// unless the case is about the padding itself.
/// Album and favorite records (FORMAT.md 15).
fn records_2_1() -> Vec<(&'static str, NodeId, Record)> {
    let photos_root = NodeId::from_bytes(seq(0x70));
    let photo = NodeId::from_bytes(seq(0xa0));
    let album = NodeId::from_bytes(seq(0xb0));
    let mut out = Vec::new();

    let mut r = Record::new(NodeKind::Album, 1_800_000_000_000, 1_800_000_000_500);
    r.name = Some("Yaz tatili 🌊".into());
    r.cover = Some(photo);
    out.push(("album", album, r));

    let mut r = Record::new(NodeKind::AlbumItem, 1_800_000_000_100, 1_800_000_000_100);
    r.parent = Some(album);
    r.target = Some(photo);
    out.push(("album item", NodeId::from_bytes(seq(0xc0)), r));

    let mut r = Record::new(NodeKind::File, 1_700_000_200_000, 1_700_000_200_000);
    r.parent = Some(photos_root);
    r.name = Some("IMG_0002.png".into());
    r.size = Some(1234);
    r.blob = Some(seq(0x50));
    r.favorite = Some(1_800_000_000_200);
    out.push(("favorite photo", NodeId::from_bytes(seq(0xd0)), r));
    out
}

/// File version and settings records (FORMAT.md 15.4).
fn records_2_3() -> Vec<(&'static str, NodeId, Record)> {
    let file = NodeId::from_bytes(seq(0xd0));
    let mut out = Vec::new();

    let mut r = Record::new(NodeKind::Version, 1_800_000_100_000, 1_700_000_200_000);
    r.version_of = Some(file);
    r.size = Some(1000);
    r.blob = Some(seq(0x58));
    r.mime = Some("image/png".into());
    out.push(("version", NodeId::from_bytes(seq(0xe0)), r));

    let mut r = Record::new(NodeKind::Settings, 1_800_000_000_000, 1_800_000_000_900);
    r.keep_versions = Some(10);
    r.keep_days = Some(30);
    out.push(("settings", NodeId::from_bytes(seq(0xf0)), r));
    out
}

fn invalid_bodies() -> Vec<(&'static str, Vec<u8>)> {
    let pad = |b: &[u8]| {
        let mut v = b.to_vec();
        v.resize(256, 0);
        v
    };
    // A valid root: {0: 1, 1: 1, 5: 0, 6: 0}.
    let root = [0xa4, 0x00, 0x01, 0x01, 0x01, 0x05, 0x00, 0x06, 0x00];
    let mut nonzero_pad = pad(&root);
    nonzero_pad[255] = 1;
    let mut extra_step = pad(&root);
    extra_step.resize(512, 0);
    vec![
        ("unpadded", root.to_vec()),
        ("length not a multiple of 256", pad(&root)[..255].to_vec()),
        ("non-zero padding", nonzero_pad),
        ("more padding than needed", extra_step),
        (
            "non-shortest integer",
            pad(&[0xa4, 0x00, 0x01, 0x01, 0x01, 0x05, 0x18, 0x05, 0x06, 0x00]),
        ),
        (
            "non-shortest map length",
            pad(&[0xb8, 0x04, 0x00, 0x01, 0x01, 0x01, 0x05, 0x00, 0x06, 0x00]),
        ),
        (
            "keys out of order",
            pad(&[0xa4, 0x00, 0x01, 0x01, 0x01, 0x06, 0x00, 0x05, 0x00]),
        ),
        (
            "duplicate key",
            pad(&[0xa4, 0x00, 0x01, 0x01, 0x01, 0x05, 0x00, 0x05, 0x00]),
        ),
        (
            "indefinite map",
            pad(&[0xbf, 0x00, 0x01, 0x01, 0x01, 0x05, 0x00, 0x06, 0x00, 0xff]),
        ),
        (
            "float value",
            pad(&[0xa4, 0x00, 0x01, 0x01, 0x01, 0x05, 0xf9, 0x00, 0x00, 0x06, 0x00]),
        ),
        (
            "tagged value",
            pad(&[0xa4, 0x00, 0x01, 0x01, 0x01, 0x05, 0xc1, 0x00, 0x06, 0x00]),
        ),
        (
            "key 24 (target) on a root",
            pad(&[
                0xa5, 0x00, 0x01, 0x01, 0x01, 0x05, 0x00, 0x06, 0x00, 0x18, 0x18, 0x00,
            ]),
        ),
        (
            "album with a role",
            pad(&[0xa4, 0x00, 0x03, 0x01, 0x01, 0x05, 0x00, 0x06, 0x00]),
        ),
        ("kind 5", pad(&[0xa3, 0x00, 0x05, 0x05, 0x00, 0x06, 0x00])),
        (
            "reserved key 26",
            pad(&[
                0xa5, 0x00, 0x01, 0x01, 0x01, 0x05, 0x00, 0x06, 0x00, 0x18, 0x1a, 0x00,
            ]),
        ),
        (
            "album without a name",
            pad(&[0xa3, 0x00, 0x03, 0x05, 0x00, 0x06, 0x00]),
        ),
        (
            "album item without target",
            pad(&[
                0xa4, 0x00, 0x04, 0x02, 0x50, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0x05, 0x00,
                0x06, 0x00,
            ]),
        ),
        (
            "favorite on a folder root",
            pad(&[
                0xa5, 0x00, 0x01, 0x01, 0x01, 0x05, 0x00, 0x06, 0x00, 0x18, 0x20, 0x01,
            ]),
        ),
        (
            "modified missing",
            pad(&[0xa3, 0x00, 0x01, 0x01, 0x01, 0x05, 0x00]),
        ),
        (
            "folder without parent",
            pad(&[0xa3, 0x00, 0x01, 0x05, 0x00, 0x06, 0x00]),
        ),
        (
            "text not UTF-8",
            pad(&[
                0xa5, 0x00, 0x01, 0x02, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x03, 0x61,
                0xff, 0x05, 0x00, 0x06, 0x00,
            ]),
        ),
        (
            "name not NFC",
            pad(&[
                0xa5, 0x00, 0x01, 0x02, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x03, 0x63,
                0x65, 0xcc, 0x81, 0x05, 0x00, 0x06, 0x00,
            ]),
        ),
        (
            "parent 15 bytes",
            pad(&[
                0xa5, 0x00, 0x01, 0x02, 0x4f, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x03, 0x61, 0x61,
                0x05, 0x00, 0x06, 0x00,
            ]),
        ),
        (
            "integer above 2^63 - 1",
            pad(&[
                0xa4, 0x00, 0x01, 0x01, 0x01, 0x05, 0x1b, 0x80, 0, 0, 0, 0, 0, 0, 0, 0x06, 0x00,
            ]),
        ),
        ("empty map", pad(&[0xa0])),
        ("array", pad(&[0x81, 0x00])),
    ]
}

fn build() -> Value {
    let vault_id: [u8; 16] = seq(0x00);
    let master: [u8; 32] = seq(0x40);
    let password = Password::new(PASSWORD).unwrap();
    let vault = testing::create_vault(
        vault_id,
        &master,
        &password,
        testing::insecure_params(64, 2, 1).unwrap(),
        seq(0x80),
        seq(0xa0),
        &seq(0xc0),
        seq(0xe0),
    )
    .unwrap();
    let keys = vault.keys;
    let mut header = vault.header;
    let public = header.public_params().unwrap();
    let (slot_key, pw_auth) = testing::password_keys(&public, &password).unwrap();
    let pk = public.derive(&password).unwrap();
    header.set_verifiers(&keys, &pk, Some(&vault.recovery)).unwrap();
    let header_bytes = header.to_bytes();
    let rc_auth = vault.recovery.auth_key(&vault_id).unwrap();

    let subkeys: serde_json::Map<String, Value> = testing::e2ee_subkeys(vault_id, &master)
        .unwrap()
        .into_iter()
        .map(|(k, v)| (k.to_string(), json!(hex::encode(v))))
        .collect();

    let mut digest = StateDigest::new();
    let recs: Vec<Value> = records()
        .into_iter()
        .enumerate()
        .map(|(i, (what, node, r))| {
            let nonce: [u8; 24] = seq(0x10 * i as u8 + 1);
            let body = r.encode().unwrap();
            let sealed = testing::seal_record(&keys, &node, &r, nonce).unwrap();
            let tag = keys.record_tag(&node, sealed.as_bytes());
            digest.add(&tag);
            json!({
                "what": what,
                "node_id": hex::encode(node.as_bytes()),
                "fields": fields(&r),
                "body": hex::encode(body.as_slice()),
                "nonce": hex::encode(nonce),
                "record": hex::encode(sealed.as_bytes()),
                "name_tag": hex::encode(keys.name_tag(&node, &r).unwrap()),
                "state_tag": hex::encode(tag),
            })
        })
        .collect();
    let recs_2_1: Vec<Value> = records_2_1()
        .into_iter()
        .enumerate()
        .map(|(i, (what, node, r))| {
            let nonce: [u8; 24] = seq(0x0b * i as u8 + 0x80);
            let body = r.encode().unwrap();
            let sealed = testing::seal_record(&keys, &node, &r, nonce).unwrap();
            json!({
                "what": what,
                "node_id": hex::encode(node.as_bytes()),
                "fields": fields(&r),
                "body": hex::encode(body.as_slice()),
                "nonce": hex::encode(nonce),
                "record": hex::encode(sealed.as_bytes()),
                "name_tag": hex::encode(keys.name_tag(&node, &r).unwrap()),
            })
        })
        .collect();
    let recs_2_3: Vec<Value> = records_2_3()
        .into_iter()
        .enumerate()
        .map(|(i, (what, node, r))| {
            let nonce: [u8; 24] = seq(0x0b * i as u8 + 0xa0);
            let body = r.encode().unwrap();
            let sealed = testing::seal_record(&keys, &node, &r, nonce).unwrap();
            json!({
                "what": what,
                "node_id": hex::encode(node.as_bytes()),
                "fields": fields(&r),
                "body": hex::encode(body.as_slice()),
                "nonce": hex::encode(nonce),
                "record": hex::encode(sealed.as_bytes()),
                "name_tag": hex::encode(keys.name_tag(&node, &r).unwrap()),
            })
        })
        .collect();
    let state = testing::vault_state(7, digest);
    let state_nonce: [u8; 24] = seq(0xd0);
    let sealed_state = testing::seal_state(&keys, &state, state_nonce);

    let padme_cases: Vec<Value> = [
        0u64,
        1,
        2,
        3,
        7,
        8,
        9,
        100,
        1000,
        65_536,
        65_537,
        100_000,
        1_000_000,
        123_456_789,
        1 << 40,
    ]
    .iter()
    .map(|&l| json!([l, padme(l)]))
    .collect();

    let blob = BlobId::from_bytes(seq(0x10));
    let fk = testing::file_key(&seq(0x30)).unwrap();
    let plain: Vec<u8> = (0..100_000usize).map(|i| (i % 251) as u8).collect();
    let mut out = Ciphertext::new();
    let mut enc = BlobEncryptor::new_padded(&fk, &blob, plain.len() as u64, &mut out).unwrap();
    enc.update(&plain, &mut out).unwrap();
    enc.finish(&mut out).unwrap();

    let session_secret: [u8; 32] = seq(0xf0);
    let session_nonce: [u8; 24] = seq(0x30);
    let bundle = testing::seal_session(&keys, &session_secret, session_nonce).unwrap();

    json!({
        "comment": "Kerosene suite 1, E2EE additions (docs/FORMAT.md section 11). The vault is that of suite1.json. Plaintext byte i of the padded blob is i mod 251.",
        "vault": {
            "vault_id": hex::encode(vault_id),
            "master_key": hex::encode(master),
            "password": PASSWORD,
            "m_cost_kib": 64, "t_cost": 2, "p_cost": 1,
            "salt": hex::encode(seq::<16>(0x80)),
            "password_nonce": hex::encode(seq::<12>(0xa0)),
            "recovery_key": hex::encode(seq::<32>(0xc0)),
            "recovery_nonce": hex::encode(seq::<12>(0xe0)),
        },
        "subkeys": subkeys,
        "auth": {
            "public_params": hex::encode(public.to_bytes()),
            "password_slot_key": hex::encode(slot_key),
            "password_auth": hex::encode(pw_auth),
            "password_verifier": hex::encode(Sha256::digest(pw_auth)),
            "recovery_auth": hex::encode(rc_auth.as_slice()),
            "recovery_verifier": hex::encode(Sha256::digest(rc_auth.as_slice())),
            "header": hex::encode(header_bytes.as_bytes()),
        },
        "records": recs,
        "records_2_1": recs_2_1,
        "records_2_3": recs_2_3,
        "invalid_bodies": invalid_bodies().into_iter().map(|(w, b)| json!({"what": w, "body": hex::encode(b)})).collect::<Vec<_>>(),
        "state": {
            "counter": state.counter,
            "count": state.digest.count(),
            "digest": hex::encode(state.digest.xor()),
            "nonce": hex::encode(state_nonce),
            "state": hex::encode(sealed_state.as_bytes()),
        },
        "session": {
            "secret": hex::encode(session_secret),
            "nonce": hex::encode(session_nonce),
            "bundle": hex::encode(bundle.as_bytes()),
        },
        "padme": padme_cases,
        "padded_blob": {
            "blob_id": blob.to_string(),
            "file_key": hex::encode(seq::<32>(0x30)),
            "plaintext_len": plain.len(),
            "padded_len": padme(plain.len() as u64),
            "file_len": out.len(),
            "sha256": hex::encode(Sha256::digest(out.as_bytes())),
        },
    })
}

#[test]
fn e2ee_vectors_match() {
    let built = build();
    if std::env::var_os("KEROSENE_REGEN_VECTORS").is_some() {
        std::fs::write(VECTORS, serde_json::to_string_pretty(&built).unwrap() + "\n").unwrap();
    }
    let committed: Value = serde_json::from_str(&std::fs::read_to_string(VECTORS).unwrap()).unwrap();
    assert_eq!(
        built, committed,
        "E2EE format output changed; see the header of this file"
    );
}

/// Reads the committed vectors back through the public API.
#[test]
fn committed_e2ee_vectors_open() {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(VECTORS).unwrap()).unwrap();
    let h = |s: &Value| hex::decode(s.as_str().unwrap()).unwrap();
    let header = VaultHeader::parse(&h(&v["auth"]["header"])).unwrap();
    let public = PublicParams::from_bytes(&h(&v["auth"]["public_params"])).unwrap();
    assert_eq!(header.public_params(), Some(public));
    assert!(header.check_auth(AuthTarget::Password, &h(&v["auth"]["password_auth"])));
    assert!(header.check_auth(AuthTarget::Recovery, &h(&v["auth"]["recovery_auth"])));
    let pk = public.derive(&Password::new(PASSWORD).unwrap()).unwrap();
    let keys = header.unlock_with_password_keys(&pk).unwrap();

    let mut digest = StateDigest::new();
    for r in v["records"].as_array().unwrap() {
        let node = NodeId::from_bytes(h(&r["node_id"]).try_into().unwrap());
        let sealed = h(&r["record"]);
        let rec = keys.open_record(&node, &sealed).unwrap();
        assert_eq!(rec.encode().unwrap().as_slice(), &h(&r["body"])[..]);
        assert_eq!(keys.name_tag(&node, &rec).unwrap().to_vec(), h(&r["name_tag"]));
        digest.add(&keys.record_tag(&node, &sealed));
    }
    for r in v["records_2_1"]
        .as_array()
        .unwrap()
        .iter()
        .chain(v["records_2_3"].as_array().unwrap())
    {
        let node = NodeId::from_bytes(h(&r["node_id"]).try_into().unwrap());
        let rec = keys.open_record(&node, &h(&r["record"])).unwrap();
        assert_eq!(rec.encode().unwrap().as_slice(), &h(&r["body"])[..]);
        assert_eq!(keys.name_tag(&node, &rec).unwrap().to_vec(), h(&r["name_tag"]));
    }
    let state = keys.open_state(&h(&v["state"]["state"])).unwrap();
    assert!(state.check(&digest, Some(7)).is_ok());
    assert!(state.check(&digest, Some(8)).is_err());
    for bad in v["invalid_bodies"].as_array().unwrap() {
        assert!(
            Record::decode(&h(&bad["body"])).is_err(),
            "{} accepted",
            bad["what"]
        );
    }
    for case in v["padme"].as_array().unwrap() {
        assert_eq!(padme(case[0].as_u64().unwrap()), case[1].as_u64().unwrap());
    }
    // The padded blob decrypts to the pattern.
    let b = &v["padded_blob"];
    let fk = testing::file_key(&h(&b["file_key"]).try_into().unwrap()).unwrap();
    let blob = BlobId::from_hex(b["blob_id"].as_str().unwrap()).unwrap();
    let plain: Vec<u8> = (0..100_000usize).map(|i| (i % 251) as u8).collect();
    let mut out = Ciphertext::new();
    let mut enc = BlobEncryptor::new_padded(&fk, &blob, plain.len() as u64, &mut out).unwrap();
    enc.update(&plain, &mut out).unwrap();
    enc.finish(&mut out).unwrap();
    let mut back = SecretBuf::new(plain.len()).unwrap();
    decrypt_blob_exact(&fk, &blob, out.as_bytes(), plain.len() as u64, &mut back).unwrap();
    assert_eq!(back.as_slice(), &plain[..]);
}
