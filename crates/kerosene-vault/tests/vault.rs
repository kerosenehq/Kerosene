//! The encrypted vault through its public API: init, import, export, verify,
//! backup, the tree rules, the server's rules, and the rollback check against a
//! tampered index.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use kerosene_crypto::{BlobEncryptor, BlobId, Ciphertext, FileKey, KdfParams, NodeId, Password, testing};
use kerosene_vault::store::Write;
use kerosene_vault::{Error, ImportOptions, OnConflict, OpenOptions, Unlock, Vault, export, import, verify};
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};

const MARKER: &[u8] = b"KEROSENE-TEST-MARKER-7f3a9c";
const NAME_MARKER: &str = "secretname-b81d";

fn kdf() -> KdfParams {
    testing::insecure_params(256, 1, 1).unwrap()
}

fn pw(s: &str) -> Password {
    Password::new(s).unwrap()
}

fn scratch(test: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "vault-{test}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn opts(dir: &Path) -> OpenOptions {
    OpenOptions {
        seen_dir: Some(dir.join("seen")),
        enforce_kdf_floor: false,
        accept_older_state: false,
    }
}

fn new_vault(dir: &Path) -> Vault {
    Vault::init(&dir.join("data"), &pw("pw"), kdf(), &opts(dir))
        .unwrap()
        .0
}

fn reopen(dir: &Path) -> Result<Vault, Error> {
    Vault::open(&dir.join("data"), Unlock::Password(&pw("pw")), &opts(dir))
}

fn source_tree(root: &Path) -> PathBuf {
    let src = root.join(format!("src-{NAME_MARKER}"));
    fs::create_dir_all(src.join("2024/çiçek")).unwrap();
    for (i, n) in [0usize, 1, 100, 65535, 65536, 65537, 200_000].iter().enumerate() {
        let body: Vec<u8> = MARKER.iter().cycle().take(*n).copied().collect();
        fs::write(src.join(format!("{NAME_MARKER}-{i}.bin")), &body).unwrap();
        fs::write(
            src.join("2024/çiçek").join(format!("ğ-{i}.txt")),
            &body[..n.min(&5000).to_owned()],
        )
        .unwrap();
    }
    src
}

/// Every file under `dir`, contents and names, must be free of the markers.
fn assert_no_plaintext(dir: &Path) {
    for entry in walk(dir) {
        let name = entry.to_string_lossy();
        assert!(!name.contains(NAME_MARKER), "name leaked: {name}");
        assert!(!name.contains("çiçek"), "name leaked: {name}");
        let bytes = fs::read(&entry).unwrap();
        assert!(
            !bytes.windows(MARKER.len()).any(|w| w == MARKER),
            "content leaked in {name}"
        );
        assert!(
            !bytes
                .windows(NAME_MARKER.len())
                .any(|w| w == NAME_MARKER.as_bytes()),
            "name leaked in {name}"
        );
    }
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

fn diff_trees(a: &Path, b: &Path) {
    let list = |d: &Path| -> BTreeMap<PathBuf, Vec<u8>> {
        walk(d)
            .into_iter()
            .map(|p| (p.strip_prefix(d).unwrap().to_owned(), fs::read(&p).unwrap()))
            .collect()
    };
    assert!(list(a) == list(b), "trees differ");
}

/// `K_server` in hex, what a server holds.
fn server_key_hex(v: &Vault) -> String {
    let key = v.keys().server_key().unwrap();
    key.as_slice().iter().map(|b| format!("{b:02x}")).collect()
}

/// Opens a closed vault's index directly, as a hostile server could.
fn raw_index_at(data: &Path, hex: &str) -> Connection {
    let conn = Connection::open(data.join("index.db")).unwrap();
    conn.execute_batch(&format!(
        "PRAGMA key = \"x'{hex}'\"; PRAGMA cipher_compatibility = 4;"
    ))
    .unwrap();
    conn
}

#[test]
fn init_import_export_verify_and_nothing_readable_on_disk() {
    let dir = scratch("roundtrip");
    let src = source_tree(&dir);
    let mut v = new_vault(&dir);
    assert_eq!(v.tree().seq(), 1);
    let dest = v.change(|e| e.mkdir_p("/in/deep")).unwrap();
    let r = import(&mut v, &src, dest, ImportOptions::default(), &mut |_| {}).unwrap();
    assert_eq!((r.files, r.folders), (14, 3));
    let again = import(&mut v, &src, dest, ImportOptions::default(), &mut |_| {}).unwrap();
    assert_eq!((again.files, again.skipped_existing), (0, 14), "a re-run resumes");
    let rep = verify(&v, true, 2, &mut |_, _| {}).unwrap();
    assert!(rep.is_ok(), "{rep:?}");
    assert_eq!(rep.files, 14);
    drop(v);

    let v = reopen(&dir).unwrap();
    let node = v.tree().resolve(&format!("/in/deep/src-{NAME_MARKER}")).unwrap();
    export(&v, node, &dir.join("out")).unwrap();
    diff_trees(&src, &dir.join("out"));
    drop(v);
    assert_no_plaintext(&dir.join("data"));
    // Every blob is padded: header flag bit 0.
    for f in walk(&dir.join("data/blobs")) {
        assert_eq!(fs::read(&f).unwrap()[5], 1, "unpadded blob");
    }
}

#[test]
fn tree_rules() {
    let dir = scratch("rules");
    let mut v = new_vault(&dir);
    let root = v.tree().files_root();
    let photos = v.tree().photos_root();
    let a = v.change(|e| e.mkdir(&root, "a")).unwrap();
    let b = v.change(|e| e.mkdir(&a, "b")).unwrap();
    assert!(
        matches!(v.change(|e| e.mkdir(&root, "a")), Err(Error::Refused(_))),
        "duplicate name"
    );
    assert!(
        matches!(v.change(|e| e.move_to(&[a], &b)), Err(Error::Refused(_))),
        "cycle"
    );
    assert!(
        matches!(v.change(|e| e.mkdir(&photos, "x")), Err(Error::Refused(_))),
        "folder in Photos"
    );
    assert!(
        matches!(v.change(|e| e.rename(&root, "x")), Err(Error::Refused(_))),
        "root rename"
    );
    assert!(
        matches!(v.change(|e| e.trash(&[photos])), Err(Error::Refused(_))),
        "root trash"
    );
    assert!(v.change(|e| e.mkdir(&root, "e\u{301}")).is_err(), "NFD name");

    // A file into Photos must be a photo or video.
    let txt = write_blob(&v, b"hello");
    assert!(matches!(
        v.change(|e| e.add_file(&photos, "notes.txt", txt, OnConflict::Fail).map(drop)),
        Err(Error::NotMedia)
    ));
    let jpg = write_blob(&v, b"jpeg bytes");
    let (_, name) = v
        .change(|e| e.add_file(&photos, "IMG.jpg", jpg, OnConflict::Fail))
        .unwrap();
    assert_eq!(name, "IMG.jpg");

    // Moving into a folder with the same name renames; trash and restore.
    let c = v.change(|e| e.mkdir(&root, "b")).unwrap();
    v.change(|e| e.move_to(&[c], &a)).unwrap();
    assert_eq!(v.tree().get(&c).unwrap().name(), "b (1)");
    v.change(|e| e.trash(&[a])).unwrap();
    assert!(v.tree().find_child(&root, "a").is_none());
    assert_eq!(v.tree().trash(), vec![a]);
    let a2 = v.change(|e| e.mkdir(&root, "a")).unwrap();
    v.change(|e| e.restore(&[a])).unwrap();
    assert_eq!(
        v.tree().get(&a).unwrap().name(),
        "a (1)",
        "restored beside the new one"
    );
    assert!(v.tree().get(&b).unwrap().is_live());
    v.change(|e| e.trash(&[a2])).unwrap();
    assert_eq!(v.change(|e| e.empty_trash()).unwrap(), 0);
    assert!(v.tree().get(&a2).is_none());
    assert!(v.tree().rule_problems().is_empty());
    drop(v);
    assert!(reopen(&dir).is_ok());
}

fn write_blob(v: &Vault, data: &[u8]) -> kerosene_vault::NewFile {
    let mut w = kerosene_vault::BlobWriter::new(
        v.store().blobs(),
        &mut kerosene_vault::os_rng(),
        data.len() as u64,
    )
    .unwrap();
    w.write(data).unwrap();
    let s = w.finish(v.keys(), &mut kerosene_vault::os_rng()).unwrap();
    kerosene_vault::NewFile {
        size: s.size,
        modified_ms: 1,
        blob: s.id,
        key: s.wrapped_key,
        padded: true,
    }
}

#[test]
fn server_rules_conflicts_and_blob_ownership() {
    let dir = scratch("server");
    let mut v = new_vault(&dir);
    let root = v.tree().files_root();
    let f = write_blob(&v, b"one");
    let blob = f.blob;
    let (file, _) = v
        .change(|e| e.add_file(&root, "one.txt", f, OnConflict::Fail))
        .unwrap();

    // A write built on an old change number is refused whole.
    let stale = {
        let mut e = v.tree().edit(1_700_000_000_000);
        e.mkdir(&root, "late").unwrap();
        e.finish(v.keys(), &mut kerosene_vault::os_rng()).unwrap()
    };
    v.change(|e| e.mkdir(&root, "first").map(drop)).unwrap();
    assert!(matches!(v.store().apply(&stale.write), Err(Error::Conflict(3))));

    // A node's blob cannot change, and a blob belongs to one node.
    let mut w = fresh_write(&v, |e| e.rename(&file, "two.txt"));
    w.upserts[0].blob = Some((BlobId::from_bytes([9; 16]), w.upserts[0].blob.clone().unwrap().1));
    assert!(matches!(v.store().apply(&w), Err(Error::Refused(_))));
    let mut w = fresh_write(&v, |e| e.mkdir(&root, "dup").map(drop));
    w.upserts[0].blob = Some((blob, testing_wrapped()));
    assert!(
        matches!(v.store().apply(&w), Err(Error::Refused(_))),
        "claimed someone's blob"
    );
    let mut w = fresh_write(&v, |e| e.mkdir(&root, "ghost").map(drop));
    w.upserts[0].blob = Some((BlobId::from_bytes([7; 16]), testing_wrapped()));
    assert!(
        matches!(v.store().apply(&w), Err(Error::Refused(_))),
        "blob never uploaded"
    );
    // Two nodes with one name tag.
    let mut w = fresh_write(&v, |e| e.mkdir(&root, "x").map(drop));
    let tag = v.keys().live_name_tag(&root, "one.txt").unwrap();
    w.upserts[0].name_tag = tag;
    assert!(v.store().apply(&w).is_err(), "duplicate name tag");
    assert_eq!(v.store().seq().unwrap(), 3, "nothing applied");
}

fn testing_wrapped() -> kerosene_crypto::WrappedFileKey {
    let mut b = [0u8; 62];
    b[1] = 1;
    kerosene_crypto::WrappedFileKey::from_bytes(&b).unwrap()
}

fn fresh_write(
    v: &Vault,
    f: impl FnOnce(&mut kerosene_vault::Edit<'_>) -> kerosene_client::Result<()>,
) -> Write {
    let mut e = v.tree().edit(1_700_000_000_000);
    f(&mut e).unwrap();
    e.finish(v.keys(), &mut kerosene_vault::os_rng()).unwrap().write
}

#[test]
fn uploads_of_raw_ciphertext_become_nodes() {
    let dir = scratch("upload");
    let mut v = new_vault(&dir);
    let root = v.tree().files_root();
    // A client seals a padded blob and uploads it in two parts.
    let mut rng = kerosene_vault::os_rng();
    let blob = BlobId::generate(&mut rng);
    let key = FileKey::generate(&mut rng).unwrap();
    let data = vec![42u8; 150_000];
    let mut ct = Ciphertext::new();
    let mut enc = BlobEncryptor::new_padded(&key, &blob, data.len() as u64, &mut ct).unwrap();
    enc.update(&data, &mut ct).unwrap();
    enc.finish(&mut ct).unwrap();
    let bytes = ct.as_bytes();
    let up = v.store().create_upload(&blob, bytes.len() as u64).unwrap();
    assert!(
        v.store().create_upload(&blob, bytes.len() as u64).is_err(),
        "one upload per blob"
    );
    let mut w = v.store().upload_writer(&up.id).unwrap();
    w.write(&bytes[..70_000]).unwrap();
    v.store().checkpoint_upload(&mut w).unwrap();
    drop(w);
    let mut w = v.store().upload_writer(&up.id).unwrap();
    assert_eq!(w.upload().received, 70_000, "resumes at the durable offset");
    assert!(
        w.write(&vec![0; bytes.len()]).is_err(),
        "past the declared length"
    );
    w.write(&bytes[70_000..]).unwrap();
    v.store().checkpoint_upload(&mut w).unwrap();
    let wrapped = v.keys().wrap_file_key(&mut rng, &key, &blob);
    let (id, _) = v
        .change(|e| {
            e.add_file(
                &root,
                "up.bin",
                kerosene_vault::NewFile {
                    size: data.len() as u64,
                    modified_ms: 1,
                    blob,
                    key: wrapped,
                    padded: true,
                },
                OnConflict::Fail,
            )
        })
        .unwrap();
    assert!(
        v.store().uploads().unwrap().is_empty(),
        "the upload became the node's blob"
    );
    export(&v, id, &dir.join("up.out")).unwrap();
    assert_eq!(fs::read(dir.join("up.out")).unwrap(), data);
}

#[test]
fn a_tampered_index_is_refused() {
    let dir = scratch("tamper");
    let mut v = new_vault(&dir);
    let root = v.tree().files_root();
    let a = v.change(|e| e.mkdir(&root, "a")).unwrap();
    let b = v.change(|e| e.mkdir(&root, "b")).unwrap();
    let hex = server_key_hex(&v);
    let row_a = v
        .store()
        .snapshot(0)
        .unwrap()
        .nodes
        .into_iter()
        .find(|n| n.id == a)
        .unwrap();
    let (old_a, old_tag) = (row_a.record, row_a.name_tag.to_vec());
    v.change(|e| e.rename(&a, "renamed")).unwrap();
    let snapshot = dir.join("index-before-trash.db");
    drop(v);
    fs::copy(dir.join("data/index.db"), &snapshot).unwrap();
    let mut v = reopen(&dir).unwrap();
    v.change(|e| e.trash(&[b])).unwrap();
    drop(v);
    let data = dir.join("data");
    // Each change is made with the vault closed, as a hostile server (or
    // anyone with the disk) would, then the client opens the vault.
    let raw = |f: &dyn Fn(&Connection)| {
        let c = raw_index_at(&data, &hex);
        f(&c);
        drop(c);
    };

    let expect_refused = |what: &str| {
        let r = reopen(&dir);
        assert!(
            matches!(
                r,
                Err(Error::Tampered(_))
                    | Err(Error::Crypto(kerosene_crypto::Error::StateMismatch))
                    | Err(Error::Crypto(kerosene_crypto::Error::Rollback))
            ),
            "{what} was not refused: {:?}",
            r.as_ref().err()
        );
    };
    // The binding keeps the statement's borrow of `c` inside the block.
    #[allow(clippy::let_and_return)]
    let backup: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = {
        let c = raw_index_at(&data, &hex);
        let rows = c
            .prepare("SELECT id, record, name_tag FROM nodes")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        rows
    };
    let restore = |conn: &Connection| {
        for (id, rec, tag) in &backup {
            conn.execute(
                "INSERT OR REPLACE INTO nodes (id, seq, name_tag, record) VALUES (?1, 1, ?3, ?2)",
                params![id, rec, tag],
            )
            .unwrap();
        }
    };

    // 1. Replay an older record (with its old name tag).
    raw(&|c| {
        c.execute(
            "UPDATE nodes SET record = ?2, name_tag = ?3 WHERE id = ?1",
            params![&a.as_bytes()[..], old_a, old_tag],
        )
        .unwrap();
    });
    expect_refused("a replayed record");
    raw(&restore);
    assert!(reopen(&dir).is_ok(), "restored");

    // 2. Drop a record.
    raw(&|c| {
        c.execute("DELETE FROM nodes WHERE id = ?1", [&b.as_bytes()[..]])
            .unwrap();
    });
    expect_refused("a dropped record");
    raw(&restore);

    // 3. A record moved onto another node.
    let rec_b: Vec<u8> = backup.iter().find(|r| r.0 == b.as_bytes()).unwrap().1.clone();
    raw(&|c| {
        c.execute(
            "UPDATE nodes SET record = ?2 WHERE id = ?1",
            params![&a.as_bytes()[..], rec_b],
        )
        .unwrap();
    });
    expect_refused("a record moved to another node");
    raw(&restore);
    assert!(reopen(&dir).is_ok());

    // 4. The whole index rolled back to an older copy: this client has seen
    // a newer state.
    fs::copy(&snapshot, dir.join("data/index.db")).unwrap();
    for s in ["-wal", "-shm"] {
        let _ = fs::remove_file(dir.join(format!("data/index.db{s}")));
    }
    assert!(matches!(
        reopen(&dir),
        Err(Error::Crypto(kerosene_crypto::Error::Rollback))
    ));
    // On purpose (restoring a backup): accepted when asked.
    let mut o = opts(&dir);
    o.accept_older_state = true;
    assert!(Vault::open(&dir.join("data"), Unlock::Password(&pw("pw")), &o).is_ok());
}

#[test]
fn a_swapped_blob_is_refused() {
    let dir = scratch("swap");
    let mut v = new_vault(&dir);
    let root = v.tree().files_root();
    let one = write_blob(&v, b"first file");
    let two = write_blob(&v, b"second file, longer");
    let (b1, b2) = (one.blob, two.blob);
    v.change(|e| e.add_file(&root, "1", one, OnConflict::Fail))
        .unwrap();
    v.change(|e| e.add_file(&root, "2", two, OnConflict::Fail))
        .unwrap();
    let hex = server_key_hex(&v);
    drop(v);
    let conn = raw_index_at(&dir.join("data"), &hex);
    // Show file 2's contents under file 1's name: swap the blob columns
    // (blob, key and length move together, so each still decrypts).
    let row = |b: &BlobId| -> (Vec<u8>, Vec<u8>, i64) {
        conn.query_row(
            "SELECT id, file_key, blob_len FROM nodes WHERE blob_id = ?1",
            [&b.as_bytes()[..]],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
    };
    let (n1, k1, l1) = row(&b1);
    let (n2, k2, l2) = row(&b2);
    conn.execute(
        "UPDATE nodes SET blob_id = NULL, file_key = NULL, blob_len = NULL WHERE id = ?1",
        [&n1],
    )
    .unwrap();
    conn.execute(
        "UPDATE nodes SET blob_id = ?2, file_key = ?3, blob_len = ?4 WHERE id = ?1",
        params![&n2, &b1.as_bytes()[..], &k1, l1],
    )
    .unwrap();
    conn.execute(
        "UPDATE nodes SET blob_id = ?2, file_key = ?3, blob_len = ?4 WHERE id = ?1",
        params![&n1, &b2.as_bytes()[..], &k2, l2],
    )
    .unwrap();
    drop(conn);
    assert!(matches!(reopen(&dir), Err(Error::Tampered(_))));
}

#[test]
fn change_password_and_recovery() {
    let dir = scratch("password");
    let (mut v, rk) = Vault::init(&dir.join("data"), &pw("old"), kdf(), &opts(&dir)).unwrap();
    v.change_password(&pw("new"), kdf()).unwrap();
    drop(v);
    let open = |p: &str| Vault::open(&dir.join("data"), Unlock::Password(&pw(p)), &opts(&dir));
    assert!(open("old").is_err());
    let mut v = open("new").unwrap();
    let h = v.header().clone();
    assert!(
        h.check_auth(
            kerosene_crypto::AuthTarget::Password,
            h.public_params()
                .unwrap()
                .derive(&pw("new"))
                .unwrap()
                .auth_key()
                .unwrap()
                .as_slice()
        )
    );
    let rk2 = v.rotate_recovery().unwrap();
    let h2 = v.header().clone();
    assert!(!h2.check_auth(
        kerosene_crypto::AuthTarget::Recovery,
        rk.auth_key(&h2.vault_id()).unwrap().as_slice()
    ));
    assert!(h2.check_auth(
        kerosene_crypto::AuthTarget::Recovery,
        rk2.auth_key(&h2.vault_id()).unwrap().as_slice()
    ));
    drop(v);
    assert!(Vault::open(&dir.join("data"), Unlock::Recovery(&rk), &opts(&dir)).is_err());
    let mut v2 = Vault::open(&dir.join("data"), Unlock::Recovery(&rk2), &opts(&dir)).unwrap();
    v2.change_password(&pw("after-recovery"), kdf()).unwrap();
    drop(v2);
    assert!(open("new").is_err());
    assert!(open("after-recovery").is_ok());
}

#[test]
fn store_replace_header_enforces_cas_roster_version_and_device_slots() {
    use kerosene_crypto::{AuthTarget, DeviceKeyPair, DeviceRole, RosterDigest};
    use kerosene_vault::{Store, os_rng};

    let dir = scratch("replace-header-cas");
    let data = dir.join("data");
    let (mut v, _) = Vault::init(&data, &pw("pw"), kdf(), &opts(&dir)).unwrap();
    let dev = DeviceKeyPair::generate(&mut os_rng()).unwrap();
    v.enroll_device(dev.public().clone(), "Laptop".into(), DeviceRole::Client, true)
        .unwrap();
    let dev2 = DeviceKeyPair::generate(&mut os_rng()).unwrap();
    v.enroll_device(dev2.public().clone(), "Phone".into(), DeviceRole::Client, true)
        .unwrap();
    // Now roster_version == 2 and header has type-4 slots for dev and dev2.
    let cur_header = v.header().clone();
    let keys = cur_header.unlock_with_password(&pw("pw")).unwrap();
    let proof = cur_header
        .public_params()
        .unwrap()
        .derive(&pw("pw"))
        .unwrap()
        .auth_key()
        .unwrap();
    let server_key = keys.server_key().unwrap();
    drop(v);

    let mut store = Store::open(&data, server_key.as_slice()).unwrap();
    let cur_bytes = cur_header.to_bytes();
    let cur_hash: [u8; 32] = Sha256::digest(cur_bytes.as_bytes()).into();

    // Build a valid rotated header.
    let mut rotated = cur_header.clone();
    rotated.rotate_recovery(&mut os_rng(), &keys).unwrap();

    // 1. Wrong proof -> BadCredentials.
    let wrong_proof = [0x55u8; 32];
    assert!(matches!(
        store.replace_header(
            rotated.to_bytes().as_bytes(),
            &cur_hash,
            AuthTarget::Password,
            &wrong_proof
        ),
        Err(Error::Crypto(kerosene_crypto::Error::BadCredentials))
    ));

    // 2. Stale base -> Refused("the vault changed, try again").
    let stale_base = [0xAAu8; 32];
    assert!(matches!(
        store.replace_header(
            rotated.to_bytes().as_bytes(),
            &stale_base,
            AuthTarget::Password,
            proof.as_slice()
        ),
        Err(Error::Refused("the vault changed, try again"))
    ));

    // 3. Lowered roster_version -> Refused even with current base.
    let mut lowered = cur_header.clone();
    let old_hash = cur_header.roster_digest().unwrap().hash;
    lowered
        .set_roster_digest(
            &keys,
            RosterDigest {
                version: 1,
                hash: old_hash,
            },
        )
        .unwrap();
    assert!(matches!(
        store.replace_header(
            lowered.to_bytes().as_bytes(),
            &cur_hash,
            AuthTarget::Password,
            proof.as_slice()
        ),
        Err(Error::Refused(_))
    ));

    // 4. Dropped type-4 device slot -> Refused even with current base and roster_version.
    let mut dropped_dev = cur_header.clone();
    assert!(dropped_dev.remove_device_slot(&keys, &dev2.device_id()).unwrap());
    assert!(matches!(
        store.replace_header(
            dropped_dev.to_bytes().as_bytes(),
            &cur_hash,
            AuthTarget::Password,
            proof.as_slice()
        ),
        Err(Error::Refused(_))
    ));

    // 5. Valid rotated header with current base -> succeeds.
    store
        .replace_header(
            rotated.to_bytes().as_bytes(),
            &cur_hash,
            AuthTarget::Password,
            proof.as_slice(),
        )
        .unwrap();

    // 6. Reusing the old base now fails with conflict.
    let mut rotated2 = rotated.clone();
    rotated2.rotate_recovery(&mut os_rng(), &keys).unwrap();
    assert!(matches!(
        store.replace_header(
            rotated2.to_bytes().as_bytes(),
            &cur_hash,
            AuthTarget::Password,
            proof.as_slice()
        ),
        Err(Error::Refused("the vault changed, try again"))
    ));
}

#[test]
fn backup_opens_with_the_same_password() {
    let dir = scratch("backup");
    let src = source_tree(&dir);
    let mut v = new_vault(&dir);
    let root = v.tree().files_root();
    import(&mut v, &src, root, ImportOptions::default(), &mut |_| {}).unwrap();
    let rep = kerosene_vault::backup(&mut v, &dir.join("bak"), &mut |_| {}).unwrap();
    drop(v);
    let snap = dir.join("bak").join("snapshots").join(rep.counter.to_string());
    let b = Vault::open(&snap, Unlock::Password(&pw("pw")), &opts(&dir)).unwrap();
    assert!(verify(&b, true, 2, &mut |_, _| {}).unwrap().is_ok());
    assert_no_plaintext(&dir.join("bak"));
}

#[test]
fn ids_are_not_names() {
    // Node IDs are random: two vaults with the same content share none.
    let (d1, d2) = (scratch("ids1"), scratch("ids2"));
    let (mut a, mut b) = (new_vault(&d1), new_vault(&d2));
    let x = a.change(|e| e.mkdir(&a_root(e), "same")).unwrap();
    let y = b.change(|e| e.mkdir(&a_root(e), "same")).unwrap();
    assert_ne!(x, y);
    let _: NodeId = x;
}

fn a_root(e: &kerosene_vault::Edit<'_>) -> NodeId {
    e.tree().files_root()
}

#[test]
fn deltas_bring_a_tree_up_to_date_and_are_checked() {
    let dir = scratch("delta");
    let mut v = new_vault(&dir);
    let root = v.tree().files_root();
    let a = v.change(|e| e.mkdir(&root, "a")).unwrap();
    let b = v.change(|e| e.mkdir(&root, "b")).unwrap();
    // A second client loads now, then falls behind.
    let mut other = kerosene_vault::Tree::load(v.keys(), v.store().snapshot(0).unwrap(), None).unwrap();
    let before = v.store().snapshot(0).unwrap();
    v.change(|e| e.rename(&a, "renamed")).unwrap();
    v.change(|e| e.trash(&[b])).unwrap();
    let c = v.change(|e| e.mkdir(&root, "c")).unwrap();
    v.change(|e| e.empty_trash()).unwrap();

    // A tampered delta: node a's old record replayed.
    let mut bad = v.store().snapshot(other.seq()).unwrap();
    let old_a = before.nodes.iter().find(|n| n.id == a).unwrap().clone();
    for n in bad.nodes.iter_mut().filter(|n| n.id == a) {
        *n = old_a.clone();
    }
    assert!(
        other.apply_delta(v.keys(), bad).is_err(),
        "replayed record in a delta"
    );
    // A delta that drops a change.
    let mut dropped = v.store().snapshot(other.seq()).unwrap();
    dropped.nodes.retain(|n| n.id != c);
    assert!(
        other.apply_delta(v.keys(), dropped).is_err(),
        "dropped record in a delta"
    );

    // The honest delta.
    let delta = v.store().snapshot(other.seq()).unwrap();
    assert_eq!(delta.deleted, vec![b]);
    other.apply_delta(v.keys(), delta).unwrap();
    assert_eq!(other.seq(), v.tree().seq());
    let names = |t: &kerosene_vault::Tree| {
        t.children(&root)
            .iter()
            .map(|(_, e)| e.name().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&other), names(v.tree()));
    assert_eq!(names(&other), vec!["c", "renamed"]);
    // An older state is a rollback.
    assert!(other.apply_delta(v.keys(), before).is_err());
}

/// A client attaches a thumbnail and preview to a file waiting for media;
/// the bindings hold after a reopen; a second attach replaces the old
/// blobs, which the server deletes.
#[test]
fn media_attaches_derivatives_and_clears_needs_media() {
    use kerosene_vault::media::{Derivative, MediaInfo, MediaUpdate, NewDerivative};
    let dir = scratch("media");
    let mut v = new_vault(&dir);
    let photos = v.tree().photos_root();
    let put = |v: &Vault, bytes: &[u8]| {
        let mut w = kerosene_vault::BlobWriter::new(
            v.store().blobs(),
            &mut kerosene_vault::os_rng(),
            bytes.len() as u64,
        )
        .unwrap();
        w.write(bytes).unwrap();
        w.finish(v.keys(), &mut kerosene_vault::os_rng()).unwrap()
    };
    let file = put(&v, b"jpeg bytes");
    let id = v
        .change(|e| {
            e.add_file(
                &photos,
                "IMG_1.jpg",
                kerosene_vault::NewFile {
                    size: file.size,
                    modified_ms: 1,
                    blob: file.id,
                    key: file.wrapped_key.clone(),
                    padded: true,
                },
                OnConflict::Fail,
            )
            .map(|x| x.0)
        })
        .unwrap();
    assert!(v.tree().get(&id).unwrap().needs_media);
    let attach = |v: &mut Vault, thumb: &[u8], preview: &[u8], done: bool| {
        let (t, p) = (put(v, thumb), put(v, preview));
        let upd = MediaUpdate {
            info: MediaInfo {
                kind: Some(kerosene_crypto::MediaKind::Photo),
                taken: Some(1_700_000_000_000),
                width: Some(4000),
                height: Some(3000),
                thumbhash: Some(vec![1, 2, 3]),
                ..Default::default()
            },
            derivatives: vec![
                NewDerivative {
                    kind: Derivative::Thumb,
                    blob: t.id,
                    key: t.wrapped_key,
                    size: t.size,
                },
                NewDerivative {
                    kind: Derivative::Preview,
                    blob: p.id,
                    key: p.wrapped_key,
                    size: p.size,
                },
            ],
            done,
        };
        v.change(|e| e.set_media(&id, &upd)).unwrap();
        (t.id, p.id)
    };
    let (t1, _) = attach(&mut v, b"thumb one", b"preview one", false);
    assert!(
        v.tree().get(&id).unwrap().needs_media,
        "done: false keeps it waiting"
    );
    let (t2, p2) = attach(&mut v, b"thumb two!", b"preview two", true);
    drop(v);
    let v = reopen(&dir).unwrap();
    let e = v.tree().get(&id).unwrap();
    assert!(!e.needs_media);
    assert_eq!(e.record.taken, Some(1_700_000_000_000));
    assert_eq!(e.record.thumb, Some((*t2.as_bytes(), 10)));
    assert_eq!(e.record.preview.map(|p| p.0), Some(*p2.as_bytes()));
    assert_eq!(e.derivatives.len(), 2);
    assert!(
        !v.store().blobs().path(&t1).exists(),
        "the replaced thumbnail is deleted"
    );
    assert!(v.store().blobs().path(&t2).exists());
    // A folder takes no media.
    let mut v = v;
    let files = v.tree().files_root();
    let f = v.change(|e| e.mkdir(&files, "dir")).unwrap();
    assert!(v.change(|e| e.set_media(&f, &MediaUpdate::default())).is_err());
}

#[test]
fn hardware_second_factor_enforces_hw_and_recovery_still_works() {
    let dir = scratch("hw2fa");
    let data = dir.join("data");
    let pw = pw("hardware 2fa test password");
    let params = testing::insecure_params(256, 1, 1).unwrap();
    let opts = OpenOptions {
        seen_dir: Some(dir.join("seen")),
        enforce_kdf_floor: false,
        accept_older_state: false,
    };
    let (mut v, recovery) = Vault::init(&data, &pw, params, &opts).unwrap();
    let hw_params = kerosene_crypto::HwFactorParams {
        prf_salt: [0x5a; 32],
        cred_id: vec![0x01, 0x02, 0x03, 0x04, 0x05],
        rp_id: Some("localhost".to_owned()),
    };
    let hw_secret = [0xa5; 32];
    v.change_password_with_hw(&pw, params, &hw_params, &hw_secret)
        .unwrap();
    assert_eq!(v.header().hw_factor(), Some(hw_params.clone()));
    drop(v);

    // Password-only unlock is refused with a clear hint.
    let err = Vault::open(&data, Unlock::Password(&pw), &opts)
        .err()
        .expect("password-only unlock must fail");
    assert!(matches!(err, Error::Refused(_)), "unexpected error: {err:?}");

    // Wrong hardware secret fails authentication.
    let wrong_hw = [0x00; 32];
    assert!(Vault::open(&data, Unlock::PasswordWithHw(&pw, &wrong_hw), &opts).is_err());

    // Correct password + hardware secret unlocks the vault.
    let v = Vault::open(&data, Unlock::PasswordWithHw(&pw, &hw_secret), &opts).unwrap();
    assert!(v.header().has_hw_factor());
    drop(v);

    // Recovery key stays independent and can clear hardware 2FA via change_password.
    let mut v = Vault::open(&data, Unlock::Recovery(&recovery), &opts).unwrap();
    v.change_password(&pw, params).unwrap();
    assert!(!v.header().has_hw_factor());
    drop(v);

    // Password-only unlock works again.
    let _v = Vault::open(&data, Unlock::Password(&pw), &opts).unwrap();
}

// ---------------------------------------------------------------------------
// Drop box and device log (FORMAT.md 16)

fn sealed_event(v: &Vault, entries: &[kerosene_crypto::LogEntry]) -> Ciphertext {
    let public = v.header().drop_key().unwrap();
    let payload = kerosene_crypto::encode_log_entries(entries).unwrap();
    kerosene_crypto::seal_drop(
        &mut kerosene_vault::os_rng(),
        &v.header().vault_id(),
        &public,
        kerosene_crypto::DropKind::ServerEvent,
        &payload,
    )
    .unwrap()
}

fn failed(n: u64) -> kerosene_crypto::LogEntry {
    kerosene_crypto::LogEntry {
        time: 1_764_000_000_000 + n as i64,
        event: kerosene_crypto::LogEvent::FailedUnlocks,
        device_id: [0; 16],
        detail: n,
    }
}

fn drop_names(data: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(data.join(kerosene_vault::DROP_DIR))
        .map(|d| d.map(|e| e.unwrap().file_name().into_string().unwrap()).collect())
        .unwrap_or_default();
    names.sort();
    names
}

#[test]
fn drop_store_caps_overflow_and_atomic_writes() {
    use kerosene_vault::{DropStore, OVERFLOW_ID};

    let dir = scratch("drop-caps");
    let v = new_vault(&dir);
    let data = dir.join("data");
    let item = sealed_event(&v, &[failed(1)]);
    let len = item.len() as u64;

    // Item cap: three fit, the fourth is refused and goes to the one overflow item.
    let store = DropStore::with_caps(&data, 3, u64::MAX);
    for _ in 0..3 {
        assert!(store.write_item(&item).unwrap().is_some());
    }
    assert!(store.write_item(&item).unwrap().is_none());
    let mut overflow = 0u64;
    for n in 1..=5u64 {
        let id = store
            .put_or_overflow(&item, &mut overflow, |count| {
                assert_eq!(count, n);
                Ok(sealed_event(&v, &[failed(count)]))
            })
            .unwrap();
        assert_eq!(id, OVERFLOW_ID);
    }
    assert_eq!(overflow, 5);
    let listed = store.list().unwrap();
    assert_eq!(listed.len(), 4, "three items and one overflow item");
    assert_eq!(listed.iter().filter(|m| m.id == OVERFLOW_ID).count(), 1);
    // The overflow item was replaced in place: it carries the last count.
    let ov = kerosene_crypto::open_drop(v.keys(), &store.read(&OVERFLOW_ID).unwrap()).unwrap();
    let entries = kerosene_crypto::decode_log_entries(ov.payload.as_slice()).unwrap();
    assert_eq!(entries[0].detail, 5);

    // Atomic writes leave only finished 32-hex-character items behind.
    let names = drop_names(&data);
    assert_eq!(names.len(), 4);
    assert!(
        names
            .iter()
            .all(|n| n.len() == 32 && n.bytes().all(|b| b.is_ascii_hexdigit()))
    );
    assert_no_plaintext(&data);

    // Byte cap: a store holding 2 items' worth refuses the third.
    let ids: Vec<_> = store.list().unwrap().into_iter().map(|m| m.id).collect();
    assert_eq!(store.delete(&ids).unwrap(), 4);
    assert_eq!(store.delete(&ids).unwrap(), 0, "already gone is not an error");
    let store = DropStore::with_caps(&data, 1000, 2 * len);
    assert!(store.write_item(&item).unwrap().is_some());
    assert!(store.write_item(&item).unwrap().is_some());
    assert!(store.write_item(&item).unwrap().is_none());
    assert!(matches!(store.read(&OVERFLOW_ID), Err(Error::NotFound)));
}

#[test]
fn drop_items_are_ingested_into_the_sealed_log() {
    use kerosene_vault::DropStore;

    let dir = scratch("drop-ingest");
    let mut v = new_vault(&dir);
    let data = dir.join("data");
    let store = DropStore::new(&data);
    for n in [3u64, 4, 5] {
        store.write_item(&sealed_event(&v, &[failed(n)])).unwrap();
    }
    // An item that does not open (not ours) is left alone.
    let other = new_vault(&scratch("drop-ingest-other"));
    let foreign = store
        .write_item(&sealed_event(&other, &[failed(99)]))
        .unwrap()
        .unwrap();

    let ingest = v.ingest_drop().unwrap();
    assert_eq!(ingest.failed_unlocks, 12);
    assert_eq!(ingest.skipped, 1);
    assert_eq!(drop_names(&data), vec![foreign.to_string()]);
    drop(v);
    let v = reopen(&dir).unwrap();
    let log: Vec<u64> = v
        .tree()
        .log_entries()
        .into_iter()
        .filter(|(_, e)| e.event == kerosene_crypto::LogEvent::FailedUnlocks)
        .map(|(_, e)| e.detail)
        .collect();
    assert_eq!(log, vec![12], "one run of guessing reads as one entry");
    assert!(v.tree().rule_problems().is_empty());
}

#[test]
fn slot_7_rollback_and_swap_are_refused() {
    use kerosene_crypto::{AuthTarget, DropPublicKey};
    use kerosene_vault::Store;

    let dir = scratch("drop-slot7");
    let data = dir.join("data");
    let v = new_vault(&dir);
    let keys_header = v.header().clone();
    assert_eq!(keys_header.drop_key().unwrap().epoch, 1, "init installs slot 7");
    let keys = keys_header.unlock_with_password(&pw("pw")).unwrap();
    let proof = keys_header
        .public_params()
        .unwrap()
        .derive(&pw("pw"))
        .unwrap()
        .auth_key()
        .unwrap();
    let server_key = keys.server_key().unwrap();
    drop(v);

    let cur = keys_header.clone();
    assert!(cur.drop_key().unwrap() == keys.drop_public_key(1).unwrap());

    let mut store = Store::open(&data, server_key.as_slice()).unwrap();
    let base =
        |h: &kerosene_crypto::VaultHeader| -> [u8; 32] { Sha256::digest(h.to_bytes().as_bytes()).into() };

    // Dropping slot 7 is refused.
    let mut no7 = cur.clone();
    testing::remove_drop_key(&mut no7, &keys).unwrap();
    assert!(matches!(
        store.replace_header(
            no7.to_bytes().as_bytes(),
            &base(&cur),
            AuthTarget::Password,
            proof.as_slice()
        ),
        Err(Error::Refused(_))
    ));
    // Raising the epoch is fine; lowering it again is refused.
    let mut e2 = cur.clone();
    e2.set_drop_key(&keys, 2).unwrap();
    store
        .replace_header(
            e2.to_bytes().as_bytes(),
            &base(&cur),
            AuthTarget::Password,
            proof.as_slice(),
        )
        .unwrap();
    assert!(matches!(
        store.replace_header(
            cur.to_bytes().as_bytes(),
            &base(&e2),
            AuthTarget::Password,
            proof.as_slice()
        ),
        Err(Error::Refused(_))
    ));
    drop(store);

    // A MAC-valid header whose slot 7 is not the derived key is refused on unlock.
    let mut body = keys.drop_public_key(3).unwrap().to_bytes();
    body[..4].copy_from_slice(&2u32.to_be_bytes());
    let swapped_key = DropPublicKey::from_bytes(&body).unwrap();
    let mut swapped = e2.clone();
    testing::put_raw_drop_key(&mut swapped, &keys, &swapped_key).unwrap();
    fs::write(data.join("vault.header"), swapped.to_bytes().as_bytes()).unwrap();
    assert!(matches!(
        reopen(&dir),
        Err(Error::Crypto(kerosene_crypto::Error::HeaderTampered))
    ));
    assert!(matches!(
        swapped.unlock_with_password(&pw("pw")),
        Err(kerosene_crypto::Error::HeaderTampered)
    ));
}

#[test]
fn versions_move_blobs_between_nodes() {
    let dir = scratch("versions");
    let mut v = new_vault(&dir);
    let root = v.tree().files_root();
    let f = write_blob(&v, b"first");
    let first = f.blob;
    let (file, _) = v
        .change(|e| e.add_file(&root, "doc.txt", f, OnConflict::Fail))
        .unwrap();
    let other = write_blob(&v, b"other");
    let other_blob = other.blob;
    v.change(|e| e.add_file(&root, "other.txt", other, OnConflict::Fail))
        .unwrap();

    // Replacing keeps the old blob: it moves to the new version node with
    // its wrapped key and length.
    let first_len = v.store().referenced_blob_len(&first).unwrap().unwrap();
    let first_key = v.tree().get(&file).unwrap().blob.as_ref().unwrap().key.clone();
    let nf = write_blob(&v, b"second");
    let second = nf.blob;
    v.change(|e| e.replace_file_content(&file, nf)).unwrap();
    let vs = v.tree().versions(&file);
    assert_eq!(vs.len(), 1);
    let vb = vs[0].1.blob.as_ref().unwrap();
    assert_eq!(vb.id, first);
    assert_eq!(vb.len, first_len);
    assert_eq!(vb.key.as_bytes(), first_key.as_bytes());
    assert!(
        v.store().blobs().path(&first).exists(),
        "the old blob stays on disk"
    );
    let version = vs[0].0;

    // Taking a blob another live node still holds is refused.
    let nf = write_blob(&v, b"third");
    let mut w = fresh_write(&v, |e| e.replace_file_content(&file, nf));
    let vnode = w
        .upserts
        .iter_mut()
        .find(|n| n.id != file)
        .expect("the new version node");
    vnode.blob = Some((other_blob, testing_wrapped()));
    assert!(
        matches!(v.store().apply(&w), Err(Error::Refused(_))),
        "a version took another file's blob"
    );

    // Restore: blobs swap between the file, the deleted version and a new
    // version, all in one write.
    v.change(|e| e.restore_version(&version).map(drop)).unwrap();
    assert_eq!(v.tree().get(&file).unwrap().blob.as_ref().unwrap().id, first);
    let vs = v.tree().versions(&file);
    assert_eq!(vs.len(), 1);
    assert_eq!(vs[0].1.blob.as_ref().unwrap().id, second);

    // Deleting a version deletes its blob file.
    let only = vs[0].0;
    v.change(|e| e.delete_version(&only)).unwrap();
    assert!(
        !v.store().blobs().path(&second).exists(),
        "a deleted version's blob is removed"
    );
    assert!(verify(&v, true, 2, &mut |_, _| {}).unwrap().is_ok());
    drop(v);
    let v = reopen(&dir).unwrap();
    assert!(v.tree().rule_problems().is_empty());
    // Only the blob of the refused write is left over, and startup removes it.
    assert_eq!(v.store().cleanup().orphan_blobs, 1);
}
