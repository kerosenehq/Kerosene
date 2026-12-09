//! Integration test for `kerosene-fuse` over a real Linux `/dev/fuse` mount
//! (when `/dev/fuse` and `fusermount3` are available) plus in-process backend
//! tests that always run even inside restricted sandboxes.

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;

use kerosene_crypto::secret::{LockPolicy, set_lock_policy};
use kerosene_crypto::{KdfParams, Password};
use kerosene_fuse::{LocalBackend, MountOptions, VaultBackend, spawn_mount};
use kerosene_vault::{OpenOptions, Vault};

fn scratch(name: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("kerosene-fuse-{name}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn new_vault(name: &str) -> (PathBuf, Vault) {
    set_lock_policy(LockPolicy::BestEffort);
    let dir = scratch(name);
    let pw = Password::new("fuse test password").unwrap();
    let params = KdfParams::read(262_144, 1, 1).unwrap();
    let opts = OpenOptions {
        seen_dir: None,
        enforce_kdf_floor: true,
        accept_older_state: false,
    };
    let (vault, _) = Vault::init(&dir, &pw, params, &opts).unwrap();
    (dir, vault)
}

#[test]
fn local_backend_read_write_seek_rename_trash() {
    let (_dir, vault) = new_vault("backend");
    let mut b = LocalBackend::new(vault);
    let files_root = b.tree().files_root();
    let photos_root = b.tree().photos_root();

    let docs = b.mkdir(&files_root, "Docs").unwrap();
    let payload: Vec<u8> = (0..(150 * 1024)).map(|i| ((i * 17) & 0xff) as u8).collect();
    let id = b
        .create_file(&docs, "notes.bin", &payload, 1_700_000_000_000)
        .unwrap();

    // Random-access STREAM read crossing the 64 KiB chunk boundary.
    let slice = b.read_range(&id, 60_000, 12_000).unwrap();
    assert_eq!(slice, payload[60_000..72_000]);

    // Replace content atomically with a new size.
    let updated = b"updated content from desktop editor";
    b.replace_file(&id, updated, 1_700_000_001_000).unwrap();
    assert_eq!(b.read_range(&id, 0, 1024).unwrap(), updated);
    // The old content was kept as a version (FORMAT.md 15.4), hidden from
    // the folder.
    let versions = b.tree().versions(&id);
    assert_eq!(versions.len(), 1);
    assert_eq!(versions[0].1.record.size, Some(payload.len() as u64));
    assert_eq!(b.tree().children(&docs).len(), 1);

    // Rename & move.
    b.rename(&id, &files_root, "moved.txt").unwrap();
    assert!(b.tree().find_child(&files_root, "moved.txt") == Some(id));

    // Photos root refuses non-media files.
    let err = b
        .create_file(&photos_root, "not-a-photo.txt", b"hi", 1_700_000_002_000)
        .unwrap_err();
    assert_eq!(err.errno, libc::EACCES);

    // Trash hides the file from live children while keeping it recoverable in Trash.
    b.trash(&id).unwrap();
    assert!(b.tree().find_child(&files_root, "moved.txt").is_none());
    assert_eq!(b.tree().trash().len(), 1);
}

#[test]
fn live_fuse_mount_roundtrip_if_available() {
    let (_vdir, vault) = new_vault("live");
    let mnt = scratch("mnt");
    let backend = LocalBackend::new(vault);
    let opts = MountOptions {
        read_only: false,
        direct_io: true,
        idle_lock: None,
        fs_name: "kerosene-test".to_owned(),
    };
    let (session, _activity) = match spawn_mount(backend, &mnt, opts) {
        Ok(s) => s,
        Err(e) => {
            // Restricted sandboxes/containers without fusermount3 privilege skip live mount.
            eprintln!("skipping live FUSE mount test: {e}");
            return;
        }
    };

    // Root contains Files and Photos.
    let mut top: Vec<String> = fs::read_dir(&mnt)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    top.sort();
    assert_eq!(top, vec!["Files", "Photos"]);

    // Create folder, write multi-chunk file, seek & verify, edit, rename, delete.
    let work = mnt.join("Files").join("Work");
    fs::create_dir(&work).unwrap();
    let payload: Vec<u8> = (0..(180 * 1024)).map(|i| ((i * 29) & 0xff) as u8).collect();
    let fpath = work.join("report.bin");
    fs::write(&fpath, &payload).unwrap();

    let mut f = fs::File::open(&fpath).unwrap();
    f.seek(SeekFrom::Start(65_000)).unwrap();
    let mut part = vec![0u8; 4096];
    f.read_exact(&mut part).unwrap();
    assert_eq!(part, payload[65_000..69_096]);
    drop(f);

    let renamed = mnt.join("Files").join("final.bin");
    fs::rename(&fpath, &renamed).unwrap();
    assert_eq!(fs::read(&renamed).unwrap(), payload);

    fs::remove_file(&renamed).unwrap();
    assert!(!renamed.exists());
    fs::remove_dir(&work).unwrap();
    assert!(!work.exists());

    // Dropping session cleanly unmounts.
    drop(session);
}
