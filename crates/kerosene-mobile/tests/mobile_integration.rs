//! End-to-end integration tests for `kerosene-mobile` against a live
//! `kerosene-server` over TLS 1.3 (X25519MLKEM768) with strict CA pinning.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use kerosene_crypto::secret::{LockPolicy, set_lock_policy};
use kerosene_crypto::{KdfParams, Password};
use kerosene_mobile::{
    AnchorInfo, MobileError, MobileVault, UploadMedia, generate_device_identity, load_paired_server,
    pair_server, parse_pairing_qr, unpair_server,
};
use kerosene_server::{ServeOptions, run, tls};
use kerosene_vault::{OpenOptions, Vault};

fn temp_dir(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    let n: u64 = rand_core::Rng::next_u64(&mut kerosene_client::os_rng());
    p.push(format!("kerosene-mobile-test-{name}-{n:x}"));
    std::fs::create_dir_all(&p).unwrap();
    p
}

struct LiveServer {
    url: String,
    ca_fp: String,
    initial_recovery: String,
    vault_dir: PathBuf,
    _handle: tokio::task::JoinHandle<()>,
}

async fn start_server(password: &str) -> LiveServer {
    set_lock_policy(LockPolicy::BestEffort);
    let dir = temp_dir("srv");
    let pw = Password::new(password).unwrap();
    let params = KdfParams::read(262_144, 1, 1).unwrap();
    let opts = OpenOptions {
        seen_dir: None,
        enforce_kdf_floor: true,
        accept_older_state: false,
    };
    let (vault, rec) = Vault::init(&dir, &pw, params, &opts).unwrap();
    let initial_recovery = rec.phrase().unwrap().words().collect::<Vec<_>>().join(" ");
    drop(vault);

    let fp: String = tls::generate(&dir, &["127.0.0.1".to_owned(), "localhost".to_owned()])
        .unwrap()
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect();

    // Pick a free loopback port.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    let dir_clone = dir.clone();
    let handle = tokio::spawn(async move {
        let opts = ServeOptions {
            data_dir: dir_clone,
            listen: vec![addr],
            idle_lock: Duration::from_secs(600),
            backup_dir: None,
            backup_every: None,
            backup_keep: kerosene_vault::DEFAULT_KEEP_GENERATIONS,
            drop_quota: kerosene_vault::DEFAULT_DROP_QUOTA,
            setup_code: None,
        };
        let _ = run(opts).await;
    });

    // Wait until the loopback port accepts TCP connections.
    for _ in 0..80 {
        if std::net::TcpStream::connect(addr).is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let url = format!("https://127.0.0.1:{port}");

    LiveServer {
        url,
        ca_fp: fp,
        initial_recovery,
        vault_dir: dir,
        _handle: handle,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pairing_bad_fingerprint_refused_and_good_succeeds() {
    let srv = start_server("correct horse battery staple").await;
    let state = temp_dir("pair");
    let state_str = state.to_string_lossy().into_owned();

    // Wrong fingerprint must be rejected.
    let bad_fp = "0".repeat(64);
    let err = tokio::task::spawn_blocking({
        let s = state_str.clone();
        let u = srv.url.clone();
        move || pair_server(s, u, bad_fp, None, Vec::new())
    })
    .await
    .unwrap()
    .unwrap_err();
    assert!(
        matches!(err, MobileError::UntrustedCertificate { .. }),
        "expected UntrustedCertificate, got {err:?}"
    );
    assert!(load_paired_server(state_str.clone()).unwrap().is_none());

    // QR parsing + valid pairing succeeds.
    let qr = format!("{}/setup#fp={}", srv.url, srv.ca_fp);
    let parsed = parse_pairing_qr(qr).unwrap();
    assert_eq!(parsed.server_url, srv.url);
    assert_eq!(parsed.ca_fingerprint, srv.ca_fp);

    let paired = tokio::task::spawn_blocking({
        let s = state_str.clone();
        let u = parsed.server_url.clone();
        let f = parsed.ca_fingerprint.clone();
        move || pair_server(s, u, f, None, Vec::new())
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(paired.ca_fingerprint, srv.ca_fp);

    let loaded = load_paired_server(state_str.clone()).unwrap().unwrap();
    assert_eq!(loaded, paired);

    unpair_server(state_str.clone()).unwrap();
    assert!(load_paired_server(state_str).unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn full_mobile_lifecycle_files_photos_stream_pq_device_and_anchor() {
    let pw = "correct horse battery staple";
    let srv = start_server(pw).await;
    let state = temp_dir("full");
    let state_str = state.to_string_lossy().into_owned();

    // Pair and unlock with password.
    let vault = tokio::task::spawn_blocking({
        let s = state_str.clone();
        let u = srv.url.clone();
        let f = srv.ca_fp.clone();
        let pw = pw.to_owned();
        move || {
            pair_server(s.clone(), u, f, None, Vec::new()).unwrap();
            let v = MobileVault::new(s);
            let status = v.server_status().unwrap();
            assert!(status.e2ee);
            let roots = v.unlock_with_password(pw).unwrap();
            assert!(v.is_unlocked());
            (v, roots)
        }
    })
    .await
    .unwrap();
    let (vault, roots) = vault;

    // Files, folders, streaming uploads, random-access STREAM seeking, Photos + thumbnails, search, trash.
    let anchor = tokio::task::spawn_blocking({
        let v = vault.clone();
        let roots = roots.clone();
        move || {
            let docs = v
                .create_folder(roots.files_root_id.clone(), "Docs".into())
                .unwrap();
            let payload: Vec<u8> = (0..(200 * 1024)).map(|i| ((i * 31) & 0xff) as u8).collect();
            let uploader = v
                .begin_upload(
                    docs.clone(),
                    "big.bin".into(),
                    payload.len() as u64,
                    1_700_000_000_000,
                )
                .unwrap();
            uploader.write_chunk(payload[..70_000].to_vec()).unwrap();
            uploader.write_chunk(payload[70_000..].to_vec()).unwrap();
            let big_id = uploader.finish(None).unwrap();

            // Random-access STREAM read across chunk boundaries (CHUNK_SIZE = 65536).
            let slice = v.read_file_range(big_id.clone(), 60_000, 12_000).unwrap();
            assert_eq!(slice, payload[60_000..72_000]);
            let tail = v.read_file_range(big_id.clone(), 199_000, 10_000).unwrap();
            assert_eq!(tail, payload[199_000..]);

            // RAM-only memfd reader returns exact plaintext and respects max_bytes.
            let fd = v.open_ram_fd(big_id.clone(), 1024 * 1024).unwrap();
            let mut ram_bytes = Vec::new();
            {
                use std::io::Read;
                use std::os::fd::FromRawFd;
                // SAFETY: fd was freshly returned by open_ram_fd.
                let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
                f.read_to_end(&mut ram_bytes).unwrap();
            }
            assert_eq!(ram_bytes, payload);
            assert!(v.open_ram_fd(big_id.clone(), 1024).is_err());

            // Upload a photo with native thumbnail + preview + EXIF metadata into Photos.
            let thumb = vec![0x52, 0x49, 0x46, 0x46, 1, 2, 3, 4];
            let preview = vec![0x52, 0x49, 0x46, 0x46, 9, 8, 7, 6, 5];
            let photo_id = v
                .upload_bytes(
                    roots.photos_root_id.clone(),
                    "IMG_0001.jpg".into(),
                    b"fake-jpeg-bytes".to_vec(),
                    1_700_000_000_000,
                    Some(UploadMedia {
                        media_kind: 1,
                        taken_ms: Some(1_700_000_000_000),
                        width: Some(4000),
                        height: Some(3000),
                        duration_ms: None,
                        camera: Some("Test Phone".into()),
                        lat_e7: Some(410_082_000),
                        lon_e7: Some(289_784_000),
                        thumbhash: Some(vec![1, 2, 3, 4, 5]),
                        thumb_bytes: Some(thumb.clone()),
                        preview_bytes: Some(preview.clone()),
                    }),
                )
                .unwrap();

            let buckets = v.photo_buckets().unwrap();
            assert_eq!(buckets.len(), 1);
            assert_eq!(buckets[0].month, "2023-11");
            assert_eq!(buckets[0].count, 1);

            let items = v.photo_bucket_items("2023-11".into()).unwrap();
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].id, photo_id);
            assert!(items[0].has_thumb);
            assert!(items[0].has_preview);
            assert_eq!(v.read_thumbnail(photo_id.clone(), false).unwrap(), thumb);
            assert_eq!(v.read_thumbnail(photo_id.clone(), true).unwrap(), preview);

            // Albums, favorites and filters (FORMAT.md 15), through the server.
            assert!(v.list_photos(None, "favorites".into()).unwrap().is_empty());
            v.set_favorite(vec![photo_id.clone()], true).unwrap();
            let favs = v.list_photos(None, "favorites".into()).unwrap();
            assert_eq!(favs.len(), 1);
            assert!(favs[0].favorite);
            assert!(v.list_photos(None, "videos".into()).unwrap().is_empty());
            assert!(v.list_photos(None, "nonsense".into()).is_err());
            let album = v.create_album(" Yaz ".into(), vec![photo_id.clone()]).unwrap();
            assert!(
                v.create_album("Yaz".into(), vec![]).is_err(),
                "album names are unique"
            );
            assert!(
                v.album_add(album.clone(), vec![big_id.clone()]).is_err(),
                "only photos in Photos"
            );
            assert_eq!(v.album_add(album.clone(), vec![photo_id.clone()]).unwrap(), 0);
            v.set_album_cover(album.clone(), Some(photo_id.clone())).unwrap();
            v.rename_album(album.clone(), "Summer".into()).unwrap();
            v.refresh().unwrap();
            let albums = v.list_albums().unwrap();
            assert_eq!(albums.len(), 1);
            assert_eq!(albums[0].name, "Summer");
            assert_eq!(albums[0].count, 1);
            assert_eq!(albums[0].cover_id.as_deref(), Some(photo_id.as_str()));
            assert_eq!(albums[0].chosen_cover_id.as_deref(), Some(photo_id.as_str()));
            assert!(albums[0].cover_has_thumb);
            assert_eq!(v.list_photos(Some(album.clone()), "".into()).unwrap().len(), 1);
            assert_eq!(v.album_remove(album.clone(), vec![photo_id.clone()]).unwrap(), 1);
            assert_eq!(v.list_albums().unwrap()[0].chosen_cover_id, None);
            v.delete_album(album).unwrap();
            assert!(v.list_albums().unwrap().is_empty());
            assert_eq!(v.list_photos(None, "all".into()).unwrap().len(), 1, "photos stay");

            // Search + trash + restore + storage summary.
            let hits = v.search("img_0001".into(), 20).unwrap();
            assert_eq!(hits.len(), 1);
            v.trash_nodes(vec![big_id.clone()]).unwrap();
            assert_eq!(v.list_trash().unwrap().len(), 1);
            v.restore_nodes(vec![big_id]).unwrap();
            assert!(v.list_trash().unwrap().is_empty());

            let summary = v.storage_summary().unwrap();
            assert_eq!(summary.file_count, 2);
            assert_eq!(summary.photo_count, 1);

            // Dedup helper.
            assert!(!v.is_hash_backed_up("deadbeef".into()).unwrap());
            v.mark_hash_backed_up("deadbeef".into()).unwrap();
            assert!(v.is_hash_backed_up("DEADBEEF".into()).unwrap());

            v.current_anchor().unwrap()
        }
    })
    .await
    .unwrap();

    // First-contact rollback anchor: a fresh device pinned to a higher counter or
    // mismatched digest must refuse the server on its very first unlock!
    let fresh_state = temp_dir("anchor-rollback");
    let fresh_str = fresh_state.to_string_lossy().into_owned();
    tokio::task::spawn_blocking({
        let s = fresh_str.clone();
        let u = srv.url.clone();
        let f = srv.ca_fp.clone();
        let pw = pw.to_owned();
        let bad_anchor = AnchorInfo {
            vault_id: anchor.vault_id.clone(),
            counter: anchor.counter + 5,
            digest: anchor.digest.clone(),
            roster_version: anchor.roster_version,
            m_cost_kib: anchor.m_cost_kib,
            t_cost: anchor.t_cost,
        };
        move || {
            pair_server(s.clone(), u, f, Some(bad_anchor), Vec::new()).unwrap();
            let v = MobileVault::new(s);
            let err = v.unlock_with_password(pw).unwrap_err();
            assert!(
                matches!(err, MobileError::Rollback { .. }),
                "expected Rollback on anchored higher counter, got {err:?}"
            );
        }
    })
    .await
    .unwrap();

    // Same-counter fork anchor: different digest at same counter must be refused.
    let fork_state = temp_dir("anchor-fork");
    let fork_str = fork_state.to_string_lossy().into_owned();
    tokio::task::spawn_blocking({
        let s = fork_str.clone();
        let u = srv.url.clone();
        let f = srv.ca_fp.clone();
        let pw = pw.to_owned();
        let fork_anchor = AnchorInfo {
            vault_id: anchor.vault_id,
            counter: anchor.counter,
            digest: "ff".repeat(32),
            roster_version: anchor.roster_version,
            m_cost_kib: anchor.m_cost_kib,
            t_cost: anchor.t_cost,
        };
        move || {
            pair_server(s.clone(), u, f, Some(fork_anchor), Vec::new()).unwrap();
            let v = MobileVault::new(s);
            let err = v.unlock_with_password(pw).unwrap_err();
            assert!(
                matches!(err, MobileError::Tampered { .. }),
                "expected Tampered on same-counter digest fork, got {err:?}"
            );
        }
    })
    .await
    .unwrap();

    // PQ device enrollment, device unlock, and revocation.
    tokio::task::spawn_blocking({
        let v = vault.clone();
        let pw = pw.to_owned();
        move || {
            let dev_gen = generate_device_identity().unwrap();
            let list = v
                .enroll_device(
                    pw.clone(),
                    "Test Phone".into(),
                    dev_gen.public_bundle.clone(),
                    true,
                )
                .unwrap();
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].device_id, dev_gen.device_id);
            assert!(list[0].can_unlock);

            // Lock locally and unlock via PQ device seeds (StrongBox path).
            v.lock();
            assert!(!v.is_unlocked());
            let dev_roots = v
                .unlock_with_device_seeds(dev_gen.device_id.clone(), dev_gen.seeds_160.clone())
                .unwrap();
            assert_eq!(dev_roots.files_root_id, roots.files_root_id);
            assert_eq!(v.list_devices().unwrap().len(), 1);

            // Revoke the device; subsequent device unlock must fail.
            let after = v.revoke_device(pw, dev_gen.device_id.clone()).unwrap();
            assert!(after.is_empty());
            v.lock();
            let err = v
                .unlock_with_device_seeds(dev_gen.device_id, dev_gen.seeds_160)
                .unwrap_err();
            assert!(
                matches!(err, MobileError::BadCredentials),
                "expected BadCredentials after revocation, got {err:?}"
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn mobile_recovery_rotation_and_recovery_unlock() {
    let pw = "correct horse battery staple";
    let srv = start_server(pw).await;
    let state = temp_dir("recovery");
    let state_str = state.to_string_lossy().into_owned();

    tokio::task::spawn_blocking({
        let s = state_str.clone();
        let u = srv.url.clone();
        let f = srv.ca_fp.clone();
        let old_phrase = srv.initial_recovery.clone();
        let pw = pw.to_owned();
        move || {
            pair_server(s.clone(), u, f, None, Vec::new()).unwrap();
            let v = MobileVault::new(s);
            let roots = v.unlock_with_password(pw.clone()).unwrap();

            // Wrong password is refused when rotating.
            let err = v.rotate_recovery("wrong password".into()).unwrap_err();
            assert!(
                matches!(err, MobileError::BadCredentials),
                "expected BadCredentials, got {err:?}"
            );

            // Rotate with the real password: returns 24 words.
            let words = v.rotate_recovery(pw).unwrap();
            assert_eq!(words.len(), 24);
            let new_phrase = words.join(" ");
            assert_ne!(new_phrase, old_phrase);

            // Lock, old recovery phrase must be refused, new phrase must unlock.
            v.lock();
            let err = v.unlock_with_recovery(old_phrase).unwrap_err();
            assert!(
                matches!(err, MobileError::BadCredentials),
                "expected BadCredentials for old recovery phrase, got {err:?}"
            );
            std::thread::sleep(Duration::from_millis(1100));
            let rec_roots = v.unlock_with_recovery(new_phrase).unwrap();
            assert_eq!(rec_roots.files_root_id, roots.files_root_id);
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn locked_camera_backup_fifty_photos_and_refusals() {
    use kerosene_crypto::secret::SecretBuf;
    use kerosene_crypto::{
        BlobId, DeviceId, DeviceKeyPair, DropKind, DropUpload, FileKey, MediaKind, VaultHeader,
        drop_reject_reason, seal_drop, seal_drop_upload,
    };
    use kerosene_vault::{DEFAULT_DROP_QUOTA, DropBlobStore, DropStore};

    let pw = "correct horse battery staple";
    let srv = start_server(pw).await;
    let state = temp_dir("drop-locked");
    let state_str = state.to_string_lossy().into_owned();

    // 1. Pair, unlock, enroll an active uploader and a second uploader that we
    //    immediately revoke, lock the server (`POST /api/lock`), and verify
    //    role=3 cannot unlock.
    let (vault, up_active, up_revoked) = tokio::task::spawn_blocking({
        let s = state_str.clone();
        let u = srv.url.clone();
        let f = srv.ca_fp.clone();
        let pw = pw.to_owned();
        move || {
            pair_server(s.clone(), u, f, None, Vec::new()).unwrap();
            let v = MobileVault::new(s);
            assert!(!v.has_pinned_drop_target());
            let _ = v.unlock_with_password(pw.clone()).unwrap();

            let up_active = generate_device_identity().unwrap();
            let list = v
                .enroll_uploader(
                    pw.clone(),
                    "Test Phone uploader".into(),
                    up_active.public_bundle.clone(),
                )
                .unwrap();
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].role, "uploader");
            assert!(!list[0].can_unlock);
            assert!(v.has_pinned_drop_target());

            let up_revoked = generate_device_identity().unwrap();
            let list = v
                .enroll_uploader(
                    pw.clone(),
                    "Old Phone Uploader".into(),
                    up_revoked.public_bundle.clone(),
                )
                .unwrap();
            assert_eq!(list.len(), 2);

            let after = v.revoke_device(pw, up_revoked.device_id.clone()).unwrap();
            assert_eq!(after.len(), 1);
            assert_eq!(after[0].device_id, up_active.device_id);

            // Lock the server itself (wipes K_server & closes SQLCipher).
            v.lock_server().unwrap();
            // Role-3 uploader must NEVER be able to unlock the vault.
            let err = v
                .unlock_with_device_seeds(up_active.device_id.clone(), up_active.seeds_160.clone())
                .unwrap_err();
            assert!(
                matches!(err, MobileError::BadCredentials),
                "uploader must not unlock vault, got {err:?}"
            );
            // Wait out the server's 1s failed-auth backoff before opening the drop session.
            std::thread::sleep(Duration::from_millis(1100));
            (v, up_active, up_revoked)
        }
    })
    .await
    .unwrap();

    // 2. While server is locked, open a drop session and upload 50 photos with EXIF dates,
    //    WebP-like thumbnails, and location stripped on 0..49 and kept on #49.
    #[derive(Clone)]
    struct ExpectedPhoto {
        name: String,
        body: Vec<u8>,
        thumb: Vec<u8>,
        taken_ms: i64,
        include_loc: bool,
    }

    let expected_photos: Vec<ExpectedPhoto> = (0..50usize)
        .map(|i| {
            let name = format!("IMG_{i:04}.jpg");
            let body: Vec<u8> = (0..(1024 + i * 73))
                .map(|b| ((b.wrapping_mul(29).wrapping_add(i * 17)) & 0xff) as u8)
                .collect();
            let thumb = vec![0x52, 0x49, 0x46, 0x46, (i & 0xff) as u8, 1, 2, 3, 4];
            // Spread across Nov & Dec 2023 so multiple photo buckets are exercised.
            let taken_ms = 1_700_000_000_000 + (i as i64) * 86_400_000;
            let include_loc = i == 49;
            ExpectedPhoto {
                name,
                body,
                thumb,
                taken_ms,
                include_loc,
            }
        })
        .collect();

    tokio::task::spawn_blocking({
        let v = vault.clone();
        let up_active = up_active.clone();
        let photos = expected_photos.clone();
        move || {
            assert!(v.is_server_reachable());
            let st = v.server_status().unwrap();
            assert!(!st.unlocked_on_server, "server must be locked during drop upload");

            let drop_sess = v
                .open_drop_session(up_active.device_id.clone(), up_active.seeds_160.clone())
                .unwrap();

            for (i, p) in photos.iter().enumerate() {
                let hash = format!("{i:064x}");
                assert!(!v.is_hash_backed_up(hash.clone()).unwrap());
                let up = drop_sess
                    .begin_drop_upload(p.name.clone(), p.body.len() as u64, p.taken_ms)
                    .unwrap();
                let split = p.body.len() / 2;
                up.write_chunk(p.body[..split].to_vec()).unwrap();
                up.write_chunk(p.body[split..].to_vec()).unwrap();
                let item_id = up
                    .finish(
                        Some(UploadMedia {
                            media_kind: 1,
                            taken_ms: Some(p.taken_ms),
                            width: Some(4000),
                            height: Some(3000),
                            duration_ms: None,
                            camera: Some("Test Phone".into()),
                            lat_e7: Some(410_082_000),
                            lon_e7: Some(289_784_000),
                            thumbhash: Some(vec![1, 2, 3, (i & 0xff) as u8]),
                            thumb_bytes: Some(p.thumb.clone()),
                            preview_bytes: None,
                        }),
                        p.include_loc,
                    )
                    .unwrap();
                assert_eq!(item_id.len(), 32);
                v.mark_hash_backed_up(hash.clone()).unwrap();
                assert!(v.is_hash_backed_up(hash).unwrap());
            }
        }
    })
    .await
    .unwrap();

    // 4. Inject 3 malicious kind-2 items directly into vault_dir/drop/:
    //    (a) server-forged item (unknown device key),
    //    (b) revoked uploader item,
    //    (c) half-valid signature item (Ed25519 half flipped, ML-DSA half intact).
    {
        let hdr_raw = std::fs::read(srv.vault_dir.join("vault.header")).unwrap();
        let hdr = VaultHeader::parse(&hdr_raw).unwrap();
        let vault_id = hdr.vault_id();
        let drop_pk = hdr.drop_key().expect("slot 7 exists");
        let drop_store = DropStore::new(&srv.vault_dir);
        let mut rng = kerosene_client::os_rng();

        let make_dummy = |dev_id: kerosene_crypto::DeviceId, name: &str| -> DropUpload {
            let mut r = kerosene_client::os_rng();
            DropUpload {
                device_id: dev_id,
                blob: BlobId::generate(&mut r),
                file_key: FileKey::generate(&mut r).unwrap(),
                thumb: None,
                name: name.into(),
                size: 100,
                modified: 1_700_000_000_000,
                media: MediaKind::Photo,
                taken: Some(1_700_000_000_000),
                width: Some(100),
                height: Some(100),
                duration: None,
                camera: None,
                position: None,
                thumbhash: None,
                mime: Some("image/jpeg".into()),
            }
        };

        // (a) Forged by an attacker keypair not in the roster.
        let attacker = DeviceKeyPair::generate(&mut rng).unwrap();
        let forged_up = make_dummy(attacker.device_id(), "FORGED.jpg");
        let forged_item = seal_drop_upload(&mut rng, &vault_id, &drop_pk, &attacker, &forged_up).unwrap();
        drop_store.write_item(&forged_item).unwrap();

        // (b) Signed by the revoked uploader.
        let mut rev_buf = SecretBuf::new(160).unwrap();
        rev_buf.extend_from_slice(&up_revoked.seeds_160).unwrap();
        let rev_kp =
            DeviceKeyPair::from_seeds(DeviceId::from_hex(&up_revoked.device_id).unwrap(), rev_buf).unwrap();
        let rev_up = make_dummy(rev_kp.device_id(), "REVOKED.jpg");
        let rev_item = seal_drop_upload(&mut rng, &vault_id, &drop_pk, &rev_kp, &rev_up).unwrap();
        drop_store.write_item(&rev_item).unwrap();

        // (c) Half-valid signature from the active uploader (flip byte 0 of Ed25519 sig).
        let mut act_buf = SecretBuf::new(160).unwrap();
        act_buf.extend_from_slice(&up_active.seeds_160).unwrap();
        let act_kp =
            DeviceKeyPair::from_seeds(DeviceId::from_hex(&up_active.device_id).unwrap(), act_buf).unwrap();
        let half_up = make_dummy(act_kp.device_id(), "HALFSIG.jpg");
        let body = half_up.encode_body().unwrap();
        let mut sig = act_kp
            .sign_drop_upload(&vault_id, body.as_slice())
            .unwrap()
            .to_bytes();
        sig[0] ^= 0x01; // break Ed25519 half, keep ML-DSA-65 half intact
        let mut payload = Vec::with_capacity(body.len() + sig.len());
        payload.extend_from_slice(body.as_slice());
        payload.extend_from_slice(&sig);
        let half_item = seal_drop(&mut rng, &vault_id, &drop_pk, DropKind::FileUpload, &payload).unwrap();
        drop_store.write_item(&half_item).unwrap();
    }

    // 5. Unlock and ingest drop: verify all 50 photos appear with dates, thumbnails,
    //    exact plaintext bytes, GPS stripped on 0..49 and preserved on #49, no
    //    duplicates, and all 3 malicious items refused, logged as event 21, and deleted.
    let vault_dir_check = srv.vault_dir.clone();
    tokio::task::spawn_blocking({
        let v = vault.clone();
        let pw = pw.to_owned();
        let photos = expected_photos.clone();
        move || {
            let _ = v.unlock_with_password(pw).unwrap();
            let _failed = v.ingest_drop().unwrap();

            // Re-running ingest_drop must be a no-op (no duplicates).
            let _ = v.ingest_drop().unwrap();

            let listed = v.list_photos(None, "all".into()).unwrap();
            assert_eq!(
                listed.len(),
                50,
                "expected exactly 50 photos, got {}",
                listed.len()
            );

            // Verify every single uploaded photo's metadata, location policy, thumbnail, and bytes.
            let by_name: std::collections::HashMap<String, _> =
                listed.into_iter().map(|p| (p.name.clone(), p)).collect();
            for p in &photos {
                let item = by_name
                    .get(&p.name)
                    .unwrap_or_else(|| panic!("missing {}", p.name));
                assert_eq!(item.taken_ms, Some(p.taken_ms));
                assert_eq!(item.width, Some(4000));
                assert_eq!(item.height, Some(3000));
                assert_eq!(item.camera.as_deref(), Some("Test Phone"));
                assert!(item.has_thumb);
                if p.include_loc {
                    assert_eq!(item.lat_e7, Some(410_082_000));
                    assert_eq!(item.lon_e7, Some(289_784_000));
                } else {
                    assert_eq!(
                        item.lat_e7, None,
                        "location must be stripped when include_location=false"
                    );
                    assert_eq!(item.lon_e7, None);
                }
                assert_eq!(v.read_thumbnail(item.id.clone(), false).unwrap(), p.thumb);
                let got = v
                    .read_file_range(item.id.clone(), 0, p.body.len() as u32)
                    .unwrap();
                assert_eq!(got, p.body);
            }

            // Activity log must record event 22 (ingested, detail=50) and 3x event 21 (rejected).
            let log = v.activity_log(0).unwrap();
            let ingested: Vec<_> = log.iter().filter(|e| e.event == 22).collect();
            assert_eq!(ingested.len(), 1);
            assert_eq!(ingested[0].detail, 50);

            let rejected: Vec<_> = log.iter().filter(|e| e.event == 21).collect();
            assert_eq!(
                rejected.len(),
                3,
                "expected 3 rejected drop uploads (forged, revoked, half-sig), got {rejected:?}"
            );
            let mut reasons: Vec<u64> = rejected.iter().map(|e| e.detail).collect();
            reasons.sort();
            assert_eq!(
                reasons,
                vec![
                    drop_reject_reason::UNKNOWN_OR_REVOKED,
                    drop_reject_reason::UNKNOWN_OR_REVOKED,
                    drop_reject_reason::BAD_SIGNATURE,
                ]
            );

            // drop/ items and drop/blobs/ must be completely drained.
            assert!(
                DropStore::new(&vault_dir_check).list().unwrap().is_empty(),
                "all drop items (good + rejected) must be deleted after ingest"
            );
            assert_eq!(
                DropBlobStore::new(&vault_dir_check, DEFAULT_DROP_QUOTA)
                    .usage_bytes()
                    .unwrap(),
                0,
                "all drop blobs must be adopted or cleaned up"
            );
        }
    })
    .await
    .unwrap();
}

/// Minimal stored-ZIP verifier (checks local headers, data descriptors,
/// central directory, EOCD, CRC-32, and returns `(name, bytes)` in archive order).
fn parse_stored_zip(data: &[u8]) -> Vec<(String, Vec<u8>)> {
    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }
    let u16le = |i: usize| u16::from_le_bytes([data[i], data[i + 1]]);
    let u32le = |i: usize| u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);

    // Locate End of Central Directory (no comment).
    assert!(data.len() >= 22, "zip too short");
    let eocd = data.len() - 22;
    assert_eq!(u32le(eocd), 0x0605_4b50, "missing EOCD signature");
    let total_entries = u16le(eocd + 10) as usize;
    let cd_size = u32le(eocd + 12) as usize;
    let cd_offset = u32le(eocd + 16) as usize;
    assert_eq!(cd_offset + cd_size, eocd, "central directory bounds");

    let mut pos = cd_offset;
    let mut out = Vec::with_capacity(total_entries);
    for _ in 0..total_entries {
        assert_eq!(u32le(pos), 0x0201_4b50, "missing central header signature");
        let method = u16le(pos + 10);
        assert_eq!(method, 0, "expected stored entry");
        let cd_crc = u32le(pos + 16);
        let cd_size = u32le(pos + 20) as usize;
        let cd_uncomp = u32le(pos + 24) as usize;
        assert_eq!(cd_size, cd_uncomp);
        let name_len = u16le(pos + 28) as usize;
        let extra_len = u16le(pos + 30) as usize;
        let comment_len = u16le(pos + 32) as usize;
        let local_off = u32le(pos + 42) as usize;
        let name = std::str::from_utf8(&data[pos + 46..pos + 46 + name_len])
            .unwrap()
            .to_owned();
        pos += 46 + name_len + extra_len + comment_len;

        // Read local header + data + data descriptor.
        assert_eq!(u32le(local_off), 0x0403_4b50, "missing local signature");
        let flags = u16le(local_off + 6);
        let l_name_len = u16le(local_off + 26) as usize;
        let l_extra_len = u16le(local_off + 28) as usize;
        let l_name = std::str::from_utf8(&data[local_off + 30..local_off + 30 + l_name_len]).unwrap();
        assert_eq!(l_name, name);
        let body_start = local_off + 30 + l_name_len + l_extra_len;
        let body = data[body_start..body_start + cd_size].to_vec();
        let actual_crc = crc32(&body);
        assert_eq!(actual_crc, cd_crc, "CRC-32 mismatch for {name}");
        if flags & (1 << 3) != 0 {
            let desc = body_start + cd_size;
            assert_eq!(u32le(desc), 0x0807_4b50, "missing data descriptor");
            assert_eq!(u32le(desc + 4), cd_crc);
            assert_eq!(u32le(desc + 8) as usize, cd_size);
            assert_eq!(u32le(desc + 12) as usize, cd_size);
        }
        out.push((name, body));
    }
    assert_eq!(pos, eocd);
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn streaming_zip_200_photos_and_album_timeline_order() {
    let pw = "streaming zip test password";
    let srv = start_server(pw).await;
    let state = temp_dir("zip200");
    let state_str = state.to_string_lossy().into_owned();

    tokio::task::spawn_blocking(move || {
        pair_server(state_str.clone(), srv.url, srv.ca_fp, None, Vec::new()).unwrap();
        let vault = std::sync::Arc::new(MobileVault::new(state_str));
        let roots = vault.unlock_with_password(pw.to_owned()).unwrap();

        // Upload 200 distinct photos into Photos with deterministic payloads and timestamps.
        let mut expected: std::collections::HashMap<String, Vec<u8>> = std::collections::HashMap::new();
        let mut ids = Vec::with_capacity(200);
        for i in 0u32..200 {
            let name = format!("IMG_{i:04}.jpg");
            // Vary sizes (including 0-byte edge case at i == 0 and multi-KiB entries).
            let len = if i == 0 {
                0
            } else {
                2000 + ((i as usize) * 37) % 5000
            };
            let mut bytes = Vec::with_capacity(len);
            for j in 0..len {
                bytes.push(((i.wrapping_mul(31) as usize + j.wrapping_mul(17)) & 0xFF) as u8);
            }
            let taken_ms = 1_700_000_000_000i64 + i64::from(i) * 60_000;
            let media = UploadMedia {
                media_kind: 1,
                taken_ms: Some(taken_ms),
                width: Some(1600),
                height: Some(1200),
                duration_ms: None,
                camera: None,
                lat_e7: None,
                lon_e7: None,
                thumbhash: None,
                thumb_bytes: None,
                preview_bytes: None,
            };
            let id = vault
                .upload_bytes(
                    roots.photos_root_id.clone(),
                    name.clone(),
                    bytes.clone(),
                    taken_ms,
                    Some(media),
                )
                .unwrap();
            expected.insert(name, bytes);
            ids.push(id);
        }

        // Empty selection is refused.
        assert!(matches!(
            vault.begin_zip(Vec::new()),
            Err(MobileError::InvalidInput { .. })
        ));

        // Stream all 200 selected photos into one ZIP without buffering everything in Rust.
        let zip = vault.begin_zip(ids.clone()).unwrap();
        assert_eq!(zip.filename(), "Kerosene.zip");
        assert_eq!(zip.entry_count(), 200);
        let mut archive = Vec::new();
        let mut chunk_count = 0usize;
        let mut max_chunk = 0usize;
        loop {
            let chunk = zip.next_chunk().unwrap();
            if chunk.is_empty() {
                break;
            }
            chunk_count += 1;
            max_chunk = max_chunk.max(chunk.len());
            archive.extend_from_slice(&chunk);
        }
        assert_eq!(zip.completed_entries(), 200);
        assert!(
            chunk_count >= 2,
            "200 photos should stream across multiple chunks"
        );
        assert!(
            max_chunk <= 320 * 1024,
            "each streamed chunk must stay bounded, got {max_chunk}"
        );

        let entries = parse_stored_zip(&archive);
        assert_eq!(entries.len(), 200);
        for (name, bytes) in &entries {
            let want = expected
                .get(name)
                .unwrap_or_else(|| panic!("unexpected entry {name}"));
            assert_eq!(bytes, want, "bytes differ for {name}");
        }

        // Create an album with 5 photos (out of order in input) + 1 photo that will be trashed.
        let album_picks = vec![
            ids[5].clone(),
            ids[190].clone(),
            ids[42].clone(),
            ids[100].clone(),
            ids[12].clone(),
            ids[77].clone(),
        ];
        let album_id = vault.create_album("Summer Trip".into(), album_picks).unwrap();
        // Trash ids[77]: the album ZIP must omit trashed photos.
        vault.trash_nodes(vec![ids[77].clone()]).unwrap();

        // So does a selection made before.
        let zip = vault.begin_zip(ids[76..79].to_vec()).unwrap();
        assert_eq!(zip.entry_count(), 2);
        assert!(matches!(
            vault.begin_zip(vec![ids[77].clone()]),
            Err(MobileError::NotFound)
        ));

        let album_zip = vault.begin_album_zip(album_id.clone()).unwrap();
        assert_eq!(album_zip.filename(), "Summer Trip.zip");
        assert_eq!(album_zip.entry_count(), 5);
        let mut album_bytes = Vec::new();
        loop {
            let chunk = album_zip.next_chunk().unwrap();
            if chunk.is_empty() {
                break;
            }
            album_bytes.extend_from_slice(&chunk);
        }
        assert_eq!(album_zip.completed_entries(), 5);
        let album_entries = parse_stored_zip(&album_bytes);
        let album_names: Vec<&str> = album_entries.iter().map(|(n, _)| n.as_str()).collect();
        // Timeline order is newest first: 190 > 100 > 42 > 12 > 5.
        assert_eq!(
            album_names,
            vec![
                "IMG_0190.jpg",
                "IMG_0100.jpg",
                "IMG_0042.jpg",
                "IMG_0012.jpg",
                "IMG_0005.jpg",
            ]
        );
        for (name, bytes) in &album_entries {
            assert_eq!(bytes, expected.get(name).unwrap());
        }

        // Empty album is refused.
        let empty_album = vault.create_album("Empty".into(), Vec::new()).unwrap();
        assert!(matches!(
            vault.begin_album_zip(empty_album),
            Err(MobileError::InvalidInput { .. })
        ));

        // Locking mid-stream aborts with MobileError::Locked.
        let mid_zip = vault.begin_zip(ids[..10].to_vec()).unwrap();
        vault.lock();
        assert!(matches!(mid_zip.next_chunk(), Err(MobileError::Locked)));
    })
    .await
    .unwrap();
}
