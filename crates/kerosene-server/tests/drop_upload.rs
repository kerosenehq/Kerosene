//! Locked background camera-roll uploads through the server (FORMAT.md section 16.5):
//! role-3 uploader auth, 1-hour drop-only token isolation, resumable drop blob
//! uploads, quota enforcement, panic lock-all pause, panic block, revocation,
//! and atomic `adopt_drop_blob` via `POST /api/write`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use kerosene_client::media::{Derivative, MediaInfo, MediaUpdate, NewDerivative};
use kerosene_client::{NewFile, OnConflict, Tree, feed};
use kerosene_crypto::{
    BLOB_HEADER_LEN, BlobEncryptor, BlobId, Ciphertext, DeviceKeyPair, DeviceRole, DropUpload, FileKey,
    MediaKind, PanicAction, Password, VaultHeader, VaultKeys, blob_file_len, check_blob_header, open_drop,
    seal_drop_upload, testing, verify_drop_upload_payload,
};
use kerosene_server::b64;
use kerosene_server::state::{AppState, Config};
use kerosene_vault::{DeviceAuthEntry, OpenOptions, Vault, os_rng};
use serde_json::{Value, json};
use tower::ServiceExt;

const PW: &str = "locked drop upload test password";

fn scratch(name: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "server-drop-{name}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn new_app(dir: &Path, drop_quota: u64) -> (AppState, axum::Router) {
    let state = AppState::new(Config {
        data_dir: dir.to_path_buf(),
        allowed_hosts: ["localhost".to_owned()].into(),
        idle_lock: Duration::from_secs(900),
        listen: vec!["127.0.0.1:8443".parse().unwrap()],
        backup_dir: None,
        backup_every: None,
        backup_keep: kerosene_vault::DEFAULT_KEEP_GENERATIONS,
        drop_quota,
    });
    let app = kerosene_server::router(state.clone());
    (state, app)
}

#[allow(clippy::too_many_arguments)]
async fn send(
    app: &axum::Router,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    drop_token: Option<&str>,
    extra: &[(&str, &str)],
    body: Vec<u8>,
    content_type: Option<&str>,
) -> (StatusCode, HeaderMap, Bytes) {
    let mut b = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "localhost:8443")
        .header("x-kerosene", "1");
    if let Some(c) = cookie {
        b = b.header("cookie", c);
    }
    if let Some(t) = drop_token {
        b = b.header("x-drop-token", t);
    }
    for (k, v) in extra {
        b = b.header(*k, *v);
    }
    if let Some(ct) = content_type {
        b = b.header("content-type", ct);
    }
    let resp = app
        .clone()
        .oneshot(b.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let (parts, body) = resp.into_parts();
    (
        parts.status,
        parts.headers,
        body.collect().await.unwrap().to_bytes(),
    )
}

fn cookie_from(headers: &HeaderMap) -> Option<String> {
    headers
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .map(str::to_owned)
}

fn encrypt_padded_blob(plain: &[u8]) -> (BlobId, FileKey, Vec<u8>) {
    let mut rng = os_rng();
    let id = BlobId::generate(&mut rng);
    let key = FileKey::generate(&mut rng).unwrap();
    let mut out = Ciphertext::new();
    let mut enc = BlobEncryptor::new_padded(&key, &id, plain.len() as u64, &mut out).unwrap();
    enc.update(plain, &mut out).unwrap();
    enc.finish(&mut out).unwrap();
    assert_eq!(out.len() as u64, blob_file_len(plain.len() as u64, true));
    (id, key, out.as_bytes().to_vec())
}

async fn drop_login(app: &axum::Router, uploader: &DeviceKeyPair) -> String {
    let (st, _, b) = send(
        app,
        "POST",
        "/api/drop/challenge",
        None,
        None,
        &[],
        json!({ "device_id": uploader.device_id().to_string() })
            .to_string()
            .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "drop challenge failed: {}",
        String::from_utf8_lossy(&b)
    );
    let v: Value = serde_json::from_slice(&b).unwrap();
    let challenge: [u8; 32] = b64::decode(v["challenge"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let vault_id: [u8; 16] = hex_to_16(v["vault_id"].as_str().unwrap());
    let sig = uploader.sign_drop_auth(&vault_id, &challenge).unwrap();
    let (st, _, b) = send(
        app,
        "POST",
        "/api/drop/session",
        None,
        None,
        &[],
        json!({
            "device_id": uploader.device_id().to_string(),
            "challenge": b64::encode(&challenge),
            "signature": b64::encode(&sig.to_bytes()),
        })
        .to_string()
        .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "drop session failed: {}",
        String::from_utf8_lossy(&b)
    );
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["expires_in"].as_u64(), Some(3600));
    v["token"].as_str().unwrap().to_owned()
}

async fn unlock_password(app: &axum::Router) -> (String, VaultHeader, VaultKeys) {
    let (st, _, b) = send(app, "GET", "/api/status", None, None, &[], vec![], None).await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_slice(&b).unwrap();
    let params =
        kerosene_crypto::PublicParams::from_bytes(&b64::decode(v["params"].as_str().unwrap()).unwrap())
            .unwrap();
    let pk = params.derive(&Password::new(PW).unwrap()).unwrap();
    let (st, hdrs, b) = send(
        app,
        "POST",
        "/api/unlock/proof",
        None,
        None,
        &[],
        pk.auth_key().unwrap().as_slice().to_vec(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = cookie_from(&hdrs).unwrap();
    let header = VaultHeader::parse(&b).unwrap();
    let keys = header.unlock_with_password_keys(&pk).unwrap();
    let (st, _, _) = send(
        app,
        "POST",
        "/api/unlock/key",
        Some(&cookie),
        None,
        &[],
        keys.server_key().unwrap().as_slice().to_vec(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    (cookie, header, keys)
}

fn hex_to_16(s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

#[tokio::test]
async fn locked_drop_upload_isolation_quota_panic_revocation_and_adopt() {
    let dir = scratch("e2e");
    let pw = Password::new(PW).unwrap();
    let opts = OpenOptions {
        seen_dir: None,
        enforce_kdf_floor: false,
        accept_older_state: false,
    };
    let mut v = Vault::init(&dir, &pw, testing::insecure_params(256, 1, 1).unwrap(), &opts)
        .unwrap()
        .0;
    let mut rng = os_rng();
    let client_dev = DeviceKeyPair::generate(&mut rng).unwrap();
    let uploader = DeviceKeyPair::generate(&mut rng).unwrap();
    v.enroll_device(
        client_dev.public().clone(),
        "Phone".into(),
        DeviceRole::Client,
        true,
    )
    .unwrap();
    v.enroll_device(
        uploader.public().clone(),
        "Phone uploader".into(),
        DeviceRole::Uploader,
        false,
    )
    .unwrap();
    let vault_id = v.header().vault_id();
    let drop_pk = v.header().drop_key().unwrap();
    drop(v);

    // Quota large enough for one photo + thumb, small enough to test quota refusal.
    let (_state, app) = new_app(&dir, 4096);

    // 1. Role enforcement while locked:
    //    - Uploader cannot unlock or panic.
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/unlock/device/challenge",
        None,
        None,
        &[],
        json!({ "device_id": uploader.device_id().to_string() })
            .to_string()
            .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/panic/challenge",
        None,
        None,
        &[],
        json!({ "device_id": uploader.device_id().to_string() })
            .to_string()
            .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // Wait past the 1s unlock backoff before testing client role on /api/drop/challenge.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    //    - Client (role 1) cannot open a drop session.
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/drop/challenge",
        None,
        None,
        &[],
        json!({ "device_id": client_dev.device_id().to_string() })
            .to_string()
            .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Wait past 2s backoff from the two deliberate refusal tests above.
    tokio::time::sleep(Duration::from_millis(2100)).await;

    // 2. Authenticate as role-3 uploader while server is LOCKED.
    let token = drop_login(&app, &uploader).await;

    // 3. Uploader token MUST NOT reach any non-drop-upload route!
    for (method, path) in [
        ("GET", "/api/records"),
        ("GET", "/api/records.bin"),
        ("GET", "/api/drop"),
        ("GET", "/api/drop/00000000000000000000000000000001"),
        ("GET", "/api/drop/blobs/00000000000000000000000000000001/head"),
        ("GET", "/api/blobs/00000000000000000000000000000001"),
        ("GET", "/api/devices/roster"),
        ("GET", "/api/backup/status"),
        ("POST", "/api/lock"),
        ("POST", "/api/uploads"),
        ("POST", "/api/write"),
        ("POST", "/api/drop/delete"),
    ] {
        let (st, _, _) = send(&app, method, path, None, Some(&token), &[], vec![], None).await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "drop token must be rejected on {method} {path}"
        );
    }

    // 4. Resumable padded blob upload (photo + thumbnail) while server is LOCKED.
    let photo_plain = b"fake-jpeg-bytes-for-drop-server-test-0123456789";
    let thumb_plain = b"fake-webp-thumb";
    let (photo_blob, photo_key, photo_ct) = encrypt_padded_blob(photo_plain);
    let (thumb_blob, thumb_key, thumb_ct) = encrypt_padded_blob(thumb_plain);

    // Quota check: a huge blob beyond 4096 bytes must fail with 507.
    let huge_len = blob_file_len(100_000, true);
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/drop/uploads",
        None,
        Some(&token),
        &[],
        json!({ "blob": BlobId::generate(&mut rng).to_string(), "length": huge_len })
            .to_string()
            .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::INSUFFICIENT_STORAGE, "quota must be enforced");

    // Upload main photo in 2 resumable PATCH chunks.
    let (st, _, b) = send(
        &app,
        "POST",
        "/api/drop/uploads",
        None,
        Some(&token),
        &[],
        json!({ "blob": photo_blob.to_string(), "length": photo_ct.len() })
            .to_string()
            .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let up_id = serde_json::from_slice::<Value>(&b).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let split = photo_ct.len() / 2;
    let (st, _, b) = send(
        &app,
        "PATCH",
        &format!("/api/drop/uploads/{up_id}"),
        None,
        Some(&token),
        &[("upload-offset", "0")],
        photo_ct[..split].to_vec(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["done"], false);
    // Check GET offset.
    let (st, _, b) = send(
        &app,
        "GET",
        &format!("/api/drop/uploads/{up_id}"),
        None,
        Some(&token),
        &[],
        vec![],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap()["offset"].as_u64(),
        Some(split as u64)
    );
    // Finish second chunk.
    let (st, _, b) = send(
        &app,
        "PATCH",
        &format!("/api/drop/uploads/{up_id}"),
        None,
        Some(&token),
        &[("upload-offset", &split.to_string())],
        photo_ct[split..].to_vec(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["done"], true);

    // Upload thumbnail in one chunk.
    let (st, _, b) = send(
        &app,
        "POST",
        "/api/drop/uploads",
        None,
        Some(&token),
        &[],
        json!({ "blob": thumb_blob.to_string(), "length": thumb_ct.len() })
            .to_string()
            .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let thumb_up_id = serde_json::from_slice::<Value>(&b).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, _, b) = send(
        &app,
        "PATCH",
        &format!("/api/drop/uploads/{thumb_up_id}"),
        None,
        Some(&token),
        &[("upload-offset", "0")],
        thumb_ct.clone(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["done"], true);

    // 5. Submit signed kind-2 drop item while still LOCKED.
    let drop_upload = DropUpload {
        device_id: uploader.device_id(),
        blob: photo_blob,
        file_key: photo_key,
        thumb: Some((thumb_blob, thumb_key, thumb_plain.len() as u64)),
        name: "IMG_DROP.jpg".into(),
        size: photo_plain.len() as u64,
        modified: 1_764_300_500_000,
        media: MediaKind::Photo,
        taken: Some(1_764_300_400_000),
        width: Some(1200),
        height: Some(800),
        duration: None,
        camera: Some("Test Phone".into()),
        position: None,
        thumbhash: Some(vec![1, 2, 3, 4]),
        mime: Some("image/jpeg".into()),
    };
    let item = seal_drop_upload(&mut rng, &vault_id, &drop_pk, &uploader, &drop_upload).unwrap();
    let (st, _, b) = send(
        &app,
        "POST",
        "/api/drop",
        None,
        Some(&token),
        &[],
        item.as_bytes().to_vec(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let item_id = serde_json::from_slice::<Value>(&b).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 6. Panic lock-all (action = 1) MUST kill the active drop token AND pause new uploads until unlock!
    let (st, _, b) = send(
        &app,
        "POST",
        "/api/panic/challenge",
        None,
        None,
        &[],
        json!({ "device_id": client_dev.device_id().to_string() })
            .to_string()
            .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let p_ch: [u8; 32] = b64::decode(
        serde_json::from_slice::<Value>(&b).unwrap()["challenge"]
            .as_str()
            .unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap();
    let zero_dev = kerosene_crypto::DeviceId::from_bytes([0; 16]);
    let p_sig = client_dev
        .sign_panic(&vault_id, &p_ch, PanicAction::Lock, &zero_dev)
        .unwrap();
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/panic",
        None,
        None,
        &[],
        json!({
            "device_id": client_dev.device_id().to_string(),
            "challenge": b64::encode(&p_ch),
            "action": 1,
            "signature": b64::encode(&p_sig.to_bytes()),
        })
        .to_string()
        .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Existing drop token must fail now.
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/drop",
        None,
        Some(&token),
        &[],
        item.as_bytes().to_vec(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "panic lock-all must pause drop uploads"
    );
    // New drop challenge must also be refused while paused.
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/drop/challenge",
        None,
        None,
        &[],
        json!({ "device_id": uploader.device_id().to_string() })
            .to_string()
            .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "new drop challenge refused until unlock"
    );

    // 7. Unlock vault with password: pause lifts, client inspects drop blob head,
    //    verifies signature, wraps file keys, commits write (adopting drop blobs!), and deletes drop item.
    let (cookie, header, keys) = unlock_password(&app).await;
    let roster_resp = send(
        &app,
        "GET",
        "/api/devices/roster",
        Some(&cookie),
        None,
        &[],
        vec![],
        None,
    )
    .await;
    assert_eq!(roster_resp.0, StatusCode::OK);
    let roster_b64 = serde_json::from_slice::<Value>(&roster_resp.2).unwrap()["roster"]
        .as_str()
        .unwrap()
        .to_owned();
    let roster = keys
        .open_roster(
            &b64::decode(&roster_b64).unwrap(),
            &header.roster_digest().unwrap(),
        )
        .unwrap();

    let (st, _, raw_item) = send(
        &app,
        "GET",
        &format!("/api/drop/{item_id}"),
        Some(&cookie),
        None,
        &[],
        vec![],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let opened = open_drop(&keys, &raw_item).unwrap();
    let verified = verify_drop_upload_payload(&vault_id, Some(&roster), opened.payload.as_slice())
        .expect("kind-2 upload verifies against roster");

    // Check drop blob headers and Padmé lengths via /api/drop/blobs/{id}/head.
    for (bid, exact_size) in [
        (verified.blob, verified.size),
        (
            verified.thumb.as_ref().unwrap().0,
            verified.thumb.as_ref().unwrap().2,
        ),
    ] {
        let (st, _, b) = send(
            &app,
            "GET",
            &format!("/api/drop/blobs/{bid}/head"),
            Some(&cookie),
            None,
            &[],
            vec![],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let hv: Value = serde_json::from_slice(&b).unwrap();
        let hdr_bytes: [u8; BLOB_HEADER_LEN] = b64::decode(hv["header"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let len = hv["length"].as_u64().unwrap();
        let padded = check_blob_header(&hdr_bytes, &bid).unwrap();
        assert!(padded, "must be padded");
        assert_eq!(len, blob_file_len(exact_size, true), "exact Padmé length");
    }

    // Load tree, create Photos file node with wrapped file keys, POST /api/write (adopts drop blobs!).
    let (st, _, snap_bin) = send(
        &app,
        "GET",
        "/api/records.bin?since=0",
        Some(&cookie),
        None,
        &[],
        vec![],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let mut tree = Tree::load(&keys, feed::decode(&snap_bin).unwrap(), None).unwrap();
    let wrapped_main = keys.wrap_file_key(&mut rng, &verified.file_key, &verified.blob);
    let (tb, tk, tsize) = verified.thumb.as_ref().unwrap();
    let wrapped_thumb = keys.wrap_file_key(&mut rng, tk, tb);
    let photos_root = tree.photos_root();
    let mut edit = tree.edit(1_764_300_600_000);
    let (node_id, _) = edit
        .add_file(
            &photos_root,
            &verified.name,
            NewFile {
                size: verified.size,
                modified_ms: verified.modified,
                blob: verified.blob,
                key: wrapped_main,
                padded: true,
            },
            OnConflict::Rename,
        )
        .unwrap();
    edit.set_media(
        &node_id,
        &MediaUpdate {
            info: MediaInfo {
                kind: Some(verified.media),
                taken: verified.taken,
                taken_fallback: None,
                width: verified.width,
                height: verified.height,
                duration: verified.duration,
                camera: verified.camera.clone(),
                position: verified.position,
                thumbhash: verified.thumbhash.clone(),
            },
            derivatives: vec![NewDerivative {
                kind: Derivative::Thumb,
                blob: *tb,
                key: wrapped_thumb,
                size: *tsize,
            }],
            done: true,
        },
    )
    .unwrap();
    let prep = edit.finish(&keys, &mut rng).unwrap();
    let (st, _, b) = send(
        &app,
        "POST",
        "/api/write",
        Some(&cookie),
        None,
        &[],
        prep.write.to_json().into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "write with adopt_drop_blob failed: {}",
        String::from_utf8_lossy(&b)
    );
    let seq = serde_json::from_slice::<Value>(&b).unwrap()["seq"]
        .as_u64()
        .unwrap();
    tree.commit(prep, seq).unwrap();

    // Adopted blobs must now be served by GET /api/blobs/{id} and GONE from drop/blobs/!
    let (st, _, got_ct) = send(
        &app,
        "GET",
        &format!("/api/blobs/{photo_blob}"),
        Some(&cookie),
        None,
        &[],
        vec![],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(got_ct.as_ref(), photo_ct.as_slice());
    let (st, _, _) = send(
        &app,
        "GET",
        &format!("/api/drop/blobs/{photo_blob}/head"),
        Some(&cookie),
        None,
        &[],
        vec![],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "adopted blob removed from drop/blobs");

    // 8. Panic-block (action = 2) specifically targeting the uploader stops its active token immediately!
    let token2 = drop_login(&app, &uploader).await;
    let (st, _, b) = send(
        &app,
        "POST",
        "/api/panic/challenge",
        None,
        None,
        &[],
        json!({ "device_id": client_dev.device_id().to_string() })
            .to_string()
            .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let p_ch2: [u8; 32] = b64::decode(
        serde_json::from_slice::<Value>(&b).unwrap()["challenge"]
            .as_str()
            .unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap();
    let p_sig2 = client_dev
        .sign_panic(
            &vault_id,
            &p_ch2,
            PanicAction::LockAndBlock,
            &uploader.device_id(),
        )
        .unwrap();
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/panic",
        None,
        None,
        &[],
        json!({
            "device_id": client_dev.device_id().to_string(),
            "challenge": b64::encode(&p_ch2),
            "action": 2,
            "target": uploader.device_id().to_string(),
            "signature": b64::encode(&p_sig2.to_bytes()),
        })
        .to_string()
        .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Unlock lifts lock-all pause, yet the blocked uploader STILL cannot authenticate!
    let (cookie2, header2, keys2) = unlock_password(&app).await;
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/drop",
        None,
        Some(&token2),
        &[],
        item.as_bytes().to_vec(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/drop/challenge",
        None,
        None,
        &[],
        json!({ "device_id": uploader.device_id().to_string() })
            .to_string()
            .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "blocked uploader must be refused");

    // Unblock, re-login, then revoke via PUT /api/devices/roster and confirm active drop token dies immediately!
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/devices/unblock",
        Some(&cookie2),
        None,
        &[],
        json!({ "device_id": uploader.device_id().to_string() })
            .to_string()
            .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let token3 = drop_login(&app, &uploader).await;

    let mut new_roster = roster.clone();
    assert!(new_roster.remove(&uploader.device_id()));
    new_roster.version += 1;
    let (sealed_r, r_digest) = keys2.seal_roster(&mut rng, &new_roster).unwrap();
    let mut new_hdr = header2.clone();
    new_hdr.set_roster_digest(&keys2, r_digest).unwrap();
    let auth_entries = DeviceAuthEntry::from_roster(&new_roster);
    let pk = header2.public_params().unwrap().derive(&pw).unwrap();
    let (st, _, _) = send(
        &app,
        "PUT",
        "/api/devices/roster",
        Some(&cookie2),
        None,
        &[],
        json!({
            "header": b64::encode(new_hdr.to_bytes().as_bytes()),
            "roster": b64::encode(sealed_r.as_bytes()),
            "auth": auth_entries.iter().map(|e| json!({
                "device_id": e.device_id.to_string(),
                "role": e.role as u8,
                "pk_ed": b64::encode(&e.pk_ed),
                "pk_mldsa": b64::encode(&e.pk_mldsa[..]),
            })).collect::<Vec<_>>(),
            "target": "password",
            "auth_proof": b64::encode(pk.auth_key().unwrap().as_slice()),
        })
        .to_string()
        .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Revoked uploader's active drop token must die immediately!
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/drop",
        None,
        Some(&token3),
        &[],
        item.as_bytes().to_vec(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "revoked uploader token must fail at once"
    );

    let _ = OpenOptions::default();
    let _ = std::fs::remove_dir_all(&dir);
}

/// `kerosene device revoke` can run while the server is locked, and the
/// server is not told: the uploader's token must stop working all the same.
#[tokio::test]
async fn a_revoked_uploader_cannot_use_its_token() {
    let dir = scratch("revoked-token");
    let pw = Password::new(PW).unwrap();
    let opts = OpenOptions {
        seen_dir: None,
        enforce_kdf_floor: false,
        accept_older_state: false,
    };
    let mut v = Vault::init(&dir, &pw, testing::insecure_params(256, 1, 1).unwrap(), &opts)
        .unwrap()
        .0;
    let revoked = DeviceKeyPair::generate(&mut os_rng()).unwrap();
    let kept = DeviceKeyPair::generate(&mut os_rng()).unwrap();
    for (dev, name) in [(&revoked, "Lost phone"), (&kept, "Phone")] {
        v.enroll_device(dev.public().clone(), name.into(), DeviceRole::Uploader, false)
            .unwrap();
    }
    drop(v);

    let (_state, app) = new_app(&dir, 1 << 30);
    let revoked_token = drop_login(&app, &revoked).await;
    let kept_token = drop_login(&app, &kept).await;
    assert_eq!(start_drop_upload(&app, &revoked_token).await, StatusCode::CREATED);

    let mut v = Vault::open(&dir, kerosene_vault::Unlock::Password(&pw), &opts).unwrap();
    assert!(v.revoke_device(&revoked.device_id()).unwrap().0);
    drop(v);
    assert_eq!(
        start_drop_upload(&app, &revoked_token).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(start_drop_upload(&app, &kept_token).await, StatusCode::CREATED);

    let _ = std::fs::remove_dir_all(&dir);
}

/// A failed roster change ends no session of an enrolled uploader. If
/// `devices.auth` cannot be read, no uploader counts as enrolled.
#[tokio::test]
async fn a_failed_roster_change_keeps_enrolled_uploaders() {
    let dir = scratch("roster-failed");
    let pw = Password::new(PW).unwrap();
    let opts = OpenOptions {
        seen_dir: None,
        enforce_kdf_floor: false,
        accept_older_state: false,
    };
    let mut v = Vault::init(&dir, &pw, testing::insecure_params(256, 1, 1).unwrap(), &opts)
        .unwrap()
        .0;
    let uploader = DeviceKeyPair::generate(&mut os_rng()).unwrap();
    v.enroll_device(
        uploader.public().clone(),
        "Phone".into(),
        DeviceRole::Uploader,
        false,
    )
    .unwrap();
    drop(v);

    let (_state, app) = new_app(&dir, 1 << 30);
    let token = drop_login(&app, &uploader).await;
    let (admin, _, _) = unlock_password(&app).await;
    let change = async || {
        let wrong_proof = json!({
            "header": "",
            "roster": "",
            "auth": [],
            "target": "password",
            "auth_proof": b64::encode(&[0; 32]),
        });
        let body = wrong_proof.to_string().into_bytes();
        let json = Some("application/json");
        let path = "/api/devices/roster";
        let (st, _, _) = send(&app, "PUT", path, Some(&admin), None, &[], body, json).await;
        assert_ne!(st, StatusCode::OK);
    };
    change().await;
    assert_eq!(start_drop_upload(&app, &token).await, StatusCode::CREATED);

    let auth = std::fs::read(dir.join("devices.auth")).unwrap();
    std::fs::write(dir.join("devices.auth"), b"damaged").unwrap();
    assert_ne!(start_drop_upload(&app, &token).await, StatusCode::CREATED);
    change().await;
    std::fs::write(dir.join("devices.auth"), auth).unwrap();
    assert_eq!(start_drop_upload(&app, &token).await, StatusCode::UNAUTHORIZED);

    let _ = std::fs::remove_dir_all(&dir);
}

async fn start_drop_upload(app: &axum::Router, token: &str) -> StatusCode {
    let body = json!({
        "blob": BlobId::generate(&mut os_rng()).to_string(),
        "length": blob_file_len(10, true),
    });
    let body = body.to_string().into_bytes();
    let json = Some("application/json");
    send(
        app,
        "POST",
        "/api/drop/uploads",
        None,
        Some(token),
        &[],
        body,
        json,
    )
    .await
    .0
}
