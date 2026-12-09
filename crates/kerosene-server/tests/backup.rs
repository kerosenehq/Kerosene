//! Online backup routes and workflow through the server (FORMAT.md section 17):
//! POST /api/backup/snapshot, GET /api/backup/pending, POST /api/backup/sign,
//! GET /api/backup/status, Activity log events, concurrent upload consistency,
//! and refusal of forged or half-valid signatures.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use kerosene_client::{Tree, feed};
use kerosene_crypto::{
    BackupManifest, BlobId, LogEvent, Password, VaultHeader, VaultKeys, hash_blob_list, testing,
};
use kerosene_server::b64;
use kerosene_server::state::{AppState, Config};
use kerosene_vault::{
    BackupVerifyOptions, DEFAULT_KEEP_GENERATIONS, OpenOptions, Unlock, Vault, verify_backup,
};
use serde_json::{Value, json};
use tower::ServiceExt;

const PW: &str = "backup server test password";

fn scratch(name: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "server-backup-{name}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn new_app(data_dir: &Path, backup_dir: Option<PathBuf>) -> (AppState, axum::Router) {
    let state = AppState::new(Config {
        data_dir: data_dir.to_path_buf(),
        allowed_hosts: ["localhost".to_owned()].into(),
        idle_lock: Duration::from_secs(900),
        listen: vec!["127.0.0.1:8443".parse().unwrap()],
        backup_dir,
        backup_every: Some(Duration::from_secs(3600)),
        backup_keep: DEFAULT_KEEP_GENERATIONS,
        drop_quota: kerosene_vault::DEFAULT_DROP_QUOTA,
    });
    let app = kerosene_server::router(state.clone());
    (state, app)
}

async fn send(
    app: &axum::Router,
    method: &str,
    path: &str,
    cookie: Option<&str>,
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

async fn unlock_session(app: &axum::Router, dir: &Path) -> (String, VaultHeader, VaultKeys) {
    let header = kerosene_vault::read_header(dir).unwrap();
    let pw = Password::new(PW).unwrap();
    let pk = header.public_params().unwrap().derive(&pw).unwrap();
    let keys = header.unlock_with_password_keys(&pk).unwrap();
    let (st, hdrs, _) = send(
        app,
        "POST",
        "/api/unlock/proof?target=password",
        None,
        pk.auth_key().unwrap().as_slice().to_vec(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = cookie_from(&hdrs).unwrap();
    let (st, _, _) = send(
        app,
        "POST",
        "/api/unlock/key",
        Some(&cookie),
        keys.server_key().unwrap().as_slice().to_vec(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    (cookie, header, keys)
}

#[tokio::test]
async fn snapshot_pending_sign_verify_and_activity_events() {
    let root = scratch("workflow");
    let vdir = root.join("vault");
    let bdir = root.join("backup");
    let seen = root.join("seen");
    let pw = Password::new(PW).unwrap();
    let opts = OpenOptions {
        seen_dir: Some(seen.clone()),
        enforce_kdf_floor: false,
        accept_older_state: false,
    };
    let (v, _) = Vault::init(&vdir, &pw, testing::insecure_params(64, 1, 1).unwrap(), &opts).unwrap();
    drop(v);

    let (_state, app) = new_app(&vdir, Some(bdir.clone()));
    let (cookie, _header, keys) = unlock_session(&app, &vdir).await;

    // Start an in-progress upload to ensure snapshot is consistent during uploads.
    let up_blob = BlobId::generate(&mut kerosene_vault::os_rng());
    let (st, _, body) = send(
        &app,
        "POST",
        "/api/uploads",
        Some(&cookie),
        json!({ "blob": up_blob.to_string(), "length": kerosene_crypto::blob_file_len(2048, true) })
            .to_string()
            .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CREATED,
        "create upload: {}",
        String::from_utf8_lossy(&body)
    );

    // Take an online snapshot through the API.
    let (st, _, body) = send(&app, "POST", "/api/backup/snapshot", Some(&cookie), vec![], None).await;
    assert_eq!(st, StatusCode::OK, "snapshot: {}", String::from_utf8_lossy(&body));
    let snap_resp: Value = serde_json::from_slice(&body).unwrap();
    let counter = snap_resp["counter"].as_u64().unwrap();
    assert_eq!(snap_resp["signed"].as_bool(), Some(false));

    // Pending lists the unsigned manifest.
    let (st, _, body) = send(&app, "GET", "/api/backup/pending", Some(&cookie), vec![], None).await;
    assert_eq!(st, StatusCode::OK);
    let pend: Value = serde_json::from_slice(&body).unwrap();
    let list = pend["pending"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["counter"].as_u64(), Some(counter));
    let mut manifest =
        BackupManifest::parse(&b64::decode(list[0]["manifest"].as_str().unwrap()).unwrap()).unwrap();

    // Client loads records feed, verifies state + blob list, fills state_digest, signs.
    let (st, _, feed_bytes) = send(
        &app,
        "GET",
        "/api/records.bin?since=0",
        Some(&cookie),
        vec![],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let tree = Tree::load(&keys, feed::decode(&feed_bytes).unwrap(), None).unwrap();
    assert_eq!(tree.seq(), counter);
    let mut blobs = Vec::new();
    for (_, e) in tree.iter() {
        if let Some(b) = &e.blob {
            blobs.push((b.id, b.len));
        }
        for d in &e.derivatives {
            blobs.push((d.blob.id, d.blob.len));
        }
    }
    let (bc, bsha) = hash_blob_list(&blobs).unwrap();
    assert_eq!(bc, manifest.blob_count);
    assert_eq!(bsha, manifest.blobs_sha256);

    manifest.state_digest = *tree.state_digest();
    let kp = keys.vault_sign_keypair(1).unwrap();
    let sig = kp.sign_manifest(&manifest).unwrap();

    // Refuses a signature with only one half valid.
    let mut bad_sig = sig.to_bytes();
    bad_sig[64] ^= 0x40;
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/backup/sign",
        Some(&cookie),
        json!({
            "counter": counter,
            "state_digest": b64::encode(&manifest.state_digest),
            "signature": b64::encode(&bad_sig),
        })
        .to_string()
        .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Valid signature succeeds.
    let (st, _, body) = send(
        &app,
        "POST",
        "/api/backup/sign",
        Some(&cookie),
        json!({
            "counter": counter,
            "state_digest": b64::encode(&manifest.state_digest),
            "signature": b64::encode(&sig.to_bytes()),
        })
        .to_string()
        .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "sign: {}", String::from_utf8_lossy(&body));

    // Pending is now empty; status shows 1 signed generation.
    let (st, _, body) = send(&app, "GET", "/api/backup/pending", Some(&cookie), vec![], None).await;
    assert_eq!(st, StatusCode::OK);
    let pend: Value = serde_json::from_slice(&body).unwrap();
    assert!(pend["pending"].as_array().unwrap().is_empty());

    let (st, _, body) = send(&app, "GET", "/api/backup/status", Some(&cookie), vec![], None).await;
    assert_eq!(st, StatusCode::OK);
    let status: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status["configured"].as_bool(), Some(true));
    assert_eq!(status["generations"][0]["signed"].as_bool(), Some(true));
    assert!(status["last_signed_ms"].as_i64().is_some());

    // Activity drop box recorded BackupTaken and BackupSigned.
    let (st, _, body) = send(&app, "GET", "/api/drop", Some(&cookie), vec![], None).await;
    assert_eq!(st, StatusCode::OK);
    let items = serde_json::from_slice::<Value>(&body).unwrap()["items"]
        .as_array()
        .unwrap()
        .clone();
    let mut events = Vec::new();
    for item in items {
        let id = item["id"].as_str().unwrap();
        let (st, _, raw) = send(
            &app,
            "GET",
            &format!("/api/drop/{id}"),
            Some(&cookie),
            vec![],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let opened = kerosene_crypto::open_drop(&keys, &raw).unwrap();
        for e in kerosene_crypto::decode_log_entries(opened.payload.as_slice()).unwrap() {
            events.push(e.event);
        }
    }
    assert!(events.contains(&LogEvent::BackupTaken), "events: {events:?}");
    assert!(events.contains(&LogEvent::BackupSigned), "events: {events:?}");

    // Deep verification of the backup directory passes cleanly.
    let vr = verify_backup(
        &bdir,
        Unlock::Password(&pw),
        &BackupVerifyOptions {
            deep: true,
            workers: 2,
            seen_dir: Some(&seen),
            enforce_kdf_floor: false,
            allow_older: false,
        },
        &mut |_, _| {},
    )
    .unwrap();
    assert!(vr.is_ok(), "{vr:?}");
    assert_eq!(vr.newest_counter, counter);
}
