//! Integration tests for browser vault setup mode (`POST /api/setup/check` and
//! `POST /api/setup`): binary framing validation, constant-time code check,
//! global 2-second slowdown after 5 failures without rotation, Argon2id floor
//! enforcement, atomic rollback on failed initial write, 404 after setup, and
//! CLI `Vault::open` + `kerosene_vault::verify` compatibility.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use kerosene_crypto::secret::{LockPolicy, set_lock_policy};
use kerosene_crypto::{KdfParams, Password, create_vault, testing};
use kerosene_server::b64;
use kerosene_server::setup::{SETUP_CODE_FILE, generate_code, write_code_file};
use kerosene_server::state::{AppState, Config};
use kerosene_vault::{OpenOptions, Tree, Unlock, Vault, os_rng, verify};
use serde_json::{Value, json};
use tower::ServiceExt;

fn scratch(name: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "server-setup-{name}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn setup_state(dir: &Path) -> (AppState, [u8; 16]) {
    kerosene_server::tls::generate(dir, &["localhost".into(), "127.0.0.1".into()]).unwrap();
    let code = generate_code();
    let raw = *code;
    write_code_file(dir, &code).unwrap();
    let state = AppState::new_with_setup(
        Config {
            data_dir: dir.to_path_buf(),
            allowed_hosts: ["localhost".to_owned()].into(),
            idle_lock: Duration::from_secs(900),
            listen: vec!["127.0.0.1:8443".parse().unwrap()],
            backup_dir: None,
            backup_every: None,
            backup_keep: 7,
            drop_quota: kerosene_vault::DEFAULT_DROP_QUOTA,
        },
        Some(code),
    );
    (state, raw)
}

async fn send(app: &axum::Router, method: &str, uri: &str, body: Vec<u8>) -> (StatusCode, HeaderMap, Bytes) {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "localhost:8443");
    if method != "GET" {
        b = b
            .header("x-kerosene", "1")
            .header("content-type", "application/octet-stream");
    }
    let resp = app
        .clone()
        .oneshot(b.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, bytes)
}

fn frame_setup(code: &[u8; 16], server_key: &[u8; 32], header: &[u8], write: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(56 + header.len() + write.len());
    out.extend_from_slice(code);
    out.extend_from_slice(server_key);
    out.extend_from_slice(&(header.len() as u32).to_be_bytes());
    out.extend_from_slice(header);
    out.extend_from_slice(&(write.len() as u32).to_be_bytes());
    out.extend_from_slice(write);
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn build_valid_setup_artifacts(password: &Password, params: KdfParams) -> (Vec<u8>, [u8; 32], Vec<u8>) {
    let new = create_vault(&mut os_rng(), password, params).unwrap();
    let mut header = new.header;
    let pk = header.public_params().unwrap().derive(password).unwrap();
    header.set_verifiers(&new.keys, &pk, Some(&new.recovery)).unwrap();
    header.set_drop_key(&new.keys, 1).unwrap();
    header.set_vault_sign_key(&new.keys, 1).unwrap();
    let server_key: [u8; 32] = new.keys.server_key().unwrap().as_slice().try_into().unwrap();
    let tree = Tree::empty();
    let mut edit = tree.edit(1_750_000_000_000);
    edit.create_roots().unwrap();
    let prepared = edit.finish(&new.keys, &mut os_rng()).unwrap();
    let w = &prepared.write;
    let write_json = json!({
        "base_seq": w.base_seq,
        "upserts": w.upserts.iter().map(|u| json!({
            "id": hex(u.id.as_bytes()),
            "tag": b64::encode(&u.name_tag),
            "record": b64::encode(&u.record),
        })).collect::<Vec<_>>(),
        "deletes": Vec::<String>::new(),
        "state": b64::encode(&w.state),
    });
    (
        header.to_bytes().as_bytes().to_vec(),
        server_key,
        write_json.to_string().into_bytes(),
    )
}

#[tokio::test]
async fn setup_framing_slowdown_rollback_and_cli_compat() {
    // Allow 256 MiB Argon2id in CI / unprivileged test runners where RLIMIT_MEMLOCK is low.
    set_lock_policy(LockPolicy::BestEffort);

    let dir = scratch("e2e");
    let (state, code) = setup_state(&dir);
    let app = kerosene_server::router(state);

    // 1. /api/status reports setup: true before setup.
    let (st, _, body) = send(&app, "GET", "/api/status", vec![]).await;
    assert_eq!(st, StatusCode::OK);
    let status_v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status_v["setup"], json!(true));
    assert_eq!(status_v["unlocked"], json!(false));
    assert!(status_v["params"].is_null());

    // 2. Bad lengths and trailing bytes are rejected with 400.
    let (st, _, _) = send(&app, "POST", "/api/setup/check", vec![0u8; 15]).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _, _) = send(&app, "POST", "/api/setup/check", vec![0u8; 17]).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let dummy_frame = frame_setup(&code, &[0x11; 32], b"hdr", b"{}");
    let mut with_trailing = dummy_frame.clone();
    with_trailing.push(0x99);
    let (st, _, _) = send(&app, "POST", "/api/setup", with_trailing).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/setup",
        dummy_frame[..dummy_frame.len() - 1].to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 3. Slowdown after 5 failures without rotating the code.
    let mut wrong = code;
    wrong[0] ^= 0x01;
    for _ in 0..5 {
        let (st, _, _) = send(&app, "POST", "/api/setup/check", wrong.to_vec()).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
    // Immediate 6th attempt (even with the valid code) hits 429 + Retry-After.
    let (st, headers, _) = send(&app, "POST", "/api/setup/check", code.to_vec()).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers.get("retry-after").is_some());

    // Wait 2.1s: the SAME original code works (no rotation!).
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let (st, _, _) = send(&app, "POST", "/api/setup/check", code.to_vec()).await;
    assert_eq!(st, StatusCode::OK);

    // 4. Weak Argon2id header (< 256 MiB) is rejected with 400 and leaves no vault files.
    let pw = Password::new("browser setup password 2026").unwrap();
    let (weak_hdr, weak_sk, weak_write) =
        build_valid_setup_artifacts(&pw, testing::insecure_params(256, 1, 1).unwrap());
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/setup",
        frame_setup(&code, &weak_sk, &weak_hdr, &weak_write),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(!dir.join("vault.header").exists());
    assert!(!dir.join("index.db").exists());
    assert!(dir.join(SETUP_CODE_FILE).exists());

    // 5. Real 256 MiB header + failing initial write (duplicate name_tag triggers
    //    SQLite UNIQUE constraint inside Store::apply): must roll back completely
    //    and leave the server cleanly in setup mode.
    let real_kdf = KdfParams::new(256 * 1024, 1, 1).unwrap();
    let (hdr, sk, valid_write) = build_valid_setup_artifacts(&pw, real_kdf);

    let mut bad_write_v: Value = serde_json::from_slice(&valid_write).unwrap();
    let tag0 = bad_write_v["upserts"][0]["tag"].clone();
    bad_write_v["upserts"][1]["tag"] = tag0; // collides with upsert 0's UNIQUE name_tag!
    let bad_write = bad_write_v.to_string().into_bytes();

    let (st, _, _) = send(
        &app,
        "POST",
        "/api/setup",
        frame_setup(&code, &sk, &hdr, &bad_write),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert!(
        !dir.join("vault.header").exists(),
        "vault.header must be rolled back"
    );
    assert!(!dir.join("index.db").exists(), "index.db must be rolled back");
    assert!(!dir.join("blobs").exists(), "blobs/ must be rolled back");
    assert!(dir.join(SETUP_CODE_FILE).exists(), "setup-code must stay intact");
    assert!(dir.join("tls/ca.crt").exists(), "tls/ must stay intact");

    // 6. Now send the valid atomic setup: succeeds, deletes setup-code, leaves server locked.
    let (st, _, body) = send(
        &app,
        "POST",
        "/api/setup",
        frame_setup(&code, &sk, &hdr, &valid_write),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ok_v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(ok_v["ok"], json!(true));
    assert!(ok_v["params"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(!dir.join(SETUP_CODE_FILE).exists(), "setup-code must be deleted");

    // /api/status now reports setup: false, unlocked: false, params present.
    let (st, _, body) = send(&app, "GET", "/api/status", vec![]).await;
    assert_eq!(st, StatusCode::OK);
    let status_v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status_v["setup"], json!(false));
    assert_eq!(status_v["unlocked"], json!(false));
    assert!(status_v["params"].is_string());

    // 7. Single use: all /api/setup routes return 404 once a vault exists.
    let (st, _, _) = send(&app, "POST", "/api/setup/check", code.to_vec()).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/setup",
        frame_setup(&code, &sk, &hdr, &valid_write),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 8. CLI opens the browser-made vault with Tree::load unchanged and `verify` passes.
    let opts = OpenOptions {
        seen_dir: None,
        enforce_kdf_floor: true,
        accept_older_state: false,
    };
    let vault = Vault::open(&dir, Unlock::Password(&pw), &opts).unwrap();
    assert_eq!(vault.tree().seq(), 1);
    let report = verify(&vault, false, 1, &mut |_, _| {}).unwrap();
    assert!(report.is_ok(), "verify failed: {report:?}");

    let _ = std::fs::remove_dir_all(&dir);
}
