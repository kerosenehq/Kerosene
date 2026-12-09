//! Drop box and device log through the server (FORMAT.md section 16): the
//! locked server coalesces failed unlock attempts into few sealed items, and
//! the next unlock reads them back.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use kerosene_crypto::{BlobId, LogEvent, Password, VaultKeys, testing};
use kerosene_server::state::{AppState, Config};
use kerosene_vault::{DROP_DIR, DropIngest, OpenOptions, Vault};
use serde_json::{Value, json};
use tower::ServiceExt;

const PW: &str = "drop box server test password";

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

fn new_app(dir: &Path) -> (AppState, axum::Router) {
    let state = AppState::new(Config {
        data_dir: dir.to_path_buf(),
        allowed_hosts: ["localhost".to_owned()].into(),
        idle_lock: Duration::from_secs(900),
        listen: vec!["127.0.0.1:8443".parse().unwrap()],
        backup_dir: None,
        backup_every: None,
        backup_keep: kerosene_vault::DEFAULT_KEEP_GENERATIONS,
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

struct Fixture {
    dir: PathBuf,
    keys: VaultKeys,
    auth: Vec<u8>,
}

fn init(name: &str) -> Fixture {
    let dir = scratch(name);
    let opts = OpenOptions {
        seen_dir: None,
        enforce_kdf_floor: false,
        accept_older_state: false,
    };
    let pw = Password::new(PW).unwrap();
    let (v, _) = Vault::init(&dir, &pw, testing::insecure_params(256, 1, 1).unwrap(), &opts).unwrap();
    let header = v.header().clone();
    drop(v);
    let keys = header.unlock_with_password(&pw).unwrap();
    let auth = header
        .public_params()
        .unwrap()
        .derive(&pw)
        .unwrap()
        .auth_key()
        .unwrap()
        .as_slice()
        .to_vec();
    Fixture { dir, keys, auth }
}

fn drop_files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let Ok(rd) = std::fs::read_dir(dir.join(DROP_DIR)) else {
        return Vec::new();
    };
    rd.map(|e| {
        let e = e.unwrap();
        (
            e.file_name().into_string().unwrap(),
            std::fs::read(e.path()).unwrap(),
        )
    })
    .collect()
}

/// Proves and sends `K_server`, retrying while the server's backoff after
/// wrong attempts says to wait. Returns the session cookie and how many
/// attempts the backoff refused (each one counts as a failed attempt too).
async fn unlock(app: &axum::Router, f: &Fixture) -> (String, u64) {
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut refused = 0;
    let cookie = loop {
        let (st, hdrs, _) = send(
            app,
            "POST",
            "/api/unlock/proof?target=password",
            None,
            f.auth.clone(),
            Some("application/octet-stream"),
        )
        .await;
        if st == StatusCode::OK {
            break cookie_from(&hdrs).unwrap();
        }
        assert_eq!(
            st,
            StatusCode::TOO_MANY_REQUESTS,
            "only the backoff may refuse the right password"
        );
        assert!(Instant::now() < deadline, "backoff never ended");
        refused += 1;
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    let (st, _, _) = send(
        app,
        "POST",
        "/api/unlock/key",
        Some(&cookie),
        f.keys.server_key().unwrap().as_slice().to_vec(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    (cookie, refused)
}

/// What a client does after unlocking: fetch, open, delete.
async fn ingest(app: &axum::Router, cookie: &str, keys: &VaultKeys) -> DropIngest {
    let (st, _, body) = send(app, "GET", "/api/drop", Some(cookie), Vec::new(), None).await;
    assert_eq!(st, StatusCode::OK);
    let listed: Value = serde_json::from_slice(&body).unwrap();
    let mut raw = Vec::new();
    for item in listed["items"].as_array().unwrap() {
        let id = item["id"].as_str().unwrap();
        let (st, _, bytes) = send(
            app,
            "GET",
            &format!("/api/drop/{id}"),
            Some(cookie),
            Vec::new(),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(bytes.len() as u64, item["size"].as_u64().unwrap());
        raw.push((BlobId::from_hex(id).unwrap(), bytes.to_vec()));
    }
    let ingest = kerosene_client::open_drop_items(keys, &raw);
    let ids: Vec<String> = ingest.delete_ids.iter().map(ToString::to_string).collect();
    let (st, _, body) = send(
        app,
        "POST",
        "/api/drop/delete",
        Some(cookie),
        json!({ "ids": ids }).to_string().into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["deleted"].as_u64().unwrap() as usize, ids.len());
    ingest
}

fn events(i: &DropIngest) -> Vec<LogEvent> {
    i.entries.iter().map(|e| e.event).collect()
}

#[tokio::test]
async fn a_thousand_wrong_passwords_leave_few_files_and_an_exact_count() {
    let f = init("thousand");
    let (_state, app) = new_app(&f.dir);
    let wrong = [0x5au8; 32].to_vec();
    for _ in 0..1000 {
        let (st, _, _) = send(
            &app,
            "POST",
            "/api/unlock/proof?target=password",
            None,
            wrong.clone(),
            Some("application/octet-stream"),
        )
        .await;
        assert!(
            st == StatusCode::UNAUTHORIZED || st == StatusCode::TOO_MANY_REQUESTS,
            "{st}"
        );
    }
    // Coalesced: the first failure is written at once, the rest wait in RAM
    // (flushed at most once a minute).
    let files = drop_files(&f.dir);
    assert!((1..=2).contains(&files.len()), "{} drop files", files.len());
    for (name, bytes) in &files {
        assert_eq!(name.len(), 32);
        assert!(!bytes.windows(PW.len()).any(|w| w == PW.as_bytes()));
        assert!(!bytes.windows(wrong.len()).any(|w| w == &wrong[..]));
    }

    let (cookie, retries) = unlock(&app, &f).await;
    let files = drop_files(&f.dir);
    assert!(files.len() <= 2, "{} drop files after unlock", files.len());
    let got = ingest(&app, &cookie, &f.keys).await;
    assert_eq!(
        got.failed_unlocks,
        1000 + retries,
        "{retries} refused retries of the right password"
    );
    assert_eq!(got.skipped, 0);
    let ev = events(&got);
    assert_eq!(ev.last(), Some(&LogEvent::UnlockPassword), "{ev:?}");
    assert!(drop_files(&f.dir).is_empty(), "ingested items are deleted");

    // Locking records the reason; the next unlock picks it up.
    let (st, _, _) = send(&app, "POST", "/api/lock", Some(&cookie), Vec::new(), None).await;
    assert_eq!(st, StatusCode::OK);
    let (cookie, _) = unlock(&app, &f).await;
    let got = ingest(&app, &cookie, &f.keys).await;
    let lock = got.entries.iter().find(|e| e.event == LogEvent::Lock).unwrap();
    assert_eq!(lock.detail, kerosene_crypto::lock_reason::MANUAL);
    assert_eq!(got.failed_unlocks, 0);
}
