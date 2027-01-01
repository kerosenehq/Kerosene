//! Server API tests for the panic lock (FORMAT.md 13.6): signed panic
//! while locked and unlocked, single-use challenges, domain separation from
//! device unlock, both signature halves required, blocking a device and
//! lifting the block by keep or revoke, and the kind-3 drop item.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use kerosene_crypto::{
    BlobId, DeviceId, DeviceKeyPair, DeviceRole, HybridSignature, LogEvent, PanicAction, Password, VaultKeys,
    lock_reason, testing,
};
use kerosene_server::b64;
use kerosene_server::state::{AppState, Config};
use kerosene_vault::{DROP_DIR, OpenOptions, Vault, os_rng};
use serde_json::{Value, json};
use tower::ServiceExt;

const PW: &str = "panic server test password";

fn scratch(name: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "server-panic-{name}-{}-{}",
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

async fn post_json(app: &axum::Router, path: &str, cookie: Option<&str>, v: &Value) -> (StatusCode, Value) {
    let (st, _, body) = send(
        app,
        "POST",
        path,
        cookie,
        v.to_string().into_bytes(),
        Some("application/json"),
    )
    .await;
    (st, serde_json::from_slice(&body).unwrap_or(Value::Null))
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
    a: DeviceKeyPair,
    b: DeviceKeyPair,
    vault_id: [u8; 16],
}

fn init(name: &str) -> Fixture {
    let dir = scratch(name);
    let opts = OpenOptions {
        seen_dir: None,
        enforce_kdf_floor: false,
        accept_older_state: false,
    };
    let pw = Password::new(PW).unwrap();
    let mut rng = os_rng();
    let a = DeviceKeyPair::generate(&mut rng).unwrap();
    let b = DeviceKeyPair::generate(&mut rng).unwrap();
    let (mut v, _) = Vault::init(&dir, &pw, testing::insecure_params(256, 1, 1).unwrap(), &opts).unwrap();
    v.enroll_device(a.public().clone(), "Phone".into(), DeviceRole::Client, true)
        .unwrap();
    v.enroll_device(b.public().clone(), "Lost laptop".into(), DeviceRole::Client, true)
        .unwrap();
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
    Fixture {
        dir,
        keys,
        auth,
        a,
        b,
        vault_id: header.vault_id(),
    }
}

/// Password unlock, retrying through the back-off.
async fn unlock(app: &axum::Router, f: &Fixture) -> String {
    let deadline = Instant::now() + Duration::from_secs(120);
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
        assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
        assert!(Instant::now() < deadline, "backoff never ended");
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
    cookie
}

async fn panic_challenge(app: &axum::Router, dev: &DeviceKeyPair) -> (StatusCode, Option<[u8; 32]>) {
    let (st, v) = post_json(
        app,
        "/api/panic/challenge",
        None,
        &json!({ "device_id": dev.device_id().to_string() }),
    )
    .await;
    let ch = v["challenge"]
        .as_str()
        .map(|c| b64::decode(c).unwrap().try_into().unwrap());
    (st, ch)
}

fn panic_body(
    dev: &DeviceKeyPair,
    challenge: &[u8; 32],
    action: PanicAction,
    target: Option<&DeviceId>,
    sig: &HybridSignature,
) -> Value {
    let mut v = json!({
        "device_id": dev.device_id().to_string(),
        "challenge": b64::encode(challenge),
        "action": action as u8,
        "signature": b64::encode(&sig.to_bytes()),
    });
    if let Some(t) = target {
        v["target"] = json!(t.to_string());
    }
    v
}

/// Fetches a challenge, signs it properly and sends the panic.
async fn panic(
    app: &axum::Router,
    f: &Fixture,
    dev: &DeviceKeyPair,
    action: PanicAction,
    target: Option<&DeviceId>,
) -> StatusCode {
    let (st, ch) = panic_challenge(app, dev).await;
    if st != StatusCode::OK {
        return st;
    }
    let ch = ch.unwrap();
    let zero = DeviceId::from_bytes([0; 16]);
    let sig = dev
        .sign_panic(&f.vault_id, &ch, action, target.unwrap_or(&zero))
        .unwrap();
    post_json(
        app,
        "/api/panic",
        None,
        &panic_body(dev, &ch, action, target, &sig),
    )
    .await
    .0
}

async fn is_unlocked(app: &axum::Router) -> bool {
    let (_, _, body) = send(app, "GET", "/api/status", None, Vec::new(), None).await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    v["unlocked"].as_bool().unwrap()
}

/// Opens every item in `drop/` (no deletion) and returns the entries with
/// the kind they came in.
fn drop_events(f: &Fixture) -> Vec<(LogEvent, [u8; 16], u64)> {
    let mut raw = Vec::new();
    if let Ok(rd) = std::fs::read_dir(f.dir.join(DROP_DIR)) {
        for e in rd {
            let e = e.unwrap();
            let name = e.file_name().into_string().unwrap();
            if let Ok(id) = BlobId::from_hex(&name) {
                raw.push((id, std::fs::read(e.path()).unwrap()));
            }
        }
    }
    let ingest = kerosene_client::open_drop_items(&f.keys, &raw);
    ingest
        .entries
        .iter()
        .map(|e| (e.event, e.device_id, e.detail))
        .collect()
}

async fn blocked_list(app: &axum::Router, cookie: &str) -> Vec<String> {
    let (st, _, body) = send(app, "GET", "/api/devices/blocked", Some(cookie), Vec::new(), None).await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_slice(&body).unwrap();
    v["blocked"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn panic_while_unlocked_ends_every_session_and_blocks() {
    let f = init("unlocked");
    let (_state, app) = new_app(&f.dir);
    let s1 = unlock(&app, &f).await;
    let s2 = unlock(&app, &f).await;
    assert!(is_unlocked(&app).await);

    let st = panic(&app, &f, &f.a, PanicAction::LockAndBlock, Some(&f.b.device_id())).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!is_unlocked(&app).await);
    for s in [&s1, &s2] {
        let (st, _, _) = send(&app, "GET", "/api/records.bin?since=0", Some(s), Vec::new(), None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        kerosene_vault::read_blocked(&f.dir).unwrap(),
        vec![f.b.device_id()]
    );

    // The blocked device can neither unlock nor panic; the password still unlocks.
    let (st, _) = post_json(
        &app,
        "/api/unlock/device/challenge",
        None,
        &json!({ "device_id": f.b.device_id().to_string() }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(panic_challenge(&app, &f.b).await.0, StatusCode::UNAUTHORIZED);
    let cookie = unlock(&app, &f).await;
    assert_eq!(
        blocked_list(&app, &cookie).await,
        vec![f.b.device_id().to_string()]
    );

    // The drop box says who panicked, the action and the target, then the lock.
    let ev = drop_events(&f);
    assert!(ev.contains(&(LogEvent::Panic, *f.a.device_id().as_bytes(), 2)));
    assert!(ev.contains(&(LogEvent::DeviceBlocked, *f.b.device_id().as_bytes(), 0)));
    assert!(ev.contains(&(LogEvent::Lock, [0; 16], lock_reason::PANIC)));

    // Keep: the block is lifted and the device can ask for a challenge again.
    let (st, v) = post_json(
        &app,
        "/api/devices/unblock",
        Some(&cookie),
        &json!({ "device_id": f.b.device_id().to_string() }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["was_blocked"], true);
    assert!(blocked_list(&app, &cookie).await.is_empty());
    assert_eq!(panic_challenge(&app, &f.b).await.0, StatusCode::OK);
    assert!(drop_events(&f).contains(&(LogEvent::DeviceUnblocked, *f.b.device_id().as_bytes(), 0)));

    let _ = std::fs::remove_dir_all(&f.dir);
}

#[tokio::test]
async fn panic_while_locked_and_bad_requests_are_refused() {
    let f = init("locked");
    let (_state, app) = new_app(&f.dir);
    let zero = DeviceId::from_bytes([0; 16]);

    // Replay: the same signed body works once.
    let (st, ch) = panic_challenge(&app, &f.a).await;
    assert_eq!(st, StatusCode::OK);
    let ch = ch.unwrap();
    let sig =
        f.a.sign_panic(&f.vault_id, &ch, PanicAction::Lock, &zero)
            .unwrap();
    let body = panic_body(&f.a, &ch, PanicAction::Lock, None, &sig);
    assert_eq!(post_json(&app, "/api/panic", None, &body).await.0, StatusCode::OK);
    assert_eq!(
        post_json(&app, "/api/panic", None, &body).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert!(drop_events(&f).contains(&(LogEvent::Panic, *f.a.device_id().as_bytes(), 1)));

    // A challenge issued to another device.
    let (_, ch) = panic_challenge(&app, &f.a).await;
    let ch = ch.unwrap();
    let sig =
        f.b.sign_panic(&f.vault_id, &ch, PanicAction::Lock, &zero)
            .unwrap();
    let body = panic_body(&f.b, &ch, PanicAction::Lock, None, &sig);
    assert_eq!(
        post_json(&app, "/api/panic", None, &body).await.0,
        StatusCode::UNAUTHORIZED
    );

    // A made-up challenge.
    let ch = [7u8; 32];
    let sig =
        f.a.sign_panic(&f.vault_id, &ch, PanicAction::Lock, &zero)
            .unwrap();
    let body = panic_body(&f.a, &ch, PanicAction::Lock, None, &sig);
    assert_eq!(
        post_json(&app, "/api/panic", None, &body).await.0,
        StatusCode::UNAUTHORIZED
    );

    // Cross-protocol: a device-auth signature sent as a panic.
    let (_, ch) = panic_challenge(&app, &f.a).await;
    let ch = ch.unwrap();
    let sig = f.a.sign_unlock_challenge(&f.vault_id, &ch).unwrap();
    let body = panic_body(&f.a, &ch, PanicAction::Lock, None, &sig);
    assert_eq!(
        post_json(&app, "/api/panic", None, &body).await.0,
        StatusCode::UNAUTHORIZED
    );

    // The signed action or target changed after signing.
    let (_, ch) = panic_challenge(&app, &f.a).await;
    let ch = ch.unwrap();
    let sig =
        f.a.sign_panic(&f.vault_id, &ch, PanicAction::Lock, &zero)
            .unwrap();
    let body = panic_body(&f.a, &ch, PanicAction::LockAndBlock, Some(&f.b.device_id()), &sig);
    assert_eq!(
        post_json(&app, "/api/panic", None, &body).await.0,
        StatusCode::UNAUTHORIZED
    );

    // Only one half valid: swap in the other half of a signature over
    // another message.
    for keep_ed in [true, false] {
        let (_, ch) = panic_challenge(&app, &f.a).await;
        let ch = ch.unwrap();
        let good =
            f.a.sign_panic(&f.vault_id, &ch, PanicAction::Lock, &zero)
                .unwrap();
        let other =
            f.a.sign_panic(&f.vault_id, &[1; 32], PanicAction::Lock, &zero)
                .unwrap();
        let mixed = if keep_ed {
            HybridSignature::from_parts(*good.ed25519(), *other.ml_dsa_65())
        } else {
            HybridSignature::from_parts(*other.ed25519(), *good.ml_dsa_65())
        };
        let body = panic_body(&f.a, &ch, PanicAction::Lock, None, &mixed);
        assert_eq!(
            post_json(&app, "/api/panic", None, &body).await.0,
            StatusCode::UNAUTHORIZED
        );
    }

    // Malformed pairings are refused before any signature check.
    let (_, ch) = panic_challenge(&app, &f.a).await;
    let ch = ch.unwrap();
    let sig =
        f.a.sign_panic(&f.vault_id, &ch, PanicAction::Lock, &zero)
            .unwrap();
    for body in [
        panic_body(&f.a, &ch, PanicAction::LockAndBlock, None, &sig),
        panic_body(&f.a, &ch, PanicAction::Lock, Some(&f.b.device_id()), &sig),
        panic_body(&f.a, &ch, PanicAction::LockAndBlock, Some(&f.a.device_id()), &sig),
    ] {
        assert_eq!(
            post_json(&app, "/api/panic", None, &body).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    let mut bad_action = panic_body(&f.a, &ch, PanicAction::Lock, None, &sig);
    bad_action["action"] = json!(3);
    assert_eq!(
        post_json(&app, "/api/panic", None, &bad_action).await.0,
        StatusCode::BAD_REQUEST
    );

    // Only enrolled devices can be blocked.
    let stranger = DeviceId::from_bytes([0x55; 16]);
    assert_eq!(
        panic(&app, &f, &f.a, PanicAction::LockAndBlock, Some(&stranger)).await,
        StatusCode::CONFLICT
    );
    // An unknown device gets no panic challenge.
    let rogue = DeviceKeyPair::generate(&mut os_rng()).unwrap();
    assert_eq!(panic_challenge(&app, &rogue).await.0, StatusCode::UNAUTHORIZED);

    // Cross-protocol the other way: a panic signature sent as a device unlock.
    let (st, v) = post_json(
        &app,
        "/api/unlock/device/challenge",
        None,
        &json!({ "device_id": f.a.device_id().to_string() }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ch: [u8; 32] = b64::decode(v["challenge"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let sig =
        f.a.sign_panic(&f.vault_id, &ch, PanicAction::Lock, &zero)
            .unwrap();
    let (st, _) = post_json(
        &app,
        "/api/unlock/device",
        None,
        &json!({
            "device_id": f.a.device_id().to_string(),
            "challenge": b64::encode(&ch),
            "signature": b64::encode(&sig.to_bytes()),
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert!(!is_unlocked(&app).await);

    // Failed panics show up as failed unlocks.
    let failed: u64 = drop_events(&f)
        .iter()
        .filter(|e| e.0 == LogEvent::FailedUnlocks)
        .map(|e| e.2)
        .sum();
    assert!(failed >= 1, "failed panics are logged");

    let _ = std::fs::remove_dir_all(&f.dir);
}

#[tokio::test]
async fn revoke_clears_block_and_session_lock_logs_panic() {
    let f = init("revoke");
    let (_state, app) = new_app(&f.dir);
    assert_eq!(
        panic(&app, &f, &f.a, PanicAction::LockAndBlock, Some(&f.b.device_id())).await,
        StatusCode::OK
    );
    assert_eq!(kerosene_vault::read_blocked(&f.dir).unwrap().len(), 1);

    // Revoke through a local vault (the roster write clears the block).
    {
        let opts = OpenOptions {
            seen_dir: None,
            enforce_kdf_floor: false,
            accept_older_state: false,
        };
        let pw = Password::new(PW).unwrap();
        let mut v = Vault::open(&f.dir, kerosene_vault::Unlock::Password(&pw), &opts).unwrap();
        assert!(v.revoke_device(&f.b.device_id()).unwrap().0);
    }
    assert!(kerosene_vault::read_blocked(&f.dir).unwrap().is_empty());

    // "Lock everything now" from a live session.
    let (_state, app) = new_app(&f.dir);
    let cookie = unlock(&app, &f).await;
    let (st, _) = post_json(&app, "/api/lock", Some(&cookie), &json!({ "reason": "panic" })).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!is_unlocked(&app).await);
    let ev = drop_events(&f);
    assert!(ev.contains(&(LogEvent::Panic, [0; 16], 0)));
    assert!(ev.contains(&(LogEvent::Lock, [0; 16], lock_reason::PANIC)));

    // An unknown reason is refused; an empty body is a manual lock.
    let cookie = unlock(&app, &f).await;
    let (st, _) = post_json(&app, "/api/lock", Some(&cookie), &json!({ "reason": "later" })).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _, _) = send(&app, "POST", "/api/lock", Some(&cookie), Vec::new(), None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(drop_events(&f).contains(&(LogEvent::Lock, [0; 16], lock_reason::MANUAL)));

    let _ = std::fs::remove_dir_all(&f.dir);
}

/// The first unlock step of a device; returns its session cookie.
async fn device_proof(app: &axum::Router, f: &Fixture, dev: &DeviceKeyPair) -> String {
    let id = dev.device_id().to_string();
    let (st, v) = post_json(
        app,
        "/api/unlock/device/challenge",
        None,
        &json!({ "device_id": id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ch: [u8; 32] = b64::decode(v["challenge"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let sig = dev.sign_unlock_challenge(&f.vault_id, &ch).unwrap();
    let proof = json!({
        "device_id": id,
        "challenge": b64::encode(&ch),
        "signature": b64::encode(&sig.to_bytes()),
    });
    let (st, headers, _) = send(
        app,
        "POST",
        "/api/unlock/device",
        None,
        proof.to_string().into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    cookie_from(&headers).unwrap()
}

/// The second unlock step.
async fn send_key(app: &axum::Router, f: &Fixture, cookie: &str) -> StatusCode {
    let key = f.keys.server_key().unwrap().as_slice().to_vec();
    let octets = Some("application/octet-stream");
    send(app, "POST", "/api/unlock/key", Some(cookie), key, octets)
        .await
        .0
}

/// A device can prove itself just before a panic blocks it or it is revoked:
/// its unlock must not finish.
#[tokio::test]
async fn a_device_blocked_or_revoked_after_its_proof_cannot_open() {
    let f = init("blocked-proof");
    let (state, app) = new_app(&f.dir);
    let cookie = device_proof(&app, &f, &f.b).await;
    kerosene_vault::add_blocked(&f.dir, f.b.device_id()).unwrap();
    assert_eq!(send_key(&app, &f, &cookie).await, StatusCode::UNAUTHORIZED);
    assert!(state.unlocked().is_none());

    let cookie = device_proof(&app, &f, &f.a).await;
    {
        let opts = OpenOptions {
            seen_dir: None,
            enforce_kdf_floor: false,
            accept_older_state: false,
        };
        let pw = Password::new(PW).unwrap();
        let mut v = Vault::open(&f.dir, kerosene_vault::Unlock::Password(&pw), &opts).unwrap();
        assert!(v.revoke_device(&f.a.device_id()).unwrap().0);
    }
    assert_eq!(send_key(&app, &f, &cookie).await, StatusCode::UNAUTHORIZED);
    assert!(state.unlocked().is_none());

    let _ = std::fs::remove_dir_all(&f.dir);
}

/// The body of `PUT /api/devices/roster` that revokes `dev`.
fn revocation(f: &Fixture, dev: &DeviceKeyPair) -> Value {
    let mut header = kerosene_vault::read_header(&f.dir).unwrap();
    let sealed = kerosene_vault::read_roster(&f.dir).unwrap().unwrap();
    let mut roster = f
        .keys
        .open_roster(&sealed, &header.roster_digest().unwrap())
        .unwrap();
    assert!(roster.remove(&dev.device_id()));
    roster.version += 1;
    header.remove_device_slot(&f.keys, &dev.device_id()).unwrap();
    let (sealed, digest) = f.keys.seal_roster(&mut os_rng(), &roster).unwrap();
    header.set_roster_digest(&f.keys, digest).unwrap();
    let auth: Vec<Value> = kerosene_vault::DeviceAuthEntry::from_roster(&roster)
        .into_iter()
        .map(|e| {
            json!({
                "device_id": e.device_id.to_string(),
                "role": e.role as u8,
                "pk_ed": b64::encode(&e.pk_ed),
                "pk_mldsa": b64::encode(&e.pk_mldsa[..]),
            })
        })
        .collect();
    json!({
        "header": b64::encode(header.to_bytes().as_bytes()),
        "roster": b64::encode(sealed.as_bytes()),
        "auth": auth,
        "target": "password",
        "auth_proof": b64::encode(&f.auth),
    })
}

/// The body of a `PUT /api/devices/roster` with a wrong password proof.
fn refused_roster_change() -> Value {
    json!({
        "header": "",
        "roster": "",
        "auth": [],
        "target": "password",
        "auth_proof": b64::encode(&[0; 32]),
    })
}

/// The admin's connection drops while the server writes a revocation: the
/// sessions of the device end all the same.
#[tokio::test]
async fn revocation_ends_sessions_without_the_client() {
    let f = init("revoke-gone");
    let (state, app) = new_app(&f.dir);
    let admin = unlock(&app, &f).await;
    let device = device_proof(&app, &f, &f.b).await;
    assert_eq!(send_key(&app, &f, &device).await, StatusCode::OK);

    let body = revocation(&f, &f.b);

    // Another request holds the store, so the write starts only after the
    // client has gone: dropping the request is what the server does then.
    let unlocked = state.unlocked().unwrap();
    let (held, holding) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let _store = unlocked.store.lock().unwrap();
        held.send(()).unwrap();
        released.recv().unwrap();
    });
    holding.recv().unwrap();
    let request = send(
        &app,
        "PUT",
        "/api/devices/roster",
        Some(&admin),
        body.to_string().into_bytes(),
        Some("application/json"),
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(1), request)
            .await
            .is_err()
    );
    release.send(()).unwrap();
    holder.join().unwrap();

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let revoked = !kerosene_vault::read_header(&f.dir)
            .unwrap()
            .has_device_slot(&f.b.device_id());
        let records = "/api/records.bin?since=0";
        let (st, _, _) = send(&app, "GET", records, Some(&device), Vec::new(), None).await;
        if revoked && st == StatusCode::UNAUTHORIZED {
            break;
        }
        assert!(Instant::now() < deadline, "revoked: {revoked}, session: {st}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let _ = std::fs::remove_dir_all(&f.dir);
}

/// The header without the device is already on disk when a later step of the
/// revocation fails: its sessions end all the same, and no others do.
#[tokio::test]
async fn a_revocation_that_fails_late_still_ends_sessions() {
    let f = init("revoke-late");
    let (_state, app) = new_app(&f.dir);
    let admin = unlock(&app, &f).await;
    let device = device_proof(&app, &f, &f.b).await;
    assert_eq!(send_key(&app, &f, &device).await, StatusCode::OK);
    let enrolled = device_proof(&app, &f, &f.a).await;
    assert_eq!(send_key(&app, &f, &enrolled).await, StatusCode::OK);
    let body = revocation(&f, &f.b).to_string().into_bytes();

    // Lifting the panic block of a revoked device is the last step.
    std::fs::write(f.dir.join("devices.blocked"), b"damaged").unwrap();
    let json = Some("application/json");
    let (st, _, _) = send(&app, "PUT", "/api/devices/roster", Some(&admin), body, json).await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
    let header = kerosene_vault::read_header(&f.dir).unwrap();
    assert!(!header.has_device_slot(&f.b.device_id()));

    let records = "/api/records.bin?since=0";
    let (st, _, _) = send(&app, "GET", records, Some(&device), Vec::new(), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    for kept in [&admin, &enrolled] {
        let (st, _, _) = send(&app, "GET", records, Some(kept), Vec::new(), None).await;
        assert_eq!(st, StatusCode::OK);
    }

    let _ = std::fs::remove_dir_all(&f.dir);
}

/// A failed roster change reads which devices are enrolled and ends the
/// sessions of the others. It holds the store meanwhile: a device enrolled in
/// between would lose its new session.
#[tokio::test]
async fn a_failed_roster_change_holds_the_store_until_sessions_ended() {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let f = init("roster-race");
    let (state, app) = new_app(&f.dir);
    let admin = unlock(&app, &f).await;
    let device = device_proof(&app, &f, &f.a).await;
    assert_eq!(send_key(&app, &f, &device).await, StatusCode::OK);

    // Reading the header waits until something is written to the pipe.
    let path = f.dir.join("vault.header");
    let header = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    let made = std::process::Command::new("mkfifo").arg(&path).status().unwrap();
    assert!(made.success());

    let body = refused_roster_change();
    let request = tokio::spawn({
        let (app, admin) = (app.clone(), admin.clone());
        async move {
            let body = body.to_string().into_bytes();
            let json = Some("application/json");
            send(&app, "PUT", "/api/devices/roster", Some(&admin), body, json)
                .await
                .0
        }
    });
    // Opening the pipe fails until the server has opened it for reading.
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut pipe = loop {
        let mut opts = std::fs::OpenOptions::new();
        match opts.write(true).custom_flags(libc::O_NONBLOCK).open(&path) {
            Ok(p) => break p,
            Err(e) => assert!(Instant::now() < deadline, "the header is not read: {e}"),
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let held = state.unlocked().unwrap().store.try_lock().is_err();
    pipe.write_all(&header).unwrap();
    drop(pipe);
    assert_ne!(request.await.unwrap(), StatusCode::OK);
    assert!(held, "another roster change could come in between");

    let records = "/api/records.bin?since=0";
    for kept in [&admin, &device] {
        let (st, _, _) = send(&app, "GET", records, Some(kept), Vec::new(), None).await;
        assert_eq!(st, StatusCode::OK);
    }

    let _ = std::fs::remove_dir_all(&f.dir);
}

/// When the header cannot be read after a failed change, no device counts as
/// enrolled. Sessions without a device stay.
#[tokio::test]
async fn a_failed_roster_change_with_a_damaged_header_ends_device_sessions() {
    let f = init("roster-damaged");
    let (_state, app) = new_app(&f.dir);
    let admin = unlock(&app, &f).await;
    let device = device_proof(&app, &f, &f.a).await;
    assert_eq!(send_key(&app, &f, &device).await, StatusCode::OK);

    let body = refused_roster_change().to_string().into_bytes();
    std::fs::write(f.dir.join("vault.header"), b"damaged").unwrap();
    let json = Some("application/json");
    let (st, _, _) = send(&app, "PUT", "/api/devices/roster", Some(&admin), body, json).await;
    assert_ne!(st, StatusCode::OK);

    let records = "/api/records.bin?since=0";
    let (st, _, _) = send(&app, "GET", records, Some(&device), Vec::new(), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = send(&app, "GET", records, Some(&admin), Vec::new(), None).await;
    assert_eq!(st, StatusCode::OK);

    let _ = std::fs::remove_dir_all(&f.dir);
}
