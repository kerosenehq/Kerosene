//! Server API tests for post-quantum device unlock (challenge-response
//! Ed25519 + ML-DSA-65), atomic enrollment/revocation, challenge replay
//! rejection, and immediate session termination on revocation (FORMAT.md 13).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use kerosene_crypto::{
    DeviceKeyPair, DeviceRole, DeviceRoster, DeviceRosterEntry, Password, RosterDigest, VaultHeader, testing,
};
use kerosene_server::b64;
use kerosene_server::state::{AppState, Config};
use kerosene_vault::{DeviceAuthEntry, OpenOptions, Vault, os_rng};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

const PW: &str = "pq server test password";

fn scratch(name: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "server-pq-{name}-{}-{}",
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

#[tokio::test]
async fn device_unlock_challenge_replay_and_live_revocation() {
    let dir = scratch("lifecycle");
    let opts = OpenOptions {
        seen_dir: None,
        enforce_kdf_floor: false,
        accept_older_state: false,
    };
    let params = testing::insecure_params(256, 1, 1).unwrap();
    let pw = Password::new(PW).unwrap();
    let mut rng = os_rng();
    let dev = DeviceKeyPair::generate(&mut rng).unwrap();
    let rogue = DeviceKeyPair::generate(&mut rng).unwrap();

    // Create vault and enroll `dev` locally first.
    {
        let (mut v, _) = Vault::init(&dir, &pw, params, &opts).unwrap();
        v.enroll_device(dev.public().clone(), "ThinkPad".into(), DeviceRole::Client, true)
            .unwrap();
    }

    let (state, app) = new_app(&dir);

    // 1. Unenrolled device fails challenge request.
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/unlock/device/challenge",
        None,
        json!({ "device_id": rogue.device_id().to_string() })
            .to_string()
            .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Reset limiter by waiting 1s or testing with a fresh state for clean timing.
    drop(state);
    let (_state, app) = new_app(&dir);

    // 2. Enrolled device gets a challenge while the server is LOCKED.
    let (st, _, body) = send(
        &app,
        "POST",
        "/api/unlock/device/challenge",
        None,
        json!({ "device_id": dev.device_id().to_string() })
            .to_string()
            .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ch_json: Value = serde_json::from_slice(&body).unwrap();
    let challenge: [u8; 32] = b64::decode(ch_json["challenge"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let vault_id_hex = ch_json["vault_id"].as_str().unwrap();
    let mut vault_id = [0u8; 16];
    for (i, o) in vault_id.iter_mut().enumerate() {
        *o = u8::from_str_radix(&vault_id_hex[2 * i..2 * i + 2], 16).unwrap();
    }

    // 3. Sign challenge with hybrid Ed25519 + ML-DSA-65 and unlock the locked server.
    let sig = dev.sign_unlock_challenge(&vault_id, &challenge).unwrap();
    let prove_body = json!({
        "device_id": dev.device_id().to_string(),
        "challenge": b64::encode(&challenge),
        "signature": b64::encode(&sig.to_bytes()),
    })
    .to_string();
    let (st, headers, body) = send(
        &app,
        "POST",
        "/api/unlock/device",
        None,
        prove_body.clone().into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let dev_cookie = cookie_from(&headers).expect("device session cookie");
    let prove_json: Value = serde_json::from_slice(&body).unwrap();
    let header_bytes = b64::decode(prove_json["header"].as_str().unwrap()).unwrap();
    let roster_bytes = b64::decode(prove_json["roster"].as_str().unwrap()).unwrap();

    // 4. Replaying the exact same signed challenge MUST fail (single-use nonce).
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/unlock/device",
        None,
        prove_body.into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 5. Device unwraps master key via PQ slot 4, checks roster digest, sends K_server.
    let header = VaultHeader::parse(&header_bytes).unwrap();
    let dev_keys = header.unlock_with_device(&dev).unwrap();
    let roster = dev_keys
        .open_roster(&roster_bytes, &header.roster_digest().unwrap())
        .unwrap();
    assert_eq!(roster.entries.len(), 1);
    assert_eq!(roster.entries[0].name, "ThinkPad");

    let (st, _, _) = send(
        &app,
        "POST",
        "/api/unlock/key",
        Some(&dev_cookie),
        dev_keys.server_key().unwrap().as_slice().to_vec(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Device session is active and can read records.
    let (st, _, _) = send(
        &app,
        "GET",
        "/api/records.bin?since=0",
        Some(&dev_cookie),
        vec![],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 6. Admin logs in via password on a separate session and revokes `dev`.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let pw_keys = header.public_params().unwrap().derive(&pw).unwrap();
    let (st, headers, _) = send(
        &app,
        "POST",
        "/api/unlock/proof?target=password",
        None,
        pw_keys.auth_key().unwrap().as_slice().to_vec(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let admin_cookie = cookie_from(&headers).unwrap();
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/unlock/key",
        Some(&admin_cookie),
        dev_keys.server_key().unwrap().as_slice().to_vec(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let mut new_header = header.clone();
    new_header
        .remove_device_slot(&dev_keys, &dev.device_id())
        .unwrap();
    let empty_roster = DeviceRoster::new(2).unwrap();
    let (sealed_roster, digest) = dev_keys.seal_roster(&mut rng, &empty_roster).unwrap();
    new_header.set_roster_digest(&dev_keys, digest).unwrap();
    let auth_entries = DeviceAuthEntry::from_roster(&empty_roster);
    assert!(auth_entries.is_empty());

    let (st, _, body) = send(
        &app,
        "PUT",
        "/api/devices/roster",
        Some(&admin_cookie),
        json!({
            "header": b64::encode(new_header.to_bytes().as_bytes()),
            "roster": b64::encode(sealed_roster.as_bytes()),
            "auth": [],
            "target": "password",
            "auth_proof": b64::encode(pw_keys.auth_key().unwrap().as_slice()),
        })
        .to_string()
        .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rev_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(rev_json["revoked"][0], dev.device_id().to_string());

    // 7. Revoked device's active session is IMMEDIATELY terminated (401),
    // while admin's password session stays alive (200)!
    let (st, _, _) = send(
        &app,
        "GET",
        "/api/records.bin?since=0",
        Some(&dev_cookie),
        vec![],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = send(
        &app,
        "GET",
        "/api/records.bin?since=0",
        Some(&admin_cookie),
        vec![],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 8. Revoked device cannot request a new challenge either.
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/unlock/device/challenge",
        None,
        json!({ "device_id": dev.device_id().to_string() })
            .to_string()
            .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn recovery_rotation_race_with_device_enrollment_and_header_guards() {
    let dir = scratch("rotate-race");
    let opts = OpenOptions {
        seen_dir: None,
        enforce_kdf_floor: false,
        accept_older_state: false,
    };
    let params = testing::insecure_params(256, 1, 1).unwrap();
    let pw = Password::new(PW).unwrap();
    let mut rng = os_rng();
    let (v, old_recovery) = Vault::init(&dir, &pw, params, &opts).unwrap();
    let init_header = v.header().clone();
    let keys = init_header.unlock_with_password(&pw).unwrap();
    let pw_keys = init_header.public_params().unwrap().derive(&pw).unwrap();
    let pw_auth = pw_keys.auth_key().unwrap();
    drop(v);

    let (_state, app) = new_app(&dir);

    // Unlock an admin session with password.
    let (st, hdrs, _) = send(
        &app,
        "POST",
        "/api/unlock/proof?target=password",
        None,
        pw_auth.as_slice().to_vec(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = cookie_from(&hdrs).unwrap();
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/unlock/key",
        Some(&cookie),
        keys.server_key().unwrap().as_slice().to_vec(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 1. Client A fetches current header (v0) intending to rotate recovery.
    let (st, _, hdr_v0_bytes) = send(
        &app,
        "POST",
        "/api/header/current",
        Some(&cookie),
        pw_auth.as_slice().to_vec(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let base_v0: [u8; 32] = Sha256::digest(&hdr_v0_bytes).into();
    let mut stale_rotated = VaultHeader::parse(&hdr_v0_bytes).unwrap();
    let _stale_rk = stale_rotated.rotate_recovery(&mut rng, &keys).unwrap();

    // 2. Meanwhile Client B enrolls a PQ device via PUT /api/devices/roster.
    let dev = DeviceKeyPair::generate(&mut rng).unwrap();
    let mut roster = DeviceRoster::new(1).unwrap();
    roster
        .upsert(DeviceRosterEntry {
            public: dev.public().clone(),
            role: DeviceRole::Client,
            can_unlock: true,
            created: 1_700_000_000_000,
            name: "RaceLaptop".into(),
        })
        .unwrap();
    let (sealed_roster, digest) = keys.seal_roster(&mut rng, &roster).unwrap();
    let mut enrolled_header = VaultHeader::parse(&hdr_v0_bytes).unwrap();
    enrolled_header
        .put_device_slot(&mut rng, &keys, dev.public())
        .unwrap();
    enrolled_header.set_roster_digest(&keys, digest).unwrap();
    let auth_entries: Vec<Value> = DeviceAuthEntry::from_roster(&roster)
        .into_iter()
        .map(|e| {
            json!({
                "device_id": e.device_id.to_string(),
                "pk_ed": b64::encode(&e.pk_ed),
                "pk_mldsa": b64::encode(&e.pk_mldsa[..]),
            })
        })
        .collect();
    let (st, _, _) = send(
        &app,
        "PUT",
        "/api/devices/roster",
        Some(&cookie),
        json!({
            "header": b64::encode(enrolled_header.to_bytes().as_bytes()),
            "roster": b64::encode(sealed_roster.as_bytes()),
            "auth": auth_entries,
            "target": "password",
            "auth_proof": b64::encode(pw_auth.as_slice()),
        })
        .to_string()
        .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 3. Client A sends its stale rotation (with base_v0) -> 409 "the vault changed, try again".
    let (st, _, body) = send(
        &app,
        "PUT",
        "/api/header",
        Some(&cookie),
        json!({
            "header": b64::encode(stale_rotated.to_bytes().as_bytes()),
            "base": b64::encode(&base_v0),
            "target": "password",
            "auth": b64::encode(pw_auth.as_slice()),
        })
        .to_string()
        .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let err_v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(err_v["error"], "the vault changed, try again");

    // 4. Even if a client sends the CURRENT base, lowering roster_version or
    // dropping the enrolled device slot is refused (409), and a wrong proof gets 403.
    let (st, _, hdr_v1_bytes) = send(
        &app,
        "POST",
        "/api/header/current",
        Some(&cookie),
        pw_auth.as_slice().to_vec(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let base_v1: [u8; 32] = Sha256::digest(&hdr_v1_bytes).into();

    // Dropped device slot with current base -> 409.
    let mut dropped_dev = VaultHeader::parse(&hdr_v1_bytes).unwrap();
    assert!(dropped_dev.remove_device_slot(&keys, &dev.device_id()).unwrap());
    let (st, _, _) = send(
        &app,
        "PUT",
        "/api/header",
        Some(&cookie),
        json!({
            "header": b64::encode(dropped_dev.to_bytes().as_bytes()),
            "base": b64::encode(&base_v1),
            "target": "password",
            "auth": b64::encode(pw_auth.as_slice()),
        })
        .to_string()
        .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Lowered / missing roster digest (using hdr_v0 with current base) -> 409.
    let (st, _, _) = send(
        &app,
        "PUT",
        "/api/header",
        Some(&cookie),
        json!({
            "header": b64::encode(stale_rotated.to_bytes().as_bytes()),
            "base": b64::encode(&base_v1),
            "target": "password",
            "auth": b64::encode(pw_auth.as_slice()),
        })
        .to_string()
        .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Bump roster to v2 so we can also test numeric lowering (v2 -> v1).
    let mut roster2 = roster.clone();
    roster2.version = 2;
    let (sealed_roster2, digest2) = keys.seal_roster(&mut rng, &roster2).unwrap();
    let mut header_v2 = VaultHeader::parse(&hdr_v1_bytes).unwrap();
    header_v2.set_roster_digest(&keys, digest2).unwrap();
    let (st, _, _) = send(
        &app,
        "PUT",
        "/api/devices/roster",
        Some(&cookie),
        json!({
            "header": b64::encode(header_v2.to_bytes().as_bytes()),
            "roster": b64::encode(sealed_roster2.as_bytes()),
            "auth": auth_entries,
            "target": "password",
            "auth_proof": b64::encode(pw_auth.as_slice()),
        })
        .to_string()
        .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, hdr_v2_bytes) = send(
        &app,
        "POST",
        "/api/header/current",
        Some(&cookie),
        pw_auth.as_slice().to_vec(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let base_v2: [u8; 32] = Sha256::digest(&hdr_v2_bytes).into();

    let mut lowered_ver = VaultHeader::parse(&hdr_v2_bytes).unwrap();
    lowered_ver
        .set_roster_digest(
            &keys,
            RosterDigest {
                version: 1,
                hash: digest2.hash,
            },
        )
        .unwrap();
    let (st, _, _) = send(
        &app,
        "PUT",
        "/api/header",
        Some(&cookie),
        json!({
            "header": b64::encode(lowered_ver.to_bytes().as_bytes()),
            "base": b64::encode(&base_v2),
            "target": "password",
            "auth": b64::encode(pw_auth.as_slice()),
        })
        .to_string()
        .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // 5. Client A retries cleanly on hdr_v2 -> 200 OK.
    let mut fresh_rotated = VaultHeader::parse(&hdr_v2_bytes).unwrap();
    let new_recovery = fresh_rotated.rotate_recovery(&mut rng, &keys).unwrap();
    // Wrong proof first -> 403 Forbidden.
    let (st, _, _) = send(
        &app,
        "PUT",
        "/api/header",
        Some(&cookie),
        json!({
            "header": b64::encode(fresh_rotated.to_bytes().as_bytes()),
            "base": b64::encode(&base_v2),
            "target": "password",
            "auth": b64::encode(&[0x99u8; 32]),
        })
        .to_string()
        .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _, _) = send(
        &app,
        "PUT",
        "/api/header",
        Some(&cookie),
        json!({
            "header": b64::encode(fresh_rotated.to_bytes().as_bytes()),
            "base": b64::encode(&base_v2),
            "target": "password",
            "auth": b64::encode(pw_auth.as_slice()),
        })
        .to_string()
        .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 6. Lock and verify: old recovery fails (401), new recovery succeeds (200),
    // and the device enrolled during the race STILL unlocks via PQ challenge-response!
    let (st, _, _) = send(&app, "POST", "/api/lock", Some(&cookie), vec![], None).await;
    assert_eq!(st, StatusCode::OK);

    let old_rc_auth = old_recovery.auth_key(&init_header.vault_id()).unwrap();
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/unlock/proof?target=recovery",
        None,
        old_rc_auth.as_slice().to_vec(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    tokio::time::sleep(Duration::from_millis(1100)).await;
    let new_rc_auth = new_recovery.auth_key(&init_header.vault_id()).unwrap();
    let (st, _, rc_hdr) = send(
        &app,
        "POST",
        "/api/unlock/proof?target=recovery",
        None,
        new_rc_auth.as_slice().to_vec(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let parsed_rc_hdr = VaultHeader::parse(&rc_hdr).unwrap();
    assert!(parsed_rc_hdr.has_device_slot(&dev.device_id()));
    assert_eq!(parsed_rc_hdr.roster_digest().unwrap().version, 2);

    // PQ device challenge-response unlock still works.
    let (st, _, ch_body) = send(
        &app,
        "POST",
        "/api/unlock/device/challenge",
        None,
        json!({ "device_id": dev.device_id().to_string() })
            .to_string()
            .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ch_json: Value = serde_json::from_slice(&ch_body).unwrap();
    let challenge: [u8; 32] = b64::decode(ch_json["challenge"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let sig = dev
        .sign_unlock_challenge(&init_header.vault_id(), &challenge)
        .unwrap();
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/unlock/device",
        None,
        json!({
            "device_id": dev.device_id().to_string(),
            "challenge": b64::encode(&challenge),
            "signature": b64::encode(&sig.to_bytes()),
        })
        .to_string()
        .into_bytes(),
        Some("application/json"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let _ = std::fs::remove_dir_all(&dir);
}
