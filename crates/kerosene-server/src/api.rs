//! JSON API under `/api`, end to end encrypted (FORMAT.md 11).
//!
//! The server never sees a name, a size, a time or a byte of plaintext.
//! It hands out public parameters, checks the unlock proof, opens its index
//! with `K_server`, stores sealed records and raw ciphertext, and serves
//! them back. Binary fields are base64; IDs are 32 hex characters. Errors
//! are fixed strings.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::http::request::Parts;
use axum::http::{Response, StatusCode};
use axum::response::IntoResponse;
use futures_util::StreamExt;
use kerosene_crypto::secret::SecretBuf;
use kerosene_crypto::{
    AuthTarget, BlobId, DeviceId, DeviceRole, HybridSignature, NodeId, PanicAction, WrappedFileKey,
};
use kerosene_vault::DeviceAuthEntry;
use kerosene_vault::store::{NodeRow, NodeWrite, Store, Write};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::b64;
use crate::setup::{SetupCodeError, parse_setup_body};
use crate::state::{AppState, LiveUpload, SetupSubmitError, UnlockError, Unlocked};

pub const COOKIE: &str = "kerosene_session";

/// Upload checkpoints (fsync + index update) at most this far apart.
const CHECKPOINT_BYTES: u64 = 256 * 1024 * 1024;
const CHECKPOINT_EVERY: std::time::Duration = std::time::Duration::from_secs(3);

// ---------------------------------------------------------------------------
// Errors

/// An API error: status and a fixed message.
pub struct ApiError(pub StatusCode, pub &'static str);

impl IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<kerosene_vault::Error> for ApiError {
    fn from(e: kerosene_vault::Error) -> Self {
        use kerosene_vault::Error as E;
        match e {
            E::NotFound => ApiError(StatusCode::NOT_FOUND, "not found"),
            E::Busy => ApiError(StatusCode::CONFLICT, "busy, try again"),
            E::Refused(why) => ApiError(StatusCode::CONFLICT, why),
            E::Conflict(_) => ApiError(StatusCode::CONFLICT, "the vault changed; reload and try again"),
            E::Db(rusqlite::Error::SqliteFailure(f, _))
                if f.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                ApiError(StatusCode::CONFLICT, "an item with this name already exists")
            }
            E::VaultMismatch => ApiError(StatusCode::BAD_REQUEST, "header of another vault"),
            E::Crypto(kerosene_crypto::Error::BadCredentials) => {
                ApiError(StatusCode::UNAUTHORIZED, "wrong password or recovery key")
            }
            E::Crypto(_) => ApiError(StatusCode::BAD_REQUEST, "malformed data"),
            E::QuotaExceeded => ApiError(StatusCode::INSUFFICIENT_STORAGE, "drop-box quota exceeded"),
            E::Corrupt(why) => ApiError(StatusCode::INTERNAL_SERVER_ERROR, why),
            other => {
                eprintln!("server internal error: {other}");
                ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
            }
        }
    }
}

pub(crate) type ApiResult<T> = Result<T, ApiError>;

fn bad(what: &'static str) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, what)
}

/// Runs store work on the blocking pool with the store mutex held.
pub(crate) async fn with_store<T: Send + 'static>(
    u: &Arc<Unlocked>,
    f: impl FnOnce(&Store) -> kerosene_vault::Result<T> + Send + 'static,
) -> ApiResult<T> {
    let u = Arc::clone(u);
    tokio::task::spawn_blocking(move || {
        let store = u.store.lock().unwrap_or_else(|e| e.into_inner());
        f(&store)
    })
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))?
    .map_err(ApiError::from)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_hex16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn blob_id(s: &str) -> ApiResult<BlobId> {
    parse_hex16(s).map(BlobId::from_bytes).ok_or(bad("bad blob ID"))
}

fn node_id(s: &str) -> ApiResult<NodeId> {
    parse_hex16(s).map(NodeId::from_bytes).ok_or(bad("bad node ID"))
}

fn unb64(s: &str) -> ApiResult<Vec<u8>> {
    b64::decode(s).ok_or(bad("bad base64"))
}

// ---------------------------------------------------------------------------
// Authentication

pub fn session_cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| {
            v.split(';')
                .map(str::trim)
                .find_map(|kv| kv.strip_prefix(COOKIE).and_then(|r| r.strip_prefix('=')))
        })
}

/// A request with a full session on an unlocked vault.
pub struct Authed(pub Arc<Unlocked>);

impl FromRequestParts<AppState> for Authed {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let locked = ApiError(StatusCode::UNAUTHORIZED, "locked");
        let token = session_cookie(&parts.headers).ok_or(ApiError(StatusCode::UNAUTHORIZED, "locked"))?;
        if !state.has_session(token) {
            return Err(locked);
        }
        let unlocked = state.unlocked().ok_or(locked)?;
        state.touch();
        Ok(Authed(unlocked))
    }
}

fn drop_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(v) = headers.get("x-drop-token").and_then(|v| v.to_str().ok()) {
        let t = v.trim();
        if !t.is_empty() {
            return Some(t);
        }
    }
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

/// A request authenticated with a 1-hour locked drop-upload token (`role = 3`
/// uploader, FORMAT.md 16.5). Accepted ONLY by `/api/drop/uploads*` and
/// `POST /api/drop`. Never unlocks or reads vault data.
pub struct DropAuthed(pub DeviceId);

impl FromRequestParts<AppState> for DropAuthed {
    type Rejection = Response<Body>;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let Some(token) = drop_token(&parts.headers) else {
            return Err(ApiError(StatusCode::UNAUTHORIZED, "drop token required").into_response());
        };
        match state.verify_drop_token(token) {
            Ok(dev) => Ok(DropAuthed(dev)),
            Err(UnlockError::TooSoon(secs)) => {
                let mut resp =
                    ApiError(StatusCode::TOO_MANY_REQUESTS, "too many attempts, wait").into_response();
                resp.headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from(secs));
                Err(resp)
            }
            Err(UnlockError::Refused(why)) => Err(ApiError(StatusCode::FORBIDDEN, why).into_response()),
            Err(_) => {
                Err(ApiError(StatusCode::UNAUTHORIZED, "invalid or expired drop token").into_response())
            }
        }
    }
}

fn unlock_error(e: UnlockError) -> Response<Body> {
    match e {
        UnlockError::BadCredentials => {
            ApiError(StatusCode::UNAUTHORIZED, "wrong password or recovery key").into_response()
        }
        UnlockError::TooSoon(secs) => {
            let mut resp = ApiError(StatusCode::TOO_MANY_REQUESTS, "too many attempts, wait").into_response();
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(secs));
            resp
        }
        UnlockError::NotProven => {
            ApiError(StatusCode::UNAUTHORIZED, "prove the password first").into_response()
        }
        UnlockError::WrongKey => {
            ApiError(StatusCode::UNAUTHORIZED, "the key does not open this vault").into_response()
        }
        UnlockError::Refused(why) => ApiError(StatusCode::CONFLICT, why).into_response(),
        UnlockError::Other(_) => {
            ApiError(StatusCode::INTERNAL_SERVER_ERROR, "could not open the vault").into_response()
        }
    }
}

// ---------------------------------------------------------------------------
// Status and the two-step unlock (FORMAT.md 11.3)

/// `GET /api/status`: lock state and the public parameters, which are not
/// enough to test a password guess.
pub async fn status(State(state): State<AppState>, headers: HeaderMap) -> Json<Value> {
    let unlocked = state.unlocked().is_some();
    let session = session_cookie(&headers).is_some_and(|t| state.has_session(t));
    let header = state.header().ok();
    let params = header
        .as_ref()
        .and_then(|h| h.public_params())
        .map(|p| b64::encode(&p.to_bytes()));
    let hw_factor = header.as_ref().and_then(|h| h.hw_factor()).map(|hf| {
        json!({
            "prf_salt": b64::encode(&hf.prf_salt),
            "cred_id": b64::encode(&hf.cred_id),
            "rp_id": hf.rp_id,
        })
    });
    let setup = state.in_setup_mode();
    let backup_configured = state.config().backup_dir.is_some();
    Json(json!({
        "setup": setup,
        "unlocked": unlocked,
        "session": session && unlocked,
        "version": env!("CARGO_PKG_VERSION"),
        "e2ee": true,
        "params": params,
        "hw_factor": hw_factor,
        "backup_configured": backup_configured,
    }))
}

/// `POST /api/setup/check`: verifies the 16-byte one-time setup code
/// (`Content-Type: application/octet-stream`, exact 16-byte body) before the
/// browser runs Argon2id. Shares the global 2-second slowdown after 5 wrong
/// attempts and returns 404 once a vault exists.
pub async fn setup_check(State(state): State<AppState>, body: Bytes) -> Response<Body> {
    if !state.in_setup_mode() {
        return ApiError(StatusCode::NOT_FOUND, "no such endpoint").into_response();
    }
    if body.len() != 16 {
        return bad("setup code must be 16 bytes").into_response();
    }
    let mut candidate = zeroize::Zeroizing::new([0u8; 16]);
    candidate.copy_from_slice(&body);
    match state.check_setup_code(&candidate).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(SetupCodeError::NotInSetupMode) => {
            ApiError(StatusCode::NOT_FOUND, "no such endpoint").into_response()
        }
        Err(SetupCodeError::TooSoon(secs)) => {
            let mut resp = ApiError(StatusCode::TOO_MANY_REQUESTS, "too many attempts, wait").into_response();
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(secs));
            resp
        }
        Err(SetupCodeError::WrongCode) => {
            ApiError(StatusCode::UNAUTHORIZED, "wrong setup code").into_response()
        }
    }
}

/// `POST /api/setup`: atomically initializes a new vault from the browser.
///
/// Binary request body (`Content-Type: application/octet-stream`, max 64 KiB,
/// no trailing bytes):
/// ```text
/// code (16 bytes)
/// || server_key (32 bytes)
/// || header_len (u32 big-endian) || header (header_len bytes)
/// || write_len  (u32 big-endian) || write  (write_len bytes, UTF-8 JSON matching /api/write)
/// ```
///
/// Checks the 16-byte setup code in constant time (with a global 2-second
/// slowdown after 5 failures), validates the header's Argon2id floor and
/// standard slots, creates the vault and applies the initial root-folder write
/// atomically under the setup lock (rolling back all vault artifacts on any
/// error), deletes `setup-code`, and leaves the server locked. Returns 404
/// once a vault exists.
pub async fn setup(State(state): State<AppState>, body: Bytes) -> Response<Body> {
    if !state.in_setup_mode() {
        return ApiError(StatusCode::NOT_FOUND, "no such endpoint").into_response();
    }
    let parsed = match parse_setup_body(&body) {
        Ok(p) => p,
        Err(why) => return bad(why).into_response(),
    };
    match state
        .complete_setup(
            &parsed.code,
            parsed.server_key,
            parsed.header_bytes,
            parsed.write_bytes,
        )
        .await
    {
        Ok(params) => Json(json!({ "ok": true, "params": params })).into_response(),
        Err(SetupSubmitError::NotInSetupMode) => {
            ApiError(StatusCode::NOT_FOUND, "no such endpoint").into_response()
        }
        Err(SetupSubmitError::TooSoon(secs)) => {
            let mut resp = ApiError(StatusCode::TOO_MANY_REQUESTS, "too many attempts, wait").into_response();
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(secs));
            resp
        }
        Err(SetupSubmitError::WrongCode) => {
            ApiError(StatusCode::UNAUTHORIZED, "wrong setup code").into_response()
        }
        Err(SetupSubmitError::BadRequest(why)) => bad(why).into_response(),
        Err(SetupSubmitError::Store(e)) => ApiError::from(e).into_response(),
    }
}

#[derive(Deserialize)]
pub struct TargetQuery {
    /// "password" (default) or "recovery".
    #[serde(default)]
    target: Option<String>,
}

fn target(s: &str) -> ApiResult<AuthTarget> {
    match s {
        "password" => Ok(AuthTarget::Password),
        "recovery" => Ok(AuthTarget::Recovery),
        _ => Err(bad("target must be password or recovery")),
    }
}

fn secret_from(mut raw: Vec<u8>) -> ApiResult<SecretBuf> {
    let s = SecretBuf::from_slice(&raw).map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "memory"));
    zeroize_vec(&mut raw);
    s
}

fn zeroize_vec(v: &mut [u8]) {
    v.fill(0);
    std::hint::black_box(v);
}

/// A 32-byte key sent as the raw request body, copied into locked memory;
/// the request buffer is wiped when this owns it. A raw body, unlike a
/// base64 string in JSON, is a buffer the browser can wipe too.
fn raw_key(body: Bytes) -> ApiResult<SecretBuf> {
    if body.len() != 32 {
        return Err(bad("the body must be the 32 key bytes"));
    }
    secret_from(body.into())
}

fn octets(bytes: Vec<u8>) -> Response<Body> {
    Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Body::from(bytes))
        .expect("valid response")
}

/// `POST /api/unlock/proof?target=password` with `K_auth` as the raw body:
/// returns the header (raw bytes) and a proven session cookie.
pub async fn unlock_proof(
    State(state): State<AppState>,
    Query(q): Query<TargetQuery>,
    body: Bytes,
) -> Response<Body> {
    let (target, auth) = match (target(q.target.as_deref().unwrap_or("password")), raw_key(body)) {
        (Ok(t), Ok(a)) => (t, a),
        (Err(e), _) | (_, Err(e)) => return e.into_response(),
    };
    match state.prove(target, auth.as_slice()).await {
        Ok((token, header)) => {
            let mut resp = octets(header);
            set_cookie(&mut resp, &token);
            resp
        }
        Err(e) => unlock_error(e),
    }
}

fn set_cookie(resp: &mut Response<Body>, token: &str) {
    let cookie = format!("{COOKIE}={token}; HttpOnly; Secure; SameSite=Strict; Path=/");
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).expect("ascii cookie"),
    );
}

/// `POST /api/unlock/key` with `K_server` as the raw body and the proven
/// session cookie: opens the index (or checks the key against the open
/// one). The session becomes full.
pub async fn unlock_key(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response<Body> {
    let Some(token) = session_cookie(&headers).map(str::to_owned) else {
        return unlock_error(UnlockError::NotProven);
    };
    let key = match raw_key(body) {
        Ok(k) => k,
        Err(e) => return e.into_response(),
    };
    match state.open(&token, key).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => unlock_error(e),
    }
}

/// `GET /api/session/secret`: the reload secret of this full session, as
/// 32 raw bytes (FORMAT.md 11.10).
pub async fn session_secret(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response<Body>> {
    let token = session_cookie(&headers).ok_or(ApiError(StatusCode::UNAUTHORIZED, "locked"))?;
    let secret = state
        .session_secret(token)
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "locked"))?;
    state.touch();
    Ok(octets(secret.to_vec()))
}

#[derive(Deserialize)]
pub struct LockBody {
    #[serde(default)]
    reason: Option<String>,
}

/// `POST /api/lock`, with an optional `{"reason":"panic"}` body: "Lock
/// everything now" from a live session, logged as a panic.
pub async fn lock(
    State(state): State<AppState>,
    headers: HeaderMap,
    _auth: Authed,
    body: Bytes,
) -> Response<Body> {
    let panic = if body.is_empty() {
        false
    } else {
        match serde_json::from_slice::<LockBody>(&body) {
            Ok(b) => match b.reason.as_deref() {
                None | Some("manual") => false,
                Some("panic") => true,
                Some(_) => return bad("unknown lock reason").into_response(),
            },
            Err(_) => return bad("bad lock request").into_response(),
        }
    };
    let device = session_cookie(&headers).and_then(|t| state.session_device(t));
    tokio::task::spawn_blocking(move || {
        if panic {
            state.panic_local(device);
        } else {
            state.lock();
        }
    })
    .await
    .ok();
    Json(json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
pub struct HeaderBody {
    header: String,
    target: String,
    auth: String,
    base: String,
}

/// `POST /api/header/current` with the current password's `K_auth` as the
/// raw body: the header, for an unlocked session changing the password. It
/// leaves the session cookie alone (unlike the unlock proof). A wrong proof
/// waits a second, so this is no faster an oracle than unlocking.
pub async fn current_header(Authed(u): Authed, body: Bytes) -> Response<Body> {
    let auth = match raw_key(body) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let u2 = Arc::clone(&u);
    let r = tokio::task::spawn_blocking(move || {
        let store = u2.store.lock().unwrap_or_else(|e| e.into_inner());
        store.current_header(auth.as_slice())
    })
    .await;
    match r {
        Ok(Ok(h)) => octets(h),
        Ok(Err(kerosene_vault::Error::Crypto(kerosene_crypto::Error::BadCredentials))) => {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            // 403, not 401: the session is fine, the password is not.
            ApiError(StatusCode::FORBIDDEN, "the current password is not right").into_response()
        }
        Ok(Err(e)) => ApiError::from(e).into_response(),
        Err(_) => ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response(),
    }
}

/// `PUT /api/header {header, target, auth, base}`: a client-built header (a new
/// password, hardware 2FA update, or recovery key), with proof
/// of the current credential and `base = SHA-256` of the header the client
/// started from.
pub async fn put_header(
    State(state): State<AppState>,
    Authed(u): Authed,
    Json(h): Json<HeaderBody>,
) -> Response<Body> {
    let parsed = (|| -> ApiResult<(Vec<u8>, [u8; 32], AuthTarget, SecretBuf)> {
        let new = unb64(&h.header)?;
        let base: [u8; 32] = unb64(&h.base)?
            .try_into()
            .map_err(|_| bad("base must be 32 bytes"))?;
        let t = target(&h.target)?;
        let auth = secret_from(unb64(&h.auth)?)?;
        Ok((new, base, t, auth))
    })();
    let (new, base, t, auth) = match parsed {
        Ok(x) => x,
        Err(e) => return e.into_response(),
    };
    let u2 = Arc::clone(&u);
    let r = tokio::task::spawn_blocking(move || {
        let mut store = u2.store.lock().unwrap_or_else(|e| e.into_inner());
        store.replace_header(&new, &base, t, auth.as_slice())
    })
    .await;
    match r {
        Ok(Ok(())) => {
            let s = state.clone();
            let _ = tokio::task::spawn_blocking(move || s.flush_drop()).await;
            Json(json!({ "ok": true })).into_response()
        }
        Ok(Err(kerosene_vault::Error::Crypto(kerosene_crypto::Error::BadCredentials))) => {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            // 403, not 401: the session is fine, the credential proof is not.
            ApiError(StatusCode::FORBIDDEN, "the current password is not right").into_response()
        }
        Ok(Err(e)) => ApiError::from(e).into_response(),
        Err(_) => ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response(),
    }
}

// ---------------------------------------------------------------------------
// Drop box (FORMAT.md section 16)

#[derive(Deserialize)]
pub struct DeleteDropBody {
    #[serde(default)]
    ids: Vec<String>,
    #[serde(default)]
    blobs: Vec<String>,
}

/// `GET /api/drop`: lists sealed drop items waiting to be ingested (IDs and sizes).
pub async fn list_drop(Authed(u): Authed) -> ApiResult<Json<Value>> {
    let items = with_store(&u, |s| s.list_drop()).await?;
    Ok(Json(json!({
        "items": items
            .iter()
            .map(|m| json!({ "id": m.id.to_string(), "size": m.size }))
            .collect::<Vec<_>>(),
    })))
}

/// `GET /api/drop/{id}`: returns one sealed drop item as raw ciphertext bytes.
pub async fn get_drop(Authed(u): Authed, Path(id): Path<String>) -> ApiResult<Response<Body>> {
    let id = blob_id(&id)?;
    let bytes = with_store(&u, move |s| s.read_drop(&id)).await?;
    Ok(octets(bytes))
}

/// `POST /api/drop/delete {ids, blobs?}`: deletes sealed drop items (and
/// optionally rejected drop blobs) after the client has ingested or rejected them.
pub async fn delete_drop(Authed(u): Authed, Json(req): Json<DeleteDropBody>) -> ApiResult<Json<Value>> {
    let mut ids = Vec::with_capacity(req.ids.len());
    for s in &req.ids {
        ids.push(blob_id(s)?);
    }
    let mut blobs = Vec::with_capacity(req.blobs.len());
    for s in &req.blobs {
        blobs.push(blob_id(s)?);
    }
    let (deleted, deleted_blobs) = with_store(&u, move |s| {
        let d = s.delete_drop(&ids)?;
        let db = if blobs.is_empty() {
            0
        } else {
            s.delete_drop_blobs(&blobs)?
        };
        Ok((d, db))
    })
    .await?;
    Ok(Json(
        json!({ "deleted": deleted, "deleted_blobs": deleted_blobs }),
    ))
}

/// `GET /api/drop/blobs/{id}/head`: returns the 24-byte STREAM blob header and
/// file length of a completed drop blob in `drop/blobs/` (full session only) so
/// an ingesting client can verify blob ID and Padmé length before adopting.
pub async fn drop_blob_head(Authed(u): Authed, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let id = blob_id(&id)?;
    let (hdr, length) = with_store(&u, move |s| s.drop_blob_head(&id)).await?;
    Ok(Json(json!({
        "blob": id.to_string(),
        "length": length,
        "header": b64::encode(&hdr),
    })))
}

// ---------------------------------------------------------------------------
// Locked background drop-upload routes (`role = 3` uploaders, FORMAT.md 16.5)

/// `POST /api/drop/challenge {device_id}`: issues a single-use 32-byte
/// challenge for an enrolled, unblocked `role = 3` uploader. Works while locked.
pub async fn drop_challenge(
    State(state): State<AppState>,
    Json(req): Json<DeviceChallengeBody>,
) -> Response<Body> {
    let id = match device_id_hex(&req.device_id) {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    match state.drop_challenge(id).await {
        Ok((challenge, vault_id)) => Json(json!({
            "challenge": b64::encode(&challenge),
            "vault_id": hex(&vault_id),
        }))
        .into_response(),
        Err(e) => unlock_error(e),
    }
}

/// `POST /api/drop/session {device_id, challenge, signature}`: verifies the
/// uploader's hybrid signature under `"kerosene/suite1/drop-auth"` and returns
/// a 1-hour drop-only token. Works while locked.
pub async fn drop_session(
    State(state): State<AppState>,
    Json(req): Json<DeviceUnlockBody>,
) -> Response<Body> {
    let parsed = (|| -> ApiResult<(DeviceId, [u8; 32], HybridSignature)> {
        let id = device_id_hex(&req.device_id)?;
        let challenge: [u8; 32] = unb64(&req.challenge)?
            .try_into()
            .map_err(|_| bad("challenge must be 32 bytes"))?;
        let sig =
            HybridSignature::from_bytes(&unb64(&req.signature)?).map_err(|_| bad("bad hybrid signature"))?;
        Ok((id, challenge, sig))
    })();
    let (id, challenge, sig) = match parsed {
        Ok(x) => x,
        Err(e) => return e.into_response(),
    };
    match state.drop_session(id, &challenge, &sig).await {
        Ok((token, expires_in)) => Json(json!({
            "token": token,
            "expires_in": expires_in,
        }))
        .into_response(),
        Err(e) => unlock_error(e),
    }
}

/// `POST /api/drop/uploads {blob, length}`: starts a resumable locked drop blob
/// upload in `drop/staging/`, enforcing `--drop-quota` and disk headroom.
pub async fn create_drop_upload(
    State(state): State<AppState>,
    DropAuthed(dev): DropAuthed,
    Json(req): Json<CreateUpload>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let blob = blob_id(&req.blob)?;
    let data_dir = state.config().data_dir.clone();
    let dbs = state.drop_blob_store();
    let up = tokio::task::spawn_blocking(move || {
        let (free, _) = disk_space(&data_dir);
        if req.length.saturating_add(1_000_000_000) > free {
            return Err(kerosene_vault::Error::Refused("not enough disk space"));
        }
        dbs.create_upload(dev, blob, req.length)
    })
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))??;
    Ok((
        StatusCode::CREATED,
        Json(upload_json(&up.id, &up.blob, up.length, up.received)),
    ))
}

/// `GET /api/drop/uploads/{id}`: returns the durable offset of an in-progress
/// locked drop blob upload owned by this uploader.
pub async fn get_drop_upload(
    State(state): State<AppState>,
    DropAuthed(dev): DropAuthed,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let id = blob_id(&id)?;
    let live = state.live_drop_upload(id);
    let l = live
        .try_lock()
        .map_err(|_| ApiError(StatusCode::CONFLICT, "upload busy"))?;
    let up = match &l.writer {
        Some(w) => *w.meta(),
        None => {
            let dbs = state.drop_blob_store();
            tokio::task::spawn_blocking(move || dbs.get_upload(&id))
                .await
                .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))??
        }
    };
    if up.device_id != dev {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found"));
    }
    Ok(Json(upload_json(&up.id, &up.blob, up.length, up.received)))
}

/// `DELETE /api/drop/uploads/{id}`: cancels an in-progress locked drop upload.
pub async fn cancel_drop_upload(
    State(state): State<AppState>,
    DropAuthed(dev): DropAuthed,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let id = blob_id(&id)?;
    if let Some(live) = state.remove_live_drop_upload(&id) {
        drop(live.lock().await);
    }
    let dbs = state.drop_blob_store();
    tokio::task::spawn_blocking(move || dbs.cancel_upload(&id, &dev))
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))??;
    Ok(StatusCode::NO_CONTENT)
}

/// `PATCH /api/drop/uploads/{id}` with `Upload-Offset: <n>`: appends sealed
/// STREAM ciphertext to a locked drop blob upload. On completion, verifies the
/// 24-byte STREAM header against the blob ID and moves it into `drop/blobs/`.
pub async fn patch_drop_upload(
    State(state): State<AppState>,
    DropAuthed(dev): DropAuthed,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let id = blob_id(&id)?;
    let offset: u64 = headers
        .get("upload-offset")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .ok_or(bad("Upload-Offset header required"))?;
    let live = state.live_drop_upload(id);
    let dbs = state.drop_blob_store();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(120);
    let (mut l, mut writer) = loop {
        let mut l = tokio::time::timeout_at(deadline, live.lock())
            .await
            .map_err(|_| ApiError(StatusCode::CONFLICT, "upload busy"))?;
        let writer = match l.writer.take() {
            Some(w) => w,
            None => {
                let dbs2 = dbs.clone();
                tokio::task::spawn_blocking(move || dbs2.open_writer(&id))
                    .await
                    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))??
            }
        };
        if writer.meta().device_id != dev {
            l.writer = Some(writer);
            return Err(ApiError(StatusCode::NOT_FOUND, "not found"));
        }
        let at = writer.meta().received;
        if offset == at {
            break (l, writer);
        }
        l.writer = Some(writer);
        if at > offset {
            return Err(ApiError(StatusCode::CONFLICT, "offset behind server"));
        }
        drop(l);
        if tokio::time::Instant::now() >= deadline {
            return Err(ApiError(StatusCode::CONFLICT, "offset ahead of server"));
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    };

    let (tx, mut rx) = mpsc::channel::<Bytes>(64);
    let disk = tokio::task::spawn_blocking(move || {
        let mut result: ApiResult<()> = Ok(());
        while let Some(data) = rx.blocking_recv() {
            if let Err(e) = writer.write(&data) {
                result = Err(e.into());
                break;
            }
        }
        (writer, result)
    });
    let mut body = body.into_data_stream();
    let mut network_error = false;
    while let Some(frame) = body.next().await {
        match frame {
            Ok(data) => {
                if tx.send(data).await.is_err() {
                    break;
                }
            }
            Err(_) => {
                network_error = true;
                break;
            }
        }
    }
    drop(tx);
    let (mut writer, result) = disk
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))?;

    let up = *writer.meta();
    let complete = up.received == up.length && result.is_ok() && !network_error;
    let due = complete
        || up.received - l.checkpointed >= CHECKPOINT_BYTES
        || l.checkpointed_at.elapsed() >= CHECKPOINT_EVERY
        || network_error
        || result.is_err();
    let cp = if due {
        let dbs2 = dbs.clone();
        let (w, cp) = tokio::task::spawn_blocking(move || {
            let r = dbs2.checkpoint_upload(&mut writer);
            (writer, r)
        })
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))?;
        writer = w;
        if cp.is_ok() {
            l.checkpointed = up.received;
            l.checkpointed_at = std::time::Instant::now();
        }
        cp
    } else {
        Ok(false)
    };
    if complete {
        drop(l);
        state.remove_live_drop_upload(&id);
        cp?;
        return Ok(Json(json!({ "done": true, "offset": up.received })));
    }
    l.writer = Some(writer);
    cp?;
    result?;
    if network_error {
        return Err(bad("connection interrupted"));
    }
    Ok(Json(json!({ "done": false, "offset": up.received })))
}

/// `POST /api/drop`: submits a sealed kind-2 drop item (raw ciphertext bytes).
/// Accepted only with a valid `DropAuthed` token; the locked server checks only
/// the public outer envelope and never opens the item.
pub async fn post_drop(
    State(state): State<AppState>,
    _auth: DropAuthed,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let s = state.clone();
    let id = tokio::task::spawn_blocking(move || s.submit_drop_upload_item(&body))
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))??;
    Ok((StatusCode::CREATED, Json(json!({ "id": id.to_string() }))))
}

// ---------------------------------------------------------------------------
// Signed online backups (FORMAT.md section 17)

#[derive(Deserialize)]
pub struct BackupSignBody {
    counter: u64,
    signature: String,
    #[serde(default)]
    state_digest: Option<String>,
    #[serde(default)]
    manifest: Option<String>,
}

/// `GET /api/backup/status`: backup configuration, generation list (signed or
/// pending), last run timestamp and any last error. Leaks no paths or secrets.
pub async fn backup_status(State(state): State<AppState>, _auth: Authed) -> ApiResult<Json<Value>> {
    let Some(dir) = state.config().backup_dir.clone() else {
        return Ok(Json(json!({
            "configured": false,
            "every_secs": null,
            "keep": state.config().backup_keep,
            "last_run_ms": null,
            "last_error": null,
            "last_signed_ms": null,
            "generations": [],
        })));
    };
    let (last_run_ms, last_error, _) = state.backup_runtime_status();
    let gens = tokio::task::spawn_blocking(move || kerosene_vault::list_generations(&dir))
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))??;
    let last_signed_ms = gens.iter().filter(|g| g.signed).map(|g| g.created).max();
    let list: Vec<Value> = gens
        .iter()
        .rev()
        .map(|g| {
            json!({
                "counter": g.counter,
                "created": g.created,
                "signed": g.signed,
                "blob_count": g.manifest.blob_count,
                "roster_version": g.manifest.roster_version,
            })
        })
        .collect();
    Ok(Json(json!({
        "configured": true,
        "every_secs": state.config().backup_every.map(|d| d.as_secs()),
        "keep": state.config().backup_keep,
        "last_run_ms": last_run_ms,
        "last_error": last_error,
        "last_signed_ms": last_signed_ms,
        "generations": list,
    })))
}

/// `POST /api/backup/snapshot`: takes an online snapshot under the store mutex
/// into the configured `--backup-dir`. Writes an unsigned manifest (the server
/// never holds `M`).
pub async fn backup_snapshot(State(state): State<AppState>, Authed(u): Authed) -> ApiResult<Json<Value>> {
    let r = state.take_backup_snapshot(&u).await?;
    Ok(Json(json!({
        "counter": r.counter,
        "signed": r.signed,
        "already_present": r.already_present,
        "copied": r.copied,
        "copied_bytes": r.copied_bytes,
        "unchanged": r.unchanged,
        "pruned": r.pruned,
        "pruned_generations": r.pruned_generations,
    })))
}

/// `GET /api/backup/pending`: lists unsigned backup manifests waiting for a
/// key holder to verify and sign.
pub async fn backup_pending(State(state): State<AppState>, _auth: Authed) -> ApiResult<Json<Value>> {
    let Some(dir) = state.config().backup_dir.clone() else {
        return Ok(Json(json!({ "configured": false, "pending": [] })));
    };
    let pending = tokio::task::spawn_blocking(move || kerosene_vault::pending_manifests(&dir))
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))??;
    let list: Vec<Value> = pending
        .iter()
        .map(|m| {
            json!({
                "counter": m.state_counter,
                "created": m.created,
                "vault_id": hex(&m.vault_id),
                "roster_version": m.roster_version,
                "header_sha256": hex(&m.header_sha256),
                "index_sha256": hex(&m.index_sha256),
                "blob_count": m.blob_count,
                "blobs_sha256": hex(&m.blobs_sha256),
                "manifest": b64::encode(&m.to_bytes()),
            })
        })
        .collect();
    Ok(Json(json!({ "configured": true, "pending": list })))
}

/// `GET /api/backup/pending/{counter}/records.bin`: returns the binary records
/// feed of an unsigned generation so a client can verify and sign it even if
/// the live vault has advanced past `counter`.
pub async fn backup_pending_records(
    State(state): State<AppState>,
    Authed(u): Authed,
    Path(counter): Path<u64>,
) -> ApiResult<Response<Body>> {
    let dir = state.config().backup_dir.clone().ok_or(ApiError(
        StatusCode::CONFLICT,
        "backups are not configured on this server",
    ))?;
    let (_, snap) = with_store(&u, move |s| s.read_generation_for_signing(&dir, counter)).await?;
    Ok(octets(kerosene_client::feed::encode(&snap)))
}

/// `GET /api/backup/pending/{counter}/header`: returns the raw `vault.header`
/// bytes of an unsigned generation so a client can check its MAC and hash.
pub async fn backup_pending_header(
    State(state): State<AppState>,
    Authed(u): Authed,
    Path(counter): Path<u64>,
) -> ApiResult<Response<Body>> {
    let dir = state.config().backup_dir.clone().ok_or(ApiError(
        StatusCode::CONFLICT,
        "backups are not configured on this server",
    ))?;
    let (hdr, _) = with_store(&u, move |s| s.read_generation_for_signing(&dir, counter)).await?;
    Ok(octets(hdr))
}

/// `POST /api/backup/sign {counter, signature, state_digest?}`: attaches a
/// client's hybrid Ed25519 + ML-DSA-65 signature to a pending backup snapshot
/// after verifying it against slot 8 of `vault.header`.
pub async fn backup_sign(
    State(state): State<AppState>,
    Authed(u): Authed,
    Json(req): Json<BackupSignBody>,
) -> ApiResult<Json<Value>> {
    let sig =
        HybridSignature::from_bytes(&unb64(&req.signature)?).map_err(|_| bad("bad hybrid signature"))?;
    let digest: [u8; 32] = if let Some(d_b64) = &req.state_digest {
        unb64(d_b64)?
            .try_into()
            .map_err(|_| bad("state_digest must be 32 bytes"))?
    } else if let Some(m_b64) = &req.manifest {
        let parsed =
            kerosene_crypto::BackupManifest::parse(&unb64(m_b64)?).map_err(|_| bad("bad backup manifest"))?;
        if parsed.state_counter != req.counter {
            return Err(bad("manifest counter mismatch"));
        }
        parsed.state_digest
    } else {
        [0u8; 32]
    };
    let counter = req.counter;
    state.sign_backup_generation(&u, counter, digest, sig).await?;
    Ok(Json(json!({ "ok": true, "counter": counter })))
}

// ---------------------------------------------------------------------------
// Post-quantum device unlock and roster management (FORMAT.md 13)

#[derive(Deserialize)]
pub struct DeviceChallengeBody {
    device_id: String,
}

#[derive(Deserialize)]
pub struct DeviceUnlockBody {
    device_id: String,
    challenge: String,
    signature: String,
}

fn default_client_role() -> u8 {
    DeviceRole::Client as u8
}

#[derive(Deserialize)]
pub struct DeviceAuthJson {
    device_id: String,
    #[serde(default = "default_client_role")]
    role: u8,
    pk_ed: String,
    pk_mldsa: String,
}

#[derive(Deserialize)]
pub struct PutDevicesRosterBody {
    header: String,
    roster: String,
    #[serde(default)]
    auth: Vec<DeviceAuthJson>,
    target: String,
    auth_proof: String,
}

#[derive(Deserialize)]
pub struct PanicBody {
    device_id: String,
    challenge: String,
    action: u8,
    #[serde(default)]
    target: Option<String>,
    signature: String,
}

#[derive(Deserialize)]
pub struct DeviceIdBody {
    device_id: String,
}

fn device_id_hex(s: &str) -> ApiResult<DeviceId> {
    DeviceId::from_hex(s).map_err(|_| bad("bad device ID"))
}

/// `POST /api/unlock/device/challenge {device_id}`: issues a single-use 32-byte
/// challenge for an enrolled unlock-capable PQ device.
pub async fn unlock_device_challenge(
    State(state): State<AppState>,
    Json(req): Json<DeviceChallengeBody>,
) -> Response<Body> {
    let id = match device_id_hex(&req.device_id) {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    match state.device_challenge(id).await {
        Ok((challenge, vault_id)) => Json(json!({
            "challenge": b64::encode(&challenge),
            "vault_id": hex(&vault_id),
        }))
        .into_response(),
        Err(e) => unlock_error(e),
    }
}

/// `POST /api/panic/challenge {device_id}`: a single-use 32-byte panic
/// challenge (60 s) for an enrolled, unblocked device. Works while locked.
pub async fn panic_challenge(
    State(state): State<AppState>,
    Json(req): Json<DeviceChallengeBody>,
) -> Response<Body> {
    let id = match device_id_hex(&req.device_id) {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let r = tokio::task::spawn_blocking(move || state.panic_challenge(id)).await;
    match r {
        Ok(Ok((challenge, vault_id))) => Json(json!({
            "challenge": b64::encode(&challenge),
            "vault_id": hex(&vault_id),
        }))
        .into_response(),
        Ok(Err(e)) => unlock_error(e),
        Err(_) => ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response(),
    }
}

/// `POST /api/panic {device_id, challenge, action, target, signature}`:
/// checks the hybrid panic signature (FORMAT.md 13.6), then locks, ends
/// every session and, for action 2, blocks `target`.
pub async fn panic(State(state): State<AppState>, Json(req): Json<PanicBody>) -> Response<Body> {
    let parsed = (|| -> ApiResult<(DeviceId, [u8; 32], PanicAction, DeviceId, HybridSignature)> {
        let id = device_id_hex(&req.device_id)?;
        let challenge: [u8; 32] = unb64(&req.challenge)?
            .try_into()
            .map_err(|_| bad("challenge must be 32 bytes"))?;
        let action = PanicAction::from_u8(req.action).map_err(|_| bad("bad panic action"))?;
        let target = match req.target.as_deref() {
            None | Some("") => DeviceId::from_bytes([0; 16]),
            Some(t) => device_id_hex(t)?,
        };
        kerosene_crypto::check_panic_target(&id, action, &target).map_err(|_| bad("bad panic target"))?;
        let sig =
            HybridSignature::from_bytes(&unb64(&req.signature)?).map_err(|_| bad("bad hybrid signature"))?;
        Ok((id, challenge, action, target, sig))
    })();
    let (id, challenge, action, target, sig) = match parsed {
        Ok(x) => x,
        Err(e) => return e.into_response(),
    };
    let r = tokio::task::spawn_blocking(move || state.panic(id, &challenge, action, target, &sig)).await;
    match r {
        Ok(Ok(())) => Json(json!({ "ok": true })).into_response(),
        Ok(Err(e)) => unlock_error(e),
        Err(_) => ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response(),
    }
}

/// `GET /api/devices/blocked`: device IDs a panic blocked, for the banner.
pub async fn blocked_devices(State(state): State<AppState>, _auth: Authed) -> ApiResult<Json<Value>> {
    let ids = tokio::task::spawn_blocking(move || state.blocked())
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))??;
    let ids: Vec<String> = ids.iter().map(ToString::to_string).collect();
    Ok(Json(json!({ "blocked": ids })))
}

/// `POST /api/devices/unblock {device_id}`: keeps a blocked device. Revoking
/// goes through the roster (`PUT /api/devices/roster`), which also clears
/// the block.
pub async fn unblock_device(
    State(state): State<AppState>,
    _auth: Authed,
    Json(req): Json<DeviceIdBody>,
) -> ApiResult<Json<Value>> {
    let id = device_id_hex(&req.device_id)?;
    let was = tokio::task::spawn_blocking(move || state.unblock(id))
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))??;
    Ok(Json(json!({ "ok": true, "was_blocked": was })))
}

/// `POST /api/unlock/device {device_id, challenge, signature}`: checks the
/// hybrid Ed25519 + ML-DSA-65 signature over the challenge, sets a proven
/// session cookie, and returns `vault.header` and `vault.roster`.
pub async fn unlock_device(
    State(state): State<AppState>,
    Json(req): Json<DeviceUnlockBody>,
) -> Response<Body> {
    let parsed = (|| -> ApiResult<(DeviceId, [u8; 32], HybridSignature)> {
        let id = device_id_hex(&req.device_id)?;
        let challenge: [u8; 32] = unb64(&req.challenge)?
            .try_into()
            .map_err(|_| bad("challenge must be 32 bytes"))?;
        let sig =
            HybridSignature::from_bytes(&unb64(&req.signature)?).map_err(|_| bad("bad hybrid signature"))?;
        Ok((id, challenge, sig))
    })();
    let (id, challenge, sig) = match parsed {
        Ok(x) => x,
        Err(e) => return e.into_response(),
    };
    match state.prove_device(id, &challenge, &sig).await {
        Ok((token, header, roster)) => {
            let mut resp = Json(json!({
                "header": b64::encode(&header),
                "roster": roster.as_deref().map(b64::encode),
            }))
            .into_response();
            set_cookie(&mut resp, &token);
            resp
        }
        Err(e) => unlock_error(e),
    }
}

/// `GET /api/devices/roster`: returns the sealed device roster bytes
/// (`vault.roster`) for an unlocked session.
pub async fn get_devices_roster(Authed(u): Authed) -> ApiResult<Json<Value>> {
    let roster = with_store(&u, |s| s.roster_bytes()).await?;
    Ok(Json(json!({
        "roster": roster.as_deref().map(b64::encode),
    })))
}

/// `PUT /api/devices/roster`: atomically replaces `vault.header`,
/// `vault.roster` and `devices.auth` (enrolling or revoking a PQ device),
/// requiring proof of the current password or recovery key. Active sessions
/// belonging to revoked devices are terminated immediately.
pub async fn put_devices_roster(
    State(state): State<AppState>,
    Authed(u): Authed,
    Json(req): Json<PutDevicesRosterBody>,
) -> ApiResult<Json<Value>> {
    let header = unb64(&req.header)?;
    let roster = unb64(&req.roster)?;
    let t = target(&req.target)?;
    let proof = secret_from(unb64(&req.auth_proof)?)?;
    let mut auth_entries = Vec::with_capacity(req.auth.len());
    for a in &req.auth {
        let device_id = device_id_hex(&a.device_id)?;
        let role = DeviceRole::from_u8(a.role).map_err(|_| bad("bad device role"))?;
        let pk_ed: [u8; 32] = unb64(&a.pk_ed)?
            .try_into()
            .map_err(|_| bad("pk_ed must be 32 bytes"))?;
        let pk_mldsa: Box<[u8; 1952]> = Box::new(
            unb64(&a.pk_mldsa)?
                .try_into()
                .map_err(|_| bad("pk_mldsa must be 1952 bytes"))?,
        );
        auth_entries.push(DeviceAuthEntry {
            device_id,
            role,
            pk_ed,
            pk_mldsa,
        });
    }
    let u2 = Arc::clone(&u);
    let removed = tokio::task::spawn_blocking(move || {
        // Held until the sessions have ended: a device enrolled in between
        // could otherwise lose its new one.
        let mut store = u2.store.lock().unwrap_or_else(|e| e.into_inner());
        let removed = store.replace_devices(&header, &roster, &auth_entries, t, proof.as_slice());
        // In this task, so it also happens when the client has gone away.
        match &removed {
            Ok(removed) => state.revoke_device_sessions(removed),
            Err(_) => state.end_unenrolled_sessions(),
        }
        removed
    })
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))??;
    let revoked_hex: Vec<String> = removed.iter().map(ToString::to_string).collect();
    Ok(Json(json!({ "ok": true, "revoked": revoked_hex })))
}

// ---------------------------------------------------------------------------
// Records and writes

fn row_json(n: &NodeRow) -> Value {
    let mut v = json!({
        "id": hex(n.id.as_bytes()),
        "seq": n.seq,
        "tag": b64::encode(&n.name_tag),
        "record": b64::encode(&n.record),
    });
    if let Some(b) = &n.blob {
        v["blob"] = json!({ "id": b.id.to_string(), "key": b64::encode(b.key.as_bytes()), "len": b.len });
    }
    if !n.derivatives.is_empty() {
        v["derivatives"] = n
            .derivatives
            .iter()
            .map(|d| {
                json!({ "kind": d.kind, "id": d.blob.id.to_string(), "key": b64::encode(d.blob.key.as_bytes()), "len": d.blob.len })
            })
            .collect();
    }
    if n.needs_media {
        v["needs_media"] = json!(true);
    }
    v
}

#[derive(Deserialize)]
pub struct SinceQuery {
    #[serde(default)]
    since: u64,
}

/// `GET /api/records.bin?since=N`: the same as `/api/records`, in the
/// binary feed form (`kerosene_client::feed`) the browser reads.
pub async fn records_bin(Authed(u): Authed, Query(q): Query<SinceQuery>) -> ApiResult<Response<Body>> {
    let snap = with_store(&u, move |s| s.snapshot(q.since)).await?;
    Ok(octets(kerosene_client::feed::encode(&snap)))
}

/// `GET /api/records?since=N`: nodes written after change N (all for 0),
/// nodes deleted after it, the current change number and the sealed state.
pub async fn records(Authed(u): Authed, Query(q): Query<SinceQuery>) -> ApiResult<Json<Value>> {
    let snap = with_store(&u, move |s| s.snapshot(q.since)).await?;
    Ok(Json(json!({
        "seq": snap.seq,
        "state": snap.state.as_deref().map(b64::encode),
        "nodes": snap.nodes.iter().map(row_json).collect::<Vec<_>>(),
        "deleted": snap.deleted.iter().map(|id| hex(id.as_bytes())).collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
pub struct DerivJson {
    kind: u8,
    id: String,
    key: String,
}

#[derive(Deserialize)]
pub struct BlobJson {
    id: String,
    key: String,
}

#[derive(Deserialize)]
pub struct NodeJson {
    id: String,
    tag: String,
    record: String,
    #[serde(default)]
    blob: Option<BlobJson>,
    #[serde(default)]
    derivatives: Vec<DerivJson>,
    #[serde(default)]
    needs_media: bool,
}

#[derive(Deserialize)]
pub struct WriteJson {
    base_seq: u64,
    #[serde(default)]
    upserts: Vec<NodeJson>,
    #[serde(default)]
    deletes: Vec<String>,
    state: String,
}

fn wrapped(s: &str) -> ApiResult<WrappedFileKey> {
    WrappedFileKey::from_bytes(&unb64(s)?).map_err(|_| bad("bad wrapped key"))
}

pub(crate) fn parse_write_bytes(bytes: &[u8]) -> Result<Write, &'static str> {
    let w: WriteJson = serde_json::from_slice(bytes).map_err(|_| "malformed initial write")?;
    parse_write(w).map_err(|e| e.1)
}

fn parse_write(w: WriteJson) -> ApiResult<Write> {
    let upserts = w
        .upserts
        .into_iter()
        .map(|n| {
            Ok(NodeWrite {
                id: node_id(&n.id)?,
                name_tag: unb64(&n.tag)?
                    .try_into()
                    .map_err(|_| bad("name tag must be 32 bytes"))?,
                record: unb64(&n.record)?,
                blob: n
                    .blob
                    .map(|b| Ok::<_, ApiError>((blob_id(&b.id)?, wrapped(&b.key)?)))
                    .transpose()?,
                derivatives: n
                    .derivatives
                    .into_iter()
                    .map(|d| Ok((d.kind, blob_id(&d.id)?, wrapped(&d.key)?)))
                    .collect::<ApiResult<_>>()?,
                needs_media: n.needs_media,
            })
        })
        .collect::<ApiResult<_>>()?;
    Ok(Write {
        base_seq: w.base_seq,
        upserts,
        deletes: w.deletes.iter().map(|d| node_id(d)).collect::<ApiResult<_>>()?,
        state: unb64(&w.state)?,
    })
}

/// `POST /api/write`: one atomic change built and sealed by a client.
/// 200 `{seq}`, or 409 `{error, seq}` if the vault moved on since `base_seq`.
pub async fn write(
    State(state): State<AppState>,
    Authed(u): Authed,
    Json(w): Json<WriteJson>,
) -> Response<Body> {
    let w = match parse_write(w) {
        Ok(w) => w,
        Err(e) => return e.into_response(),
    };
    let u2 = Arc::clone(&u);
    let result = tokio::task::spawn_blocking(move || {
        let store = u2.store.lock().unwrap_or_else(|e| e.into_inner());
        store.apply(&w)
    })
    .await;
    match result {
        Ok(Ok(seq)) => {
            state.notify(seq);
            Json(json!({ "seq": seq })).into_response()
        }
        Ok(Err(kerosene_vault::Error::Conflict(seq))) => (
            StatusCode::CONFLICT,
            Json(json!({ "error": "the vault changed; reload and try again", "seq": seq })),
        )
            .into_response(),
        Ok(Err(e)) => ApiError::from(e).into_response(),
        Err(_) => ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response(),
    }
}

pub async fn storage(Authed(u): Authed) -> ApiResult<Json<Value>> {
    let (used, files, dir) = with_store(&u, |s| {
        let (used, files) = s.usage()?;
        Ok((used, files, s.dir().to_path_buf()))
    })
    .await?;
    let (free, total) = disk_space(&dir);
    Ok(Json(
        json!({ "used": used, "files": files, "disk_free": free, "disk_total": total }),
    ))
}

fn disk_space(dir: &std::path::Path) -> (u64, u64) {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
        return (0, 0);
    };
    // SAFETY: statvfs fills a plain struct for a valid path.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return (0, 0);
    }
    (s.f_bavail * s.f_frsize, s.f_blocks * s.f_frsize)
}

// ---------------------------------------------------------------------------
// Uploads: sealed chunks, stored as they come

#[derive(Deserialize)]
pub struct CreateUpload {
    /// The blob ID the client sealed under.
    blob: String,
    /// The blob file's total length.
    length: u64,
}

fn upload_json(id: &BlobId, blob: &BlobId, length: u64, offset: u64) -> Value {
    json!({ "id": id.to_string(), "blob": blob.to_string(), "length": length, "offset": offset })
}

pub async fn create_upload(
    Authed(u): Authed,
    Json(req): Json<CreateUpload>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let blob = blob_id(&req.blob)?;
    let up = with_store(&u, move |s| {
        let (free, _) = disk_space(s.dir());
        // Keep 1 GB in reserve.
        if req.length.saturating_add(1_000_000_000) > free {
            return Err(kerosene_vault::Error::Refused("not enough disk space"));
        }
        s.create_upload(&blob, req.length)
    })
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(upload_json(&up.id, &up.blob, up.length, 0)),
    ))
}

/// The live entry for an upload.
fn live_upload(u: &Arc<Unlocked>, id: BlobId) -> Arc<tokio::sync::Mutex<LiveUpload>> {
    Arc::clone(u.uploads.lock().unwrap().entry(id).or_default())
}

pub async fn get_upload(Authed(u): Authed, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let id = blob_id(&id)?;
    let live = live_upload(&u, id);
    let l = live
        .try_lock()
        .map_err(|_| ApiError(StatusCode::CONFLICT, "upload busy"))?;
    let up = match &l.writer {
        Some(w) => *w.upload(),
        None => with_store(&u, move |s| s.upload(&id)).await?,
    };
    Ok(Json(upload_json(&up.id, &up.blob, up.length, up.received)))
}

pub async fn list_uploads(Authed(u): Authed) -> ApiResult<Json<Value>> {
    let list = with_store(&u, |s| s.uploads()).await?;
    Ok(Json(json!({
        "uploads": list.iter().map(|up| upload_json(&up.id, &up.blob, up.length, up.received)).collect::<Vec<_>>()
    })))
}

pub async fn cancel_upload(Authed(u): Authed, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let id = blob_id(&id)?;
    let live = u.uploads.lock().unwrap().remove(&id);
    if let Some(live) = live {
        drop(live.lock().await); // wait for a running PATCH to stop
    }
    with_store(&u, move |s| s.cancel_upload(&id)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `PATCH /api/uploads/{id}` with `Upload-Offset: <n>` and the next sealed
/// bytes as the body. Bytes go to disk as they arrive; the server checks
/// only that they fit the declared length, and the blob header once the
/// upload is complete. A dropped connection keeps what arrived: `GET` the
/// upload for the offset to continue from.
pub async fn patch_upload(
    Authed(u): Authed,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let id = blob_id(&id)?;
    let offset: u64 = headers
        .get("upload-offset")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .ok_or(bad("Upload-Offset header required"))?;
    let live = live_upload(&u, id);
    // A client may pipeline the next part while this one is processed: a
    // part that is ahead waits for the earlier one to land (HTTP/2 streams
    // run concurrently). Only a part behind the server is an error at once.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(120);
    let (mut l, mut writer) = loop {
        let mut l = tokio::time::timeout_at(deadline, live.lock())
            .await
            .map_err(|_| ApiError(StatusCode::CONFLICT, "upload busy"))?;
        let writer = match l.writer.take() {
            Some(w) => w,
            None => with_store(&u, move |s| s.upload_writer(&id)).await?,
        };
        let at = writer.upload().received;
        if offset == at {
            break (l, writer);
        }
        l.writer = Some(writer);
        if at > offset {
            return Err(ApiError(StatusCode::CONFLICT, "offset behind server"));
        }
        drop(l);
        if tokio::time::Instant::now() >= deadline {
            return Err(ApiError(StatusCode::CONFLICT, "offset ahead of server"));
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    };

    // Network side: frames into a bounded channel. Disk side: a blocking
    // thread appends them.
    let (tx, mut rx) = mpsc::channel::<Bytes>(64);
    let u2 = Arc::clone(&u);
    let disk = tokio::task::spawn_blocking(move || {
        let mut result = Ok(());
        while let Some(data) = rx.blocking_recv() {
            if u2.closing.load(Ordering::Relaxed) {
                result = Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, "vault is locking"));
                break;
            }
            if let Err(e) = writer.write(&data) {
                result = Err(e.into());
                break;
            }
        }
        (writer, result)
    });
    let mut body = body.into_data_stream();
    let mut network_error = false;
    while let Some(frame) = body.next().await {
        match frame {
            Ok(data) => {
                if tx.send(data).await.is_err() {
                    break; // disk side stopped with an error
                }
            }
            Err(_) => {
                network_error = true;
                break;
            }
        }
    }
    drop(tx);
    let (mut writer, result) = disk
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))?;

    let up = *writer.upload();
    let complete = up.received == up.length && result.is_ok() && !network_error;
    // Make what arrived durable every 256 MiB or 3 s, at completion, and
    // always after an error or before a lock.
    let due = complete
        || up.received - l.checkpointed >= CHECKPOINT_BYTES
        || l.checkpointed_at.elapsed() >= CHECKPOINT_EVERY
        || network_error
        || result.is_err()
        || u.closing.load(Ordering::Relaxed);
    let cp = if due {
        let u3 = Arc::clone(&u);
        let (w, cp) = tokio::task::spawn_blocking(move || {
            let store = u3.store.lock().unwrap_or_else(|e| e.into_inner());
            let r = store.checkpoint_upload(&mut writer);
            (writer, r)
        })
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))?;
        writer = w;
        if cp.is_ok() {
            l.checkpointed = up.received;
            l.checkpointed_at = std::time::Instant::now();
        }
        cp
    } else {
        Ok(())
    };
    if complete {
        drop(l);
        u.uploads.lock().unwrap().remove(&id);
        cp?;
        return Ok(Json(json!({ "done": true, "offset": up.received })));
    }
    if !u.closing.load(Ordering::Relaxed) {
        l.writer = Some(writer);
    }
    cp?;
    result?;
    if network_error {
        return Err(bad("connection interrupted"));
    }
    Ok(Json(json!({ "done": false, "offset": up.received })))
}

// ---------------------------------------------------------------------------
// Raw blobs

/// One `bytes=a-b`, `bytes=a-` or `bytes=-n` range; anything else serves
/// the whole file.
fn parse_range(headers: &HeaderMap, size: u64) -> Option<Result<(u64, u64), ()>> {
    let v = headers.get(header::RANGE)?.to_str().ok()?;
    let spec = v.strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (a, b) = spec.split_once('-')?;
    let range = match (a.trim(), b.trim()) {
        ("", n) => {
            let n: u64 = n.parse().ok()?;
            if n == 0 {
                return Some(Err(()));
            }
            (size.saturating_sub(n), size.checked_sub(1)?)
        }
        (a, "") => (a.parse().ok()?, size.checked_sub(1)?),
        (a, b) => (
            a.parse().ok()?,
            b.parse::<u64>().ok()?.min(size.saturating_sub(1)),
        ),
    };
    if range.0 > range.1 || range.0 >= size {
        return Some(Err(()));
    }
    Some(Ok(range))
}

/// `GET /api/blobs/{id}`: a blob's raw ciphertext, with Range. Clients map
/// a plaintext range onto whole sealed chunks and decrypt them; the server
/// only reads bytes. Only blobs some node references are served.
pub async fn blob(
    Authed(u): Authed,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response<Body>> {
    let id = blob_id(&id)?;
    let (file, size) = with_store(&u, move |s| {
        if s.referenced_blob_len(&id)?.is_none() {
            return Err(kerosene_vault::Error::NotFound);
        }
        kerosene_vault::store::open_blob(s.blobs(), &id)
    })
    .await?;
    let etag = format!("\"{id}\"");
    let if_range_ok = headers
        .get(header::IF_RANGE)
        .is_none_or(|v| v.as_bytes() == etag.as_bytes());
    let range = if if_range_ok {
        parse_range(&headers, size)
    } else {
        None
    };
    let (status, start, end) = match range {
        None => (StatusCode::OK, 0, size.saturating_sub(1)),
        Some(Ok((a, b))) => (StatusCode::PARTIAL_CONTENT, a, b),
        Some(Err(())) => {
            let mut resp = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            resp.headers_mut().insert(
                header::CONTENT_RANGE,
                HeaderValue::from_str(&format!("bytes */{size}")).unwrap(),
            );
            return Ok(resp.map(Body::new));
        }
    };
    let length = if size == 0 { 0 } else { end - start + 1 };
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    let closing = Arc::clone(&u);
    tokio::task::spawn_blocking(move || {
        use std::os::unix::fs::FileExt;
        let mut at = start;
        let mut buf = vec![0u8; 256 * 1024];
        while at <= end && length > 0 {
            if closing.closing.load(Ordering::Relaxed) {
                let _ = tx.blocking_send(Err(std::io::Error::other("vault locked")));
                return;
            }
            let n = ((end + 1 - at) as usize).min(buf.len());
            if let Err(e) = file.read_exact_at(&mut buf[..n], at) {
                let _ = tx.blocking_send(Err(e));
                return;
            }
            if tx.blocking_send(Ok(Bytes::copy_from_slice(&buf[..n]))).is_err() {
                return; // client went away
            }
            at += n as u64;
        }
    });
    let stream =
        futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) });
    let mut resp = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, length)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::ETAG, etag)
        .body(Body::from_stream(stream))
        .expect("valid response");
    if status == StatusCode::PARTIAL_CONTENT {
        resp.headers_mut().insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&format!("bytes {start}-{end}/{size}")).unwrap(),
        );
    }
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Change events

use std::convert::Infallible;
use std::time::Duration;

use axum::response::sse::{Event, KeepAlive, Sse};
use futures_util::Stream;

/// `GET /api/events`: server-sent events. `{"kind":"changed","seq":N}`
/// after each write, so tabs fetch `/api/records?since=` their last change
/// number; `{"kind":"locked"}` at lock. Change numbers only, never data.
pub async fn events(
    State(state): State<AppState>,
    _auth: Authed,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.subscribe();
    let stream = futures_util::stream::unfold((rx, false), |(mut rx, done)| async move {
        if done {
            return None;
        }
        match rx.recv().await {
            Ok(msg) => {
                let locked = msg.contains("\"locked\"");
                Some((Ok(Event::default().data(msg)), (rx, locked)))
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                Some((Ok(Event::default().data(r#"{"kind":"resync"}"#)), (rx, false)))
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => None,
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(20)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(v: &str, size: u64) -> Option<Result<(u64, u64), ()>> {
        let mut h = HeaderMap::new();
        h.insert(header::RANGE, HeaderValue::from_str(v).unwrap());
        parse_range(&h, size)
    }

    #[test]
    fn ranges() {
        assert_eq!(range("bytes=0-99", 1000), Some(Ok((0, 99))));
        assert_eq!(range("bytes=900-", 1000), Some(Ok((900, 999))));
        assert_eq!(range("bytes=-100", 1000), Some(Ok((900, 999))));
        assert_eq!(range("bytes=-5000", 1000), Some(Ok((0, 999))));
        assert_eq!(range("bytes=990-2000", 1000), Some(Ok((990, 999))));
        assert_eq!(range("bytes=1000-", 1000), Some(Err(())));
        assert_eq!(range("bytes=5-1", 1000), Some(Err(())));
        assert_eq!(range("bytes=0-1,5-6", 1000), None);
        assert_eq!(range("items=0-1", 1000), None);
        assert_eq!(range("bytes=0-0", 0), Some(Err(())));
    }

    #[test]
    fn hex_ids() {
        assert_eq!(parse_hex16("00112233445566778899aabbccddeeff").unwrap()[15], 0xff);
        assert!(
            parse_hex16("00112233445566778899AABBCCDDEEFF").is_none(),
            "lowercase only"
        );
        assert!(parse_hex16("0011").is_none());
    }
}
