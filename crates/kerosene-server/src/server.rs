//! Listening, TLS, HTTP/1.1 and HTTP/2, routing and security middleware.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{self, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

use crate::api::{self, ApiError};
use crate::devices;
use crate::state::{AppState, Config};
use crate::{net, tls};

mod assets {
    include!(concat!(env!("OUT_DIR"), "/assets.rs"));
}

/// Settings for [`run`].
pub struct ServeOptions {
    /// The vault directory.
    pub data_dir: PathBuf,
    /// Addresses to listen on.
    pub listen: Vec<SocketAddr>,
    /// Idle time before the vault locks itself.
    pub idle_lock: Duration,
    /// Optional backup destination directory (added to Landlock).
    pub backup_dir: Option<PathBuf>,
    /// Interval between scheduled online backups (default 6 h when `backup_dir` is set).
    pub backup_every: Option<Duration>,
    /// Number of generations to keep in `backup_dir` (default 7).
    pub backup_keep: usize,
    /// Total byte quota for locked background `drop/blobs/` + `drop/staging/` (default 10 GiB).
    pub drop_quota: u64,
    /// When `Some`, start in browser setup mode with this one-time 128-bit code.
    pub setup_code: Option<zeroize::Zeroizing<[u8; 16]>>,
}

// 'wasm-unsafe-eval' lets the key worker compile its WebAssembly; it allows
// no JavaScript eval.
const CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; img-src 'self' blob: data:; \
                   media-src 'self' blob:; connect-src 'self'; font-src 'self'; object-src 'none'; \
                   frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

/// The application router, without the network layer (also used by tests).
pub fn router(state: AppState) -> Router {
    let api = Router::new()
        .route("/status", get(api::status))
        .route("/setup/check", post(api::setup_check))
        .route("/setup", post(api::setup))
        .route("/unlock/proof", post(api::unlock_proof))
        .route("/unlock/device/challenge", post(api::unlock_device_challenge))
        .route("/unlock/device", post(api::unlock_device))
        .route("/unlock/key", post(api::unlock_key))
        .route("/session/secret", get(api::session_secret))
        .route("/lock", post(api::lock))
        .route("/panic/challenge", post(api::panic_challenge))
        .route("/panic", post(api::panic))
        .route("/devices/blocked", get(api::blocked_devices))
        .route("/devices/unblock", post(api::unblock_device))
        .route(
            "/header",
            axum::routing::put(api::put_header).layer(axum::extract::DefaultBodyLimit::max(256 * 1024)),
        )
        .route("/header/current", post(api::current_header))
        .route(
            "/drop",
            get(api::list_drop)
                .post(api::post_drop)
                .layer(axum::extract::DefaultBodyLimit::max(128 * 1024)),
        )
        .route("/drop/challenge", post(api::drop_challenge))
        .route("/drop/session", post(api::drop_session))
        .route("/drop/uploads", post(api::create_drop_upload))
        .route(
            "/drop/uploads/{id}",
            get(api::get_drop_upload)
                .patch(api::patch_drop_upload)
                .delete(api::cancel_drop_upload),
        )
        .route("/drop/blobs/{id}/head", get(api::drop_blob_head))
        .route("/drop/{id}", get(api::get_drop))
        .route(
            "/drop/delete",
            post(api::delete_drop).layer(axum::extract::DefaultBodyLimit::max(1024 * 1024)),
        )
        .route("/backup/status", get(api::backup_status))
        .route("/backup/snapshot", post(api::backup_snapshot))
        .route("/backup/pending", get(api::backup_pending))
        .route(
            "/backup/pending/{counter}/records.bin",
            get(api::backup_pending_records),
        )
        .route(
            "/backup/pending/{counter}/header",
            get(api::backup_pending_header),
        )
        .route("/backup/sign", post(api::backup_sign))
        .route(
            "/devices/roster",
            get(api::get_devices_roster)
                .put(api::put_devices_roster)
                .layer(axum::extract::DefaultBodyLimit::max(512 * 1024)),
        )
        .route("/records", get(api::records))
        .route("/records.bin", get(api::records_bin))
        .route(
            "/write",
            // A move or trash of a large folder carries many records.
            post(api::write).layer(axum::extract::DefaultBodyLimit::max(256 * 1024 * 1024)),
        )
        .route("/events", get(api::events))
        .route("/storage", get(api::storage))
        .route("/uploads", get(api::list_uploads).post(api::create_upload))
        .route(
            "/uploads/{id}",
            get(api::get_upload)
                .patch(api::patch_upload)
                .delete(api::cancel_upload),
        )
        .route("/blobs/{id}", get(api::blob))
        .route("/devices", get(devices::setup))
        .fallback(|| async { ApiError(StatusCode::NOT_FOUND, "no such endpoint") })
        // Uploads stream their bodies; the limit applies to JSON and unlock.
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024));
    Router::new()
        .nest("/api", api)
        .route("/ca.crt", get(devices::ca_cert))
        .fallback(static_file)
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .with_state(state)
}

async fn static_file(req: Request) -> Response {
    let path = req.uri().path();
    // Plaintext URLs the service worker answers in the browser. One that
    // reaches the server means no service worker caught it: never answer
    // with the app's HTML, which an <img> or a download would take for
    // the file.
    if path.starts_with("/vault/") {
        return ApiError(
            StatusCode::NOT_FOUND,
            "this address is served by the page's service worker",
        )
        .into_response();
    }
    let found = assets::ASSETS.iter().find(|(p, _, _)| *p == path);
    // Unknown paths are client-side routes: serve the app.
    let (p, mime, bytes) = found
        .or_else(|| assets::ASSETS.iter().find(|(p, _, _)| *p == "/index.html"))
        .expect("index.html embedded");
    let mut resp = Response::new(Body::from(*bytes));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
    // Vite fingerprints asset names, so they never change; the page does.
    let cache = if p.starts_with("/assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    resp
}

fn host_of(req: &Request) -> Option<String> {
    let raw = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or_else(|| req.uri().host().map(str::to_owned))?;
    // Strip the port; keep IPv6 brackets out.
    let host = if let Some(rest) = raw.strip_prefix('[') {
        rest.split(']').next()?.to_owned()
    } else {
        raw.rsplit_once(':').map_or(raw.clone(), |(h, p)| {
            if p.chars().all(|c| c.is_ascii_digit()) {
                h.to_owned()
            } else {
                raw.clone()
            }
        })
    };
    Some(host.to_ascii_lowercase())
}

/// Host allow-list (DNS rebinding), CSRF checks for state-changing API
/// calls, and security headers on every response.
async fn guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let Some(host) = host_of(&req).filter(|h| state.config().allowed_hosts.contains(h)) else {
        return (StatusCode::MISDIRECTED_REQUEST, "unknown host").into_response();
    };
    let is_api = req.uri().path().starts_with("/api/");
    let unsafe_method = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if is_api && unsafe_method {
        // A cross-site form cannot set this header, and a cross-origin
        // script cannot send it without a CORS preflight we never approve.
        if req.headers().get("x-kerosene").map(|v| v.as_bytes()) != Some(b"1") {
            return ApiError(StatusCode::FORBIDDEN, "missing X-Kerosene header").into_response();
        }
        if let Some(origin) = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            let origin_host = origin.strip_prefix("https://").map(|o| {
                let o = o.trim_end_matches('/');
                if let Some(rest) = o.strip_prefix('[') {
                    rest.split(']').next().unwrap_or("").to_owned()
                } else {
                    o.rsplit_once(':').map_or(o, |(h, _)| h).to_owned()
                }
            });
            if origin_host.as_deref().map(str::to_ascii_lowercase).as_deref() != Some(host.as_str()) {
                return ApiError(StatusCode::FORBIDDEN, "cross-origin request").into_response();
            }
        }
    }
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), interest-cohort=()"),
    );
    if is_api {
        // Nothing from the API is cached: sealed records, keys in transit,
        // the session secret.
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

/// The running server's process ID, in the vault directory, for
/// `kerosene panic --local`.
pub const PID_FILE: &str = "kerosene.pid";

/// Serves until SIGINT or SIGTERM, then locks the vault and returns.
pub async fn run(opts: ServeOptions) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let tls_config = tls::server_config(&opts.data_dir)?;
    let mut allowed: HashSet<String> = tls::names(&opts.data_dir)?
        .into_iter()
        .map(|n| n.to_ascii_lowercase())
        .collect();
    for addr in &opts.listen {
        if !addr.ip().is_unspecified() {
            allowed.insert(addr.ip().to_string());
        }
    }
    let state = AppState::new_with_setup(
        Config {
            data_dir: opts.data_dir.clone(),
            allowed_hosts: allowed,
            idle_lock: opts.idle_lock,
            listen: opts.listen.clone(),
            backup_dir: opts.backup_dir.clone(),
            backup_every: opts.backup_every,
            backup_keep: opts.backup_keep.max(1),
            drop_quota: opts.drop_quota,
        },
        opts.setup_code,
    );
    if !state.in_setup_mode() {
        state.record_server_started();
    }
    let app = router(state.clone());
    let acceptor = TlsAcceptor::from(tls_config);

    for addr in &opts.listen {
        let listener = TcpListener::bind(addr).await?;
        eprintln!("listening on https://{addr}");
        tokio::spawn(accept_loop(listener, acceptor.clone(), app.clone()));
    }

    // Scheduled online backups (FORMAT.md 17): take unsigned snapshots while
    // unlocked; the next client that unlocks verifies and signs them.
    if let (Some(backup_dir), Some(every)) = (opts.backup_dir.clone(), opts.backup_every)
        && !every.is_zero()
    {
        let backup_state = state.clone();
        tokio::spawn(async move {
            let poll = every.min(Duration::from_secs(10)).max(Duration::from_millis(200));
            let mut tick = tokio::time::interval(poll);
            loop {
                tick.tick().await;
                let Some(u) = backup_state.unlocked() else {
                    continue;
                };
                if !backup_due(&backup_state, &backup_dir, every) {
                    continue;
                }
                match backup_state.take_backup_snapshot(&u).await {
                    Ok(r) if !r.already_present => {
                        eprintln!(
                            "scheduled backup snapshot #{} ({} copied, {} unchanged, {} pruned)",
                            r.counter, r.copied, r.unchanged, r.pruned
                        );
                    }
                    Ok(_) => {}
                    Err(e) => {
                        eprintln!("scheduled backup failed: {e}");
                    }
                }
            }
        });
    }

    // Idle lock.
    let idle_state = state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        loop {
            tick.tick().await;
            if let Some(u) = idle_state.unlocked()
                && idle_state.idle_for() >= idle_state.config().idle_lock
            {
                if let (Some(dir), Some(every)) =
                    (&idle_state.config().backup_dir, idle_state.config().backup_every)
                    && !every.is_zero()
                    && backup_due(&idle_state, dir, every)
                {
                    let _ = idle_state.take_backup_snapshot(&u).await;
                }
                let s = idle_state.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    s.lock_with_reason(kerosene_crypto::lock_reason::AUTO)
                })
                .await;
                eprintln!(
                    "locked after {} minutes without activity",
                    idle_state.config().idle_lock.as_secs() / 60
                );
            }
        }
    });

    // Lock before the system sleeps or hibernates.
    #[cfg(target_os = "linux")]
    tokio::spawn({
        let state = state.clone();
        async move {
            if let Err(e) = crate::sleep::watch(state).await {
                eprintln!("sleep lock unavailable ({e}); relying on the idle lock");
            }
        }
    });

    // SIGUSR1 = panic lock for a person at the server
    // (`systemctl kill -s SIGUSR1 kerosene` or `kerosene panic --local`).
    let mut usr1 = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1())?;
    tokio::spawn({
        let state = state.clone();
        async move {
            while usr1.recv().await.is_some() {
                let s = state.clone();
                let _ = tokio::task::spawn_blocking(move || s.panic_local(None)).await;
                eprintln!("panic lock (SIGUSR1)");
            }
        }
    });

    let pid_file = opts.data_dir.join(PID_FILE);
    let pid_bytes = format!("{}\n", std::process::id());
    let pid_res = kerosene_vault::fsutil::VaultOwner::from_vault_dir(&opts.data_dir)
        .map_err(|e| e.to_string())
        .and_then(|owner| {
            kerosene_vault::fsutil::write_atomic_file_owned(
                &opts.data_dir,
                PID_FILE,
                pid_bytes.as_bytes(),
                0o600,
                owner,
            )
            .map_err(|e| e.to_string())
        });
    if let Err(e) = pid_res {
        eprintln!("could not write {}: {e}", pid_file.display());
    }

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    eprintln!("shutting down: locking the vault");
    let s = state.clone();
    tokio::task::spawn_blocking(move || s.lock()).await?;
    let _ = std::fs::remove_file(&pid_file);
    Ok(())
}

fn backup_due(state: &AppState, backup_dir: &std::path::Path, every: Duration) -> bool {
    let (_, _, last_attempt) = state.backup_runtime_status();
    if let Some(t) = last_attempt {
        return t.elapsed() >= every;
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let newest_ms = kerosene_vault::list_generations(backup_dir)
        .ok()
        .and_then(|g| g.into_iter().map(|x| x.created).max());
    match newest_ms {
        None => true,
        Some(ts) => now_ms.saturating_sub(ts) >= every.as_millis() as i64,
    }
}

async fn accept_loop(listener: TcpListener, acceptor: TlsAcceptor, app: Router) {
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if !net::is_private(peer.ip()) {
            continue; // dropped before TLS: public addresses never reach the app
        }
        let _ = tcp.set_nodelay(true);
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await
            else {
                return;
            };
            let service = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                app.clone().oneshot(req.map(Body::new))
            });
            let mut builder = auto::Builder::new(TokioExecutor::new());
            builder
                .http2()
                .initial_stream_window_size(8 * 1024 * 1024)
                .initial_connection_window_size(16 * 1024 * 1024)
                .max_frame_size(1024 * 1024)
                .max_send_buf_size(4 * 1024 * 1024);
            let _ = builder.serve_connection(TokioIo::new(stream), service).await;
        });
    }
}
