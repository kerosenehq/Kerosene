//! Server state: locked or unlocked vault, sessions, live uploads.
//!
//! Unlocking takes two steps (FORMAT.md 11.3). A client proves the password
//! with `K_auth` and gets the header back with a *proven* session; it then
//! sends `K_server`, the only key the server ever holds, and the session
//! becomes *full*. A full session also gets a random secret, kept only in
//! this process's memory, under which the browser tab seals its own keys
//! for a reload. Locking wipes `K_server` (with the index), every session
//! and every secret.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kerosene_crypto::secret::SecretBuf;
use kerosene_crypto::{
    AuthTarget, BlobId, DeviceId, DeviceRole, DropKind, DropPublicKey, HybridSignature, LogEntry, LogEvent,
    PanicAction, check_sealed_drop_item, encode_log_entries, lock_reason, seal_drop, verify_drop_auth_raw,
    verify_panic_raw, verify_unlock_challenge_raw,
};
use kerosene_vault::store::{Store, UploadWriter};
use kerosene_vault::{DropBlobStore, DropBlobWriter, DropStore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::b64;
use crate::setup::{SetupCodeError, SetupState, remove_code_file, validate_setup_header};

/// Server settings.
pub struct Config {
    /// The vault directory.
    pub data_dir: PathBuf,
    /// Host header values accepted (names and addresses, no port).
    pub allowed_hosts: HashSet<String>,
    /// Lock after this long without an authenticated request.
    pub idle_lock: Duration,
    /// Addresses the server listens on (for the device-setup links).
    pub listen: Vec<std::net::SocketAddr>,
    /// Optional backup destination directory (added to Landlock).
    pub backup_dir: Option<PathBuf>,
    /// Interval between scheduled online backups (when `backup_dir` is set).
    pub backup_every: Option<Duration>,
    /// Number of backup generations to keep (default 7).
    pub backup_keep: usize,
    /// Total byte quota for locked background `drop/blobs/` + `drop/staging/` (default 10 GiB).
    pub drop_quota: u64,
}

#[derive(Default)]
struct BackupRuntime {
    last_run_ms: Option<i64>,
    last_error: Option<String>,
    last_attempt: Option<Instant>,
}

/// A drop blob upload with its writer open in memory (lives across locked/unlocked states).
pub struct LiveDropUpload {
    /// The staging file writer; `None` until the first PATCH.
    pub writer: Option<DropBlobWriter>,
    /// Bytes durable at the last checkpoint.
    pub checkpointed: u64,
    /// When that checkpoint happened.
    pub checkpointed_at: Instant,
}

impl Default for LiveDropUpload {
    fn default() -> Self {
        LiveDropUpload {
            writer: None,
            checkpointed: 0,
            checkpointed_at: Instant::now(),
        }
    }
}

struct DropSession {
    device_id: DeviceId,
    expires_at: Instant,
}

/// An upload with its writer, if one is open in memory.
pub struct LiveUpload {
    /// The staging file writer; `None` until the first PATCH.
    pub writer: Option<UploadWriter>,
    /// Bytes durable at the last checkpoint.
    pub checkpointed: u64,
    /// When that checkpoint happened.
    pub checkpointed_at: Instant,
}

impl Default for LiveUpload {
    fn default() -> Self {
        LiveUpload {
            writer: None,
            checkpointed: 0,
            checkpointed_at: Instant::now(),
        }
    }
}

/// Opens the index. After a lock, a request still finishing keeps the old one
/// open, and closing it syncs the disk: a quick unlock waits for that, while
/// `wanted`.
fn open_store(dir: &Path, key: &[u8], wanted: impl Fn() -> bool) -> kerosene_vault::Result<Store> {
    let give_up = Instant::now() + CLOSE_WAIT;
    loop {
        match Store::open(dir, key) {
            Err(kerosene_vault::Error::Busy) if Instant::now() < give_up && wanted() => {
                std::thread::sleep(Duration::from_millis(50));
            }
            opened => return opened,
        }
    }
}

/// Everything that exists only while the vault is unlocked.
pub struct Unlocked {
    /// The server side of the vault (the index under `K_server`). Short
    /// critical sections only.
    pub store: Mutex<Store>,
    /// Uploads with an open writer.
    pub uploads: Mutex<HashMap<BlobId, Arc<tokio::sync::Mutex<LiveUpload>>>>,
    /// Set when the vault is being locked; long transfers stop.
    pub closing: AtomicBool,
}

#[derive(Clone, Copy)]
enum UnlockMethod {
    Password,
    Recovery,
    Device(DeviceId),
    Hw2fa,
}

impl UnlockMethod {
    fn device_id(self) -> Option<DeviceId> {
        match self {
            UnlockMethod::Device(id) => Some(id),
            _ => None,
        }
    }

    fn log_entry(self, time: i64) -> LogEntry {
        match self {
            UnlockMethod::Password => LogEntry {
                time,
                event: LogEvent::UnlockPassword,
                device_id: [0; 16],
                detail: 0,
            },
            UnlockMethod::Recovery => LogEntry {
                time,
                event: LogEvent::UnlockRecovery,
                device_id: [0; 16],
                detail: 0,
            },
            UnlockMethod::Device(id) => LogEntry {
                time,
                event: LogEvent::UnlockDevice,
                device_id: *id.as_bytes(),
                detail: 0,
            },
            UnlockMethod::Hw2fa => LogEntry {
                time,
                event: LogEvent::Unlock2fa,
                device_id: [0; 16],
                detail: 0,
            },
        }
    }
}

enum Session {
    /// The password, recovery key or PQ device was proven; `K_server` not sent yet.
    Proven { since: Instant, method: UnlockMethod },
    /// Unlocked; the tab's reload secret and optional unlocking device ID.
    Full {
        secret: Zeroizing<[u8; 32]>,
        device_id: Option<DeviceId>,
    },
}

/// Coalesces failed unlock attempts and buffers events in RAM while they
/// cannot be sealed into the drop box.
#[derive(Default)]
struct DropLogger {
    pending_failures: u64,
    last_failure_flush: Option<Instant>,
    pending_events: Vec<LogEntry>,
    overflow_count: u64,
}

const DROP_FAILURE_COALESCE: Duration = Duration::from_secs(60);
const MAX_PENDING_EVENTS: usize = 64;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

struct PendingChallenge {
    device_id: DeviceId,
    since: Instant,
}

/// A proven session must send `K_server` within this time.
const PROVEN_FOR: Duration = Duration::from_secs(120);
/// An unlock waits this long for a locked vault to finish closing.
const CLOSE_WAIT: Duration = Duration::from_secs(10);
/// A device unlock challenge expires after this time.
const CHALLENGE_FOR: Duration = Duration::from_secs(30);
/// Maximum concurrent pending device challenges in RAM.
const MAX_CHALLENGES: usize = 64;
/// A panic challenge expires after this time (FORMAT.md 13.6).
const PANIC_CHALLENGE_FOR: Duration = Duration::from_secs(60);
/// A locked drop-upload session token expires after 1 hour (FORMAT.md 16.5).
const DROP_SESSION_TTL: Duration = Duration::from_secs(3600);
/// Maximum concurrent drop-upload sessions in RAM.
const MAX_DROP_SESSIONS: usize = 64;
/// Per-device sliding window for locked drop-upload requests.
const DROP_RATE_WINDOW: Duration = Duration::from_secs(600);
/// Maximum locked drop-upload API operations per device within [`DROP_RATE_WINDOW`].
const DROP_RATE_MAX_OPS: usize = 600;

struct Limiter {
    failures: u32,
    next_allowed: Instant,
}

/// Why an unlock step failed.
pub enum UnlockError {
    /// Wrong password or recovery key.
    BadCredentials,
    /// Too many failures; retry after this many seconds.
    TooSoon(u64),
    /// No proven session, or it expired.
    NotProven,
    /// The key does not open the index.
    WrongKey,
    /// A well-formed request the server will not carry out (fixed text).
    Refused(&'static str),
    /// Anything else (no names inside).
    Other(String),
}

/// Why `POST /api/setup` failed.
pub enum SetupSubmitError {
    NotInSetupMode,
    TooSoon(u64),
    WrongCode,
    BadRequest(&'static str),
    Store(kerosene_vault::Error),
}

/// Shared server state.
#[derive(Clone)]
pub struct AppState(Arc<Inner>);

struct Inner {
    config: Config,
    in_setup: AtomicBool,
    setup: tokio::sync::Mutex<SetupState>,
    unlocked: RwLock<Option<Arc<Unlocked>>>,
    sessions: Mutex<HashMap<[u8; 32], Session>>,
    challenges: Mutex<HashMap<[u8; 32], PendingChallenge>>,
    /// Panic challenges: kept apart from unlock challenges, so unlock
    /// traffic cannot evict them and a lock does not cancel them.
    panic_challenges: Mutex<HashMap<[u8; 32], PendingChallenge>>,
    /// Drop-session challenges (`role = 3` uploaders, kept apart from unlock/panic).
    drop_challenges: Mutex<HashMap<[u8; 32], PendingChallenge>>,
    /// Active 1-hour locked drop-upload tokens (NEVER accepted by `Authed`).
    drop_sessions: Mutex<HashMap<[u8; 32], DropSession>>,
    /// Open writers for resumable locked drop blob uploads (`drop/staging/`).
    drop_uploads: Mutex<HashMap<BlobId, Arc<tokio::sync::Mutex<LiveDropUpload>>>>,
    /// Per-device rate limiter timestamps for locked drop uploads.
    drop_rate: Mutex<HashMap<DeviceId, VecDeque<Instant>>>,
    /// Set by panic lock-all to pause new locked drop uploads until the next unlock.
    drop_paused: AtomicBool,
    limiter: tokio::sync::Mutex<Limiter>,
    last_activity: Mutex<Instant>,
    events: tokio::sync::broadcast::Sender<String>,
    drop_logger: Mutex<DropLogger>,
    backup_lock: Arc<tokio::sync::Mutex<()>>,
    backup_runtime: Mutex<BackupRuntime>,
}

/// Whether the auth table lists the device as an uploader.
fn lists_uploader(table: &[kerosene_vault::DeviceAuthEntry], id: &DeviceId) -> bool {
    table
        .iter()
        .any(|e| e.device_id == *id && e.role == DeviceRole::Uploader)
}

fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

impl AppState {
    /// A locked server (normal mode, vault already exists).
    pub fn new(config: Config) -> Self {
        Self::new_with_setup(config, None)
    }

    /// A server in setup mode when `setup_code` is `Some`, or a normal locked
    /// server when `None`.
    pub fn new_with_setup(config: Config, setup_code: Option<Zeroizing<[u8; 16]>>) -> Self {
        let in_setup = setup_code.is_some();
        let setup_state = match setup_code {
            Some(code) => SetupState::active(code),
            None => SetupState::Done,
        };
        AppState(Arc::new(Inner {
            config,
            in_setup: AtomicBool::new(in_setup),
            setup: tokio::sync::Mutex::new(setup_state),
            unlocked: RwLock::new(None),
            sessions: Mutex::new(HashMap::new()),
            challenges: Mutex::new(HashMap::new()),
            panic_challenges: Mutex::new(HashMap::new()),
            drop_challenges: Mutex::new(HashMap::new()),
            drop_sessions: Mutex::new(HashMap::new()),
            drop_uploads: Mutex::new(HashMap::new()),
            drop_rate: Mutex::new(HashMap::new()),
            drop_paused: AtomicBool::new(false),
            limiter: tokio::sync::Mutex::new(Limiter {
                failures: 0,
                next_allowed: Instant::now(),
            }),
            last_activity: Mutex::new(Instant::now()),
            events: tokio::sync::broadcast::channel(256).0,
            drop_logger: Mutex::new(DropLogger::default()),
            backup_lock: Arc::new(tokio::sync::Mutex::new(())),
            backup_runtime: Mutex::new(BackupRuntime::default()),
        }))
    }

    /// True while the server is in browser setup mode (no vault exists yet).
    pub fn in_setup_mode(&self) -> bool {
        self.0.in_setup.load(Ordering::Acquire)
    }

    /// Checks a setup code without consuming it, enforcing constant-time
    /// comparison and the 2-second slowdown after 5 failures.
    pub async fn check_setup_code(&self, candidate: &[u8; 16]) -> Result<(), SetupCodeError> {
        let mut st = self.0.setup.lock().await;
        st.verify_code(candidate, Instant::now())
    }

    /// Atomically verifies the setup code, creates the vault and applies the
    /// initial write (`Store::create_setup_vault`, writing `vault.header` last
    /// as the crash-safety commit point), deletes `setup-code`, and leaves
    /// setup mode in the locked state.
    ///
    /// If any step fails before commit, newly created vault artifacts are
    /// rolled back so the directory stays cleanly in setup mode.
    pub async fn complete_setup(
        &self,
        candidate: &[u8; 16],
        server_key: SecretBuf,
        header_bytes: Vec<u8>,
        write_bytes: Vec<u8>,
    ) -> Result<String, SetupSubmitError> {
        let mut st = self.0.setup.lock().await;
        match st.verify_code(candidate, Instant::now()) {
            Ok(()) => {}
            Err(SetupCodeError::NotInSetupMode) => return Err(SetupSubmitError::NotInSetupMode),
            Err(SetupCodeError::TooSoon(s)) => return Err(SetupSubmitError::TooSoon(s)),
            Err(SetupCodeError::WrongCode) => return Err(SetupSubmitError::WrongCode),
        }
        let header = kerosene_crypto::VaultHeader::parse(&header_bytes)
            .map_err(|_| SetupSubmitError::BadRequest("malformed vault header"))?;
        validate_setup_header(&header).map_err(SetupSubmitError::BadRequest)?;
        let first_write =
            crate::api::parse_write_bytes(&write_bytes).map_err(SetupSubmitError::BadRequest)?;
        if first_write.base_seq != 0
            || !first_write.deletes.is_empty()
            || first_write.upserts.len() != 2
            || first_write.state.is_empty()
            || first_write
                .upserts
                .iter()
                .any(|u| u.blob.is_some() || !u.derivatives.is_empty() || u.needs_media)
        {
            return Err(SetupSubmitError::BadRequest(
                "initial write must create only the two root folders at base_seq 0",
            ));
        }

        let params_b64 = header
            .public_params()
            .map(|p| b64::encode(&p.to_bytes()))
            .ok_or(SetupSubmitError::BadRequest("header missing password slot"))?;
        let dir = self.0.config.data_dir.clone();
        let res = tokio::task::spawn_blocking(move || -> kerosene_vault::Result<()> {
            if dir.join("vault.header").exists() {
                return Err(kerosene_vault::Error::NotEmpty);
            }
            Store::create_setup_vault(&dir, &header, server_key.as_slice(), &first_write)?;
            // Leave the server locked; the browser now unlocks via the normal two-step flow.
            remove_code_file(&dir);
            Ok(())
        })
        .await
        .map_err(|_| SetupSubmitError::Store(kerosene_vault::Error::Corrupt("setup task panicked")))?;

        match res {
            Ok(()) => {
                st.mark_done();
                self.0.in_setup.store(false, Ordering::Release);
                Ok(params_b64)
            }
            Err(e) => Err(SetupSubmitError::Store(e)),
        }
    }

    /// Last backup timestamp (Unix ms), last error summary, and last attempt instant.
    pub fn backup_runtime_status(&self) -> (Option<i64>, Option<String>, Option<Instant>) {
        let rt = self.0.backup_runtime.lock().unwrap_or_else(|e| e.into_inner());
        (rt.last_run_ms, rt.last_error.clone(), rt.last_attempt)
    }

    /// Takes an online backup snapshot into the configured `--backup-dir`
    /// while serialized against concurrent snapshots. Logs `BackupTaken` or
    /// `BackupFailed` into the drop box.
    pub async fn take_backup_snapshot(
        &self,
        u: &Arc<Unlocked>,
    ) -> Result<kerosene_vault::BackupReport, kerosene_vault::Error> {
        let Some(dir) = self.0.config.backup_dir.clone() else {
            return Err(kerosene_vault::Error::Refused(
                "backups are not configured on this server",
            ));
        };
        let keep = self.0.config.backup_keep.max(1);
        let _guard = self.0.backup_lock.lock().await;
        let u2 = Arc::clone(u);
        let res = tokio::task::spawn_blocking(move || {
            kerosene_vault::backup_store_online(&u2.store, &dir, keep, &mut |_| {})
        })
        .await
        .map_err(|_| kerosene_vault::Error::Corrupt("backup task panicked"))?;

        let now = now_ms();
        match res {
            Ok(report) => {
                {
                    let mut rt = self.0.backup_runtime.lock().unwrap_or_else(|e| e.into_inner());
                    rt.last_run_ms = Some(now);
                    rt.last_error = None;
                    rt.last_attempt = Some(Instant::now());
                }
                if !report.already_present {
                    self.record_event(LogEntry {
                        time: now,
                        event: LogEvent::BackupTaken,
                        device_id: [0; 16],
                        detail: report.counter,
                    });
                }
                Ok(report)
            }
            Err(e) => {
                {
                    let mut rt = self.0.backup_runtime.lock().unwrap_or_else(|e| e.into_inner());
                    rt.last_error = Some(e.to_string());
                    rt.last_attempt = Some(Instant::now());
                }
                self.record_event(LogEntry {
                    time: now,
                    event: LogEvent::BackupFailed,
                    device_id: [0; 16],
                    detail: 0,
                });
                Err(e)
            }
        }
    }

    /// Attaches a client-produced hybrid signature to a pending backup
    /// snapshot, serialized under `backup_lock` so it never collides with a
    /// concurrent scheduled snapshot's `vault.lock`.
    pub async fn sign_backup_generation(
        &self,
        u: &Arc<Unlocked>,
        counter: u64,
        state_digest: [u8; 32],
        signature: kerosene_crypto::HybridSignature,
    ) -> Result<(), kerosene_vault::Error> {
        let Some(dir) = self.0.config.backup_dir.clone() else {
            return Err(kerosene_vault::Error::Refused(
                "backups are not configured on this server",
            ));
        };
        let vk = {
            let store = u.store.lock().unwrap_or_else(|e| e.into_inner());
            store
                .header()
                .vault_sign_key()
                .ok_or(kerosene_vault::Error::Refused(
                    "vault signing key not installed yet",
                ))?
        };
        let _guard = self.0.backup_lock.lock().await;
        tokio::task::spawn_blocking(move || {
            kerosene_vault::sign_pending_generation(&dir, counter, state_digest, &signature, &vk)
        })
        .await
        .map_err(|_| kerosene_vault::Error::Corrupt("backup sign task panicked"))??;
        self.record_event(LogEntry {
            time: now_ms(),
            event: LogEvent::BackupSigned,
            device_id: [0; 16],
            detail: counter,
        });
        Ok(())
    }

    /// Settings.
    pub fn config(&self) -> &Config {
        &self.0.config
    }

    /// The unlocked vault, if any.
    pub fn unlocked(&self) -> Option<Arc<Unlocked>> {
        self.0.unlocked.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// True while the session, proven or full, has not been ended.
    fn session_exists(&self, h: &[u8; 32]) -> bool {
        self.0.sessions.lock().unwrap().contains_key(h)
    }

    /// True if `token` is a full session.
    pub fn has_session(&self, token: &str) -> bool {
        matches!(
            self.0.sessions.lock().unwrap().get(&token_hash(token)),
            Some(Session::Full { .. })
        )
    }

    /// The reload secret of a full session.
    pub fn session_secret(&self, token: &str) -> Option<Zeroizing<[u8; 32]>> {
        match self.0.sessions.lock().unwrap().get(&token_hash(token)) {
            Some(Session::Full { secret, .. }) => Some(secret.clone()),
            _ => None,
        }
    }

    /// Terminates every active or proven session (including locked drop-upload
    /// sessions) belonging to any device in `revoked`.
    pub fn revoke_device_sessions(&self, revoked: &[DeviceId]) {
        if !revoked.is_empty() {
            self.end_device_sessions(|id| revoked.contains(id));
        }
    }

    /// Terminates the sessions of every device that is not enrolled on disk,
    /// for a revocation that failed: it may have replaced the header first.
    /// If the files cannot be read, no device counts as enrolled. The caller
    /// holds the store, so that no device is enrolled in the meantime.
    pub fn end_unenrolled_sessions(&self) {
        let header = kerosene_vault::read_header(&self.0.config.data_dir);
        let auth = kerosene_vault::read_auth_table(&self.0.config.data_dir).unwrap_or_default();
        self.end_device_sessions(|id| {
            !header.as_ref().is_ok_and(|h| h.has_device_slot(id)) && !lists_uploader(&auth, id)
        });
    }

    fn end_device_sessions(&self, ended: impl Fn(&DeviceId) -> bool) {
        self.0.sessions.lock().unwrap().retain(|_, s| {
            let dev = match s {
                Session::Proven { method, .. } => method.device_id(),
                Session::Full { device_id, .. } => *device_id,
            };
            !dev.is_some_and(|d| ended(&d))
        });
        self.0
            .challenges
            .lock()
            .unwrap()
            .retain(|_, c| !ended(&c.device_id));
        self.0
            .drop_sessions
            .lock()
            .unwrap()
            .retain(|_, s| !ended(&s.device_id));
        self.0
            .drop_challenges
            .lock()
            .unwrap()
            .retain(|_, c| !ended(&c.device_id));
    }

    /// Tells every open tab the vault reached change number `seq`.
    pub fn notify(&self, seq: u64) {
        let _ = self
            .0
            .events
            .send(serde_json::json!({ "kind": "changed", "seq": seq }).to_string());
    }

    /// A receiver for change events.
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<String> {
        self.0.events.subscribe()
    }

    /// Records activity (resets the idle timer).
    pub fn touch(&self) {
        *self.0.last_activity.lock().unwrap() = Instant::now();
    }

    /// Time since the last authenticated request.
    pub fn idle_for(&self) -> Duration {
        self.0.last_activity.lock().unwrap().elapsed()
    }

    /// The header as stored: from the open store, else from disk.
    pub fn header(&self) -> Result<kerosene_crypto::VaultHeader, kerosene_vault::Error> {
        match self.unlocked() {
            Some(u) => Ok(u.store.lock().unwrap().header().clone()),
            None => kerosene_vault::read_header(&self.0.config.data_dir),
        }
    }

    fn drop_target(&self) -> Option<([u8; 16], DropPublicKey)> {
        let h = self.header().ok()?;
        let dk = h.drop_key()?;
        Some((h.vault_id(), dk))
    }

    fn write_drop_batch(
        &self,
        vault_id: &[u8; 16],
        dk: &DropPublicKey,
        dl: &mut DropLogger,
        entries: &[LogEntry],
    ) -> bool {
        self.write_drop_kind(vault_id, dk, dl, DropKind::ServerEvent, entries)
    }

    fn write_drop_kind(
        &self,
        vault_id: &[u8; 16],
        dk: &DropPublicKey,
        dl: &mut DropLogger,
        kind: DropKind,
        entries: &[LogEntry],
    ) -> bool {
        if entries.is_empty() {
            return true;
        }
        let Ok(payload) = encode_log_entries(entries) else {
            return false;
        };
        let Ok(item) = seal_drop(&mut kerosene_vault::os_rng(), vault_id, dk, kind, &payload) else {
            return false;
        };
        let store = DropStore::new(&self.0.config.data_dir);
        store
            .put_or_overflow(&item, &mut dl.overflow_count, |ov_count| {
                let ov_entry = LogEntry {
                    time: now_ms(),
                    event: LogEvent::DropOverflow,
                    device_id: [0; 16],
                    detail: ov_count,
                };
                let p = encode_log_entries(&[ov_entry])?;
                Ok(seal_drop(
                    &mut kerosene_vault::os_rng(),
                    vault_id,
                    dk,
                    DropKind::ServerEvent,
                    &p,
                )?)
            })
            .is_ok()
    }

    /// Records a server startup event in the drop box (or buffers it in RAM
    /// if it cannot be written).
    pub fn record_server_started(&self) {
        self.record_event(LogEntry {
            time: now_ms(),
            event: LogEvent::ServerStarted,
            device_id: [0; 16],
            detail: 0,
        });
    }

    /// Records a single server-side event in the drop box.
    pub fn record_event(&self, entry: LogEntry) {
        let target = self.drop_target();
        let mut dl = self.0.drop_logger.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((vault_id, dk)) = target {
            let mut batch = Vec::with_capacity(dl.pending_events.len() + 1);
            batch.extend_from_slice(&dl.pending_events);
            batch.push(entry);
            if self.write_drop_batch(&vault_id, &dk, &mut dl, &batch) {
                dl.pending_events.clear();
                return;
            }
        }
        if dl.pending_events.len() < MAX_PENDING_EVENTS {
            dl.pending_events.push(entry);
        }
    }

    /// Counts a failed unlock attempt in memory and flushes at most once every
    /// 60 seconds (or immediately on the next unlock / shutdown).
    fn record_failed_unlock(&self) {
        let target = self.drop_target();
        let mut dl = self.0.drop_logger.lock().unwrap_or_else(|e| e.into_inner());
        dl.pending_failures = dl.pending_failures.saturating_add(1);
        let due = dl
            .last_failure_flush
            .is_none_or(|t| t.elapsed() >= DROP_FAILURE_COALESCE);
        if due && let Some((vault_id, dk)) = target {
            let entry = LogEntry {
                time: now_ms(),
                event: LogEvent::FailedUnlocks,
                device_id: [0; 16],
                detail: dl.pending_failures,
            };
            if self.write_drop_batch(&vault_id, &dk, &mut dl, &[entry]) {
                dl.pending_failures = 0;
                dl.last_failure_flush = Some(Instant::now());
            }
        }
    }

    /// Flushes buffered events, the coalesced failed-unlock count and then
    /// `entry` (an unlock or a lock) as one drop item; buffers `entry` with
    /// the rest while the header has no drop key.
    fn flush_with(&self, entry: LogEntry) {
        if self.drop_target().is_none() {
            let mut dl = self.0.drop_logger.lock().unwrap_or_else(|e| e.into_inner());
            if dl.pending_events.len() < MAX_PENDING_EVENTS {
                dl.pending_events.push(entry);
            }
            return;
        }
        self.flush_drop_then(Some(entry));
    }

    /// Flushes any buffered events and coalesced failed-unlock counts to
    /// `drop/` if the vault header has slot 7.
    pub fn flush_drop(&self) {
        self.flush_drop_then(None);
    }

    fn flush_drop_then(&self, last: Option<LogEntry>) {
        let Some((vault_id, dk)) = self.drop_target() else {
            return;
        };
        let mut dl = self.0.drop_logger.lock().unwrap_or_else(|e| e.into_inner());
        let had_failures = dl.pending_failures > 0;
        let mut batch = Vec::with_capacity(dl.pending_events.len() + 2);
        batch.extend_from_slice(&dl.pending_events);
        if had_failures {
            // The attempts came before the unlock or lock that flushes them.
            batch.push(LogEntry {
                time: last.map_or_else(now_ms, |e| e.time),
                event: LogEvent::FailedUnlocks,
                device_id: [0; 16],
                detail: dl.pending_failures,
            });
        }
        batch.extend(last);
        if batch.is_empty() {
            return;
        }
        if self.write_drop_batch(&vault_id, &dk, &mut dl, &batch) {
            dl.pending_events.clear();
            if had_failures {
                dl.pending_failures = 0;
                dl.last_failure_flush = Some(Instant::now());
            }
        } else if let Some(e) = last
            && dl.pending_events.len() < MAX_PENDING_EVENTS
        {
            dl.pending_events.push(e);
        }
    }

    async fn backoff(&self, limiter: &mut Limiter) {
        limiter.failures = limiter.failures.saturating_add(1);
        let delay = 1u64 << (limiter.failures - 1).min(6);
        limiter.next_allowed = Instant::now() + Duration::from_secs(delay.min(60));
    }

    /// Step 1: checks `auth` (`K_auth`) against the verifier slot for
    /// `target`. On success returns a proven session token and the header.
    /// Attempts run one at a time, with a delay that doubles after each
    /// failure, up to a minute.
    pub async fn prove(&self, target: AuthTarget, auth: &[u8]) -> Result<(String, Vec<u8>), UnlockError> {
        let mut limiter = self.0.limiter.lock().await;
        let now = Instant::now();
        if now < limiter.next_allowed {
            self.record_failed_unlock();
            return Err(UnlockError::TooSoon((limiter.next_allowed - now).as_secs() + 1));
        }
        let header = self.header().map_err(|e| UnlockError::Other(e.to_string()))?;
        if !header.has_verifier(AuthTarget::Password) {
            return Err(UnlockError::Refused(
                "the vault header is missing its password verifier",
            ));
        }
        if !header.check_auth(target, auth) {
            self.backoff(&mut limiter).await;
            self.record_failed_unlock();
            return Err(UnlockError::BadCredentials);
        }
        limiter.failures = 0;
        let method = match target {
            AuthTarget::Password if header.has_hw_factor() => UnlockMethod::Hw2fa,
            AuthTarget::Password => UnlockMethod::Password,
            AuthTarget::Recovery => UnlockMethod::Recovery,
        };
        let token = new_token();
        self.0.sessions.lock().unwrap().insert(
            token_hash(&token),
            Session::Proven {
                since: Instant::now(),
                method,
            },
        );
        Ok((token, header.to_bytes().as_bytes().to_vec()))
    }

    /// Device unlock step 1a: issues a single-use 32-byte challenge for an
    /// enrolled unlock-capable device (FORMAT.md 13.6).
    pub async fn device_challenge(&self, device_id: DeviceId) -> Result<([u8; 32], [u8; 16]), UnlockError> {
        let mut limiter = self.0.limiter.lock().await;
        let now = Instant::now();
        if now < limiter.next_allowed {
            self.record_failed_unlock();
            return Err(UnlockError::TooSoon((limiter.next_allowed - now).as_secs() + 1));
        }
        let header = self.header().map_err(|e| UnlockError::Other(e.to_string()))?;
        if !header.has_verifier(AuthTarget::Password) {
            return Err(UnlockError::Refused(
                "the vault header is missing its password verifier",
            ));
        }
        let auth_table = kerosene_vault::read_auth_table(&self.0.config.data_dir)
            .map_err(|e| UnlockError::Other(e.to_string()))?;
        let blocked = self.blocked().map_err(|e| UnlockError::Other(e.to_string()))?;
        let enrolled = header.has_device_slot(&device_id)
            && auth_table
                .iter()
                .any(|e| e.device_id == device_id && e.role != DeviceRole::Uploader)
            && !blocked.contains(&device_id);
        if !enrolled {
            self.backoff(&mut limiter).await;
            self.record_failed_unlock();
            return Err(UnlockError::BadCredentials);
        }
        let mut challenge = [0u8; 32];
        rand_core::Rng::fill_bytes(&mut kerosene_vault::os_rng(), &mut challenge);
        let mut map = self.0.challenges.lock().unwrap();
        map.retain(|_, c| c.since.elapsed() < CHALLENGE_FOR);
        if map.len() >= MAX_CHALLENGES
            && let Some(oldest) = map.iter().min_by_key(|(_, c)| c.since).map(|(k, _)| *k)
        {
            map.remove(&oldest);
        }
        map.insert(
            challenge,
            PendingChallenge {
                device_id,
                since: Instant::now(),
            },
        );
        Ok((challenge, header.vault_id()))
    }

    /// Device unlock step 1b: verifies a hybrid Ed25519 + ML-DSA-65 signature
    /// over the single-use challenge and returns a proven session token,
    /// `vault.header` and `vault.roster`.
    pub async fn prove_device(
        &self,
        device_id: DeviceId,
        challenge: &[u8; 32],
        sig: &HybridSignature,
    ) -> Result<(String, Vec<u8>, Option<Vec<u8>>), UnlockError> {
        let mut limiter = self.0.limiter.lock().await;
        let now = Instant::now();
        if now < limiter.next_allowed {
            self.record_failed_unlock();
            return Err(UnlockError::TooSoon((limiter.next_allowed - now).as_secs() + 1));
        }
        let pending = self.0.challenges.lock().unwrap().remove(challenge);
        let valid_challenge =
            pending.is_some_and(|p| p.device_id == device_id && p.since.elapsed() < CHALLENGE_FOR);
        if !valid_challenge {
            self.backoff(&mut limiter).await;
            self.record_failed_unlock();
            return Err(UnlockError::BadCredentials);
        }
        let header = self.header().map_err(|e| UnlockError::Other(e.to_string()))?;
        if !header.has_verifier(AuthTarget::Password) {
            return Err(UnlockError::Refused(
                "the vault header is missing its password verifier",
            ));
        }
        let auth_table = kerosene_vault::read_auth_table(&self.0.config.data_dir)
            .map_err(|e| UnlockError::Other(e.to_string()))?;
        let blocked = self.blocked().map_err(|e| UnlockError::Other(e.to_string()))?;
        let Some(entry) = auth_table.into_iter().find(|e| e.device_id == device_id) else {
            self.backoff(&mut limiter).await;
            self.record_failed_unlock();
            return Err(UnlockError::BadCredentials);
        };
        if entry.role == DeviceRole::Uploader
            || !header.has_device_slot(&device_id)
            || blocked.contains(&device_id)
            || verify_unlock_challenge_raw(
                &entry.pk_ed,
                &entry.pk_mldsa,
                &header.vault_id(),
                &device_id,
                challenge,
                sig,
            )
            .is_err()
        {
            self.backoff(&mut limiter).await;
            self.record_failed_unlock();
            return Err(UnlockError::BadCredentials);
        }
        let roster = kerosene_vault::read_roster(&self.0.config.data_dir)
            .map_err(|e| UnlockError::Other(e.to_string()))?;
        limiter.failures = 0;
        let token = new_token();
        self.0.sessions.lock().unwrap().insert(
            token_hash(&token),
            Session::Proven {
                since: Instant::now(),
                method: UnlockMethod::Device(device_id),
            },
        );
        Ok((token, header.to_bytes().as_bytes().to_vec(), roster))
    }

    /// Step 2: a proven session sends `K_server`. The first opens the
    /// index; later ones must match it. The session becomes full, unless a
    /// lock, a panic or a revocation ended it in the meantime.
    pub async fn open(&self, token: &str, key: SecretBuf) -> Result<(), UnlockError> {
        let h = token_hash(token);
        let method = match self.0.sessions.lock().unwrap().get(&h) {
            Some(Session::Proven { since, method }) if since.elapsed() < PROVEN_FOR => *method,
            _ => return Err(UnlockError::NotProven),
        };
        let ended = UnlockError::Refused("locked again during the unlock");
        let mut limiter = self.0.limiter.lock().await;
        let opened = match self.unlocked() {
            Some(u) => {
                if !u.store.lock().unwrap().key_matches(key.as_slice()) {
                    self.backoff(&mut limiter).await;
                    self.record_failed_unlock();
                    return Err(UnlockError::WrongKey);
                }
                None
            }
            None => {
                let state = self.clone();
                let opened = tokio::task::spawn_blocking(move || {
                    open_store(&state.0.config.data_dir, key.as_slice(), || {
                        state.session_exists(&h)
                    })
                })
                .await
                .map_err(|e| UnlockError::Other(e.to_string()))?;
                let store = match opened {
                    Ok(s) => s,
                    Err(kerosene_vault::Error::WrongIndexKey) => {
                        self.backoff(&mut limiter).await;
                        self.record_failed_unlock();
                        return Err(UnlockError::WrongKey);
                    }
                    Err(_) if !self.session_exists(&h) => return Err(ended),
                    Err(e) => return Err(UnlockError::Other(e.to_string())),
                };
                Some(Arc::new(Unlocked {
                    store: Mutex::new(store),
                    uploads: Mutex::new(HashMap::new()),
                    closing: AtomicBool::new(false),
                }))
            }
        };
        let mut secret = Zeroizing::new([0u8; 32]);
        rand_core::Rng::fill_bytes(&mut kerosene_vault::os_rng(), &mut secret[..]);
        {
            // A lock ends the sessions before it closes the vault. Under the
            // same mutex, it comes either before this and refuses the unlock,
            // or after it and closes the vault again.
            let mut sessions = self.0.sessions.lock().unwrap();
            if !sessions.contains_key(&h) {
                return Err(ended);
            }
            // The device may have proven itself just before it was revoked or
            // a panic blocked it. The header file, not the store: a revocation
            // holds the store while it writes.
            if let Some(id) = method.device_id() {
                let other = |e: kerosene_vault::Error| UnlockError::Other(e.to_string());
                let header = kerosene_vault::read_header(&self.0.config.data_dir).map_err(other)?;
                if !header.has_device_slot(&id) || self.blocked().map_err(other)?.contains(&id) {
                    sessions.remove(&h);
                    return Err(UnlockError::BadCredentials);
                }
            }
            if let Some(opened) = opened {
                *self.0.unlocked.write().unwrap() = Some(opened);
            }
            sessions.insert(
                h,
                Session::Full {
                    secret,
                    device_id: method.device_id(),
                },
            );
            self.0.drop_paused.store(false, Ordering::SeqCst);
        }
        drop(limiter);
        self.touch();
        // Flush any coalesced failed attempts together with the unlock, in
        // one drop item, so the unlocking client sees the exact count.
        self.flush_with(method.log_entry(now_ms()));
        Ok(())
    }

    /// Device IDs currently blocked by a panic lock.
    pub fn blocked(&self) -> Result<Vec<DeviceId>, kerosene_vault::Error> {
        kerosene_vault::read_blocked(&self.0.config.data_dir)
    }

    /// Lifts a block after a key holder chose to keep the device.
    pub fn unblock(&self, device_id: DeviceId) -> Result<bool, kerosene_vault::Error> {
        let gone = kerosene_vault::remove_blocked(&self.0.config.data_dir, &[device_id])?;
        if gone.is_empty() {
            return Ok(false);
        }
        self.record_event(LogEntry {
            time: now_ms(),
            event: LogEvent::DeviceUnblocked,
            device_id: *device_id.as_bytes(),
            detail: 0,
        });
        Ok(true)
    }

    /// Panic step 1: a single-use 32-byte challenge for an enrolled,
    /// unblocked device (FORMAT.md 13.6). Works while locked. Panic does not
    /// wait on the unlock back-off, so a password guesser cannot delay it;
    /// a refusal still counts as a failed unlock in the activity log.
    pub fn panic_challenge(&self, device_id: DeviceId) -> Result<([u8; 32], [u8; 16]), UnlockError> {
        let header = self.header().map_err(|e| UnlockError::Other(e.to_string()))?;
        let auth_table = kerosene_vault::read_auth_table(&self.0.config.data_dir)
            .map_err(|e| UnlockError::Other(e.to_string()))?;
        let blocked = self.blocked().map_err(|e| UnlockError::Other(e.to_string()))?;
        let enrolled = header.has_device_slot(&device_id)
            && auth_table
                .iter()
                .any(|e| e.device_id == device_id && e.role != DeviceRole::Uploader)
            && !blocked.contains(&device_id);
        if !enrolled {
            self.record_failed_unlock();
            return Err(UnlockError::BadCredentials);
        }
        let mut challenge = [0u8; 32];
        rand_core::Rng::fill_bytes(&mut kerosene_vault::os_rng(), &mut challenge);
        let mut map = self.0.panic_challenges.lock().unwrap();
        map.retain(|_, c| c.since.elapsed() < PANIC_CHALLENGE_FOR);
        if map.len() >= MAX_CHALLENGES
            && let Some(oldest) = map.iter().min_by_key(|(_, c)| c.since).map(|(k, _)| *k)
        {
            map.remove(&oldest);
        }
        map.insert(
            challenge,
            PendingChallenge {
                device_id,
                since: Instant::now(),
            },
        );
        Ok((challenge, header.vault_id()))
    }

    /// Panic step 2: checks the hybrid signature over the challenge, then
    /// blocks `target` (for [`PanicAction::LockAndBlock`]), locks, and leaves
    /// a kind-3 drop item saying who panicked. Blocking (filesystem I/O):
    /// call from a blocking task.
    pub fn panic(
        &self,
        device_id: DeviceId,
        challenge: &[u8; 32],
        action: PanicAction,
        target: DeviceId,
        sig: &HybridSignature,
    ) -> Result<(), UnlockError> {
        let pending = self.0.panic_challenges.lock().unwrap().remove(challenge);
        let refuse = |s: &Self| {
            s.record_failed_unlock();
            Err(UnlockError::BadCredentials)
        };
        if !pending.is_some_and(|p| p.device_id == device_id && p.since.elapsed() < PANIC_CHALLENGE_FOR) {
            return refuse(self);
        }
        let header = self.header().map_err(|e| UnlockError::Other(e.to_string()))?;
        let auth_table = kerosene_vault::read_auth_table(&self.0.config.data_dir)
            .map_err(|e| UnlockError::Other(e.to_string()))?;
        let blocked = self.blocked().map_err(|e| UnlockError::Other(e.to_string()))?;
        let Some(entry) = auth_table.iter().find(|e| e.device_id == device_id) else {
            return refuse(self);
        };
        if entry.role == DeviceRole::Uploader
            || !header.has_device_slot(&device_id)
            || blocked.contains(&device_id)
            || verify_panic_raw(
                &entry.pk_ed,
                &entry.pk_mldsa,
                &header.vault_id(),
                &device_id,
                challenge,
                action,
                &target,
                sig,
            )
            .is_err()
        {
            return refuse(self);
        }
        // Only enrolled devices (unlockers or role-3 uploaders) can be blocked:
        // the list stays small and an enrolled device cannot fill it with made-up IDs.
        let target_enrolled =
            header.device_ids().contains(&target) || auth_table.iter().any(|e| e.device_id == target);
        if action == PanicAction::LockAndBlock && !target_enrolled {
            return Err(UnlockError::Refused("no such device to block"));
        }
        let time = now_ms();
        let mut entries = vec![LogEntry {
            time,
            event: LogEvent::Panic,
            device_id: *device_id.as_bytes(),
            detail: action as u64,
        }];
        if action == PanicAction::LockAndBlock {
            kerosene_vault::add_blocked(&self.0.config.data_dir, target)
                .map_err(|e| UnlockError::Other(e.to_string()))?;
            self.0
                .panic_challenges
                .lock()
                .unwrap()
                .retain(|_, c| c.device_id != target);
            self.0
                .drop_sessions
                .lock()
                .unwrap()
                .retain(|_, s| s.device_id != target);
            self.0
                .drop_challenges
                .lock()
                .unwrap()
                .retain(|_, c| c.device_id != target);
            entries.push(LogEntry {
                time,
                event: LogEvent::DeviceBlocked,
                device_id: *target.as_bytes(),
                detail: 0,
            });
        }
        self.panic_lock(&entries);
        Ok(())
    }

    /// Panic from a live session or a local signal: locks with reason
    /// panic and logs who asked (`device_id` zeros when unknown).
    pub fn panic_local(&self, device_id: Option<DeviceId>) {
        self.panic_lock(&[LogEntry {
            time: now_ms(),
            event: LogEvent::Panic,
            device_id: device_id.map_or([0; 16], |d| *d.as_bytes()),
            detail: 0,
        }]);
    }

    fn panic_lock(&self, entries: &[LogEntry]) {
        // Lock first; this also ends and pauses drop uploads.
        self.lock_with_reason(lock_reason::PANIC);
        let target = self.drop_target();
        let mut dl = self.0.drop_logger.lock().unwrap_or_else(|e| e.into_inner());
        let written = target.is_some_and(|(vault_id, dk)| {
            self.write_drop_kind(&vault_id, &dk, &mut dl, DropKind::Panic, entries)
        });
        if !written {
            for e in entries {
                if dl.pending_events.len() < MAX_PENDING_EVENTS {
                    dl.pending_events.push(*e);
                }
            }
        }
    }

    /// The unlocking device of a full session, if it was a device unlock.
    pub fn session_device(&self, token: &str) -> Option<DeviceId> {
        match self.0.sessions.lock().unwrap().get(&token_hash(token)) {
            Some(Session::Full { device_id, .. }) => *device_id,
            _ => None,
        }
    }

    /// Locks manually: ends every session and wipes its secret, checkpoints
    /// idle uploads, and releases the store.
    pub fn lock(&self) {
        self.lock_with_reason(lock_reason::MANUAL);
    }

    /// Locks with an explicit reason code (`lock_reason::*` in FORMAT.md section 16.4).
    /// A panic also ends all drop-upload sessions and pauses new drop uploads
    /// until a key holder unlocks the vault again.
    pub fn lock_with_reason(&self, reason: u64) {
        let unlocked = {
            // One step, as in `open`: no unlock can finish in between.
            let mut sessions = self.0.sessions.lock().unwrap();
            sessions.clear();
            if reason == lock_reason::PANIC {
                self.0.drop_paused.store(true, Ordering::SeqCst);
            }
            self.0.unlocked.write().unwrap().take()
        };
        if reason == lock_reason::PANIC {
            self.0.drop_sessions.lock().unwrap().clear();
            self.0.drop_challenges.lock().unwrap().clear();
        }
        self.0.challenges.lock().unwrap().clear();
        let _ = self.0.events.send(r#"{"kind":"locked"}"#.to_owned());
        if let Some(unlocked) = unlocked {
            unlocked.closing.store(true, Ordering::SeqCst);
            let live: Vec<_> = unlocked.uploads.lock().unwrap().drain().collect();
            let store = unlocked.store.lock().unwrap_or_else(|e| e.into_inner());
            for (_, live) in live {
                // An upload in the middle of a request checkpoints itself.
                if let Ok(mut l) = live.try_lock()
                    && let Some(w) = l.writer.as_mut()
                {
                    let _ = store.checkpoint_upload(w);
                }
            }
            drop(store);
            drop(unlocked);
            self.flush_with(LogEntry {
                time: now_ms(),
                event: LogEvent::Lock,
                device_id: [0; 16],
                detail: reason,
            });
        } else {
            // Still flush any buffered failed-unlock counts (e.g., on shutdown).
            self.flush_drop();
        }
    }

    // -----------------------------------------------------------------------
    // Locked background drop-upload sessions & storage (FORMAT.md 16.5)

    /// Drop blob store (`drop/blobs/` + `drop/staging/`) with configured quota.
    pub fn drop_blob_store(&self) -> DropBlobStore {
        DropBlobStore::new(&self.0.config.data_dir, self.0.config.drop_quota)
    }

    /// Returns `Err(retry_after_secs)` if `device_id` exceeded the per-device
    /// sliding-window drop-upload rate limit.
    pub fn check_drop_rate(&self, device_id: DeviceId) -> Result<(), u64> {
        let now = Instant::now();
        let mut map = self.0.drop_rate.lock().unwrap_or_else(|e| e.into_inner());
        let q = map.entry(device_id).or_default();
        while q
            .front()
            .is_some_and(|t| now.duration_since(*t) >= DROP_RATE_WINDOW)
        {
            q.pop_front();
        }
        if q.len() >= DROP_RATE_MAX_OPS {
            let wait = q
                .front()
                .map(|t| DROP_RATE_WINDOW.saturating_sub(now.duration_since(*t)).as_secs() + 1)
                .unwrap_or(60);
            return Err(wait);
        }
        q.push_back(now);
        Ok(())
    }

    /// Drop session step 1: issues a single-use 32-byte challenge for an
    /// enrolled, unblocked `role = 3` uploader (FORMAT.md 16.5). Works while locked.
    pub async fn drop_challenge(&self, device_id: DeviceId) -> Result<([u8; 32], [u8; 16]), UnlockError> {
        if self.0.drop_paused.load(Ordering::SeqCst) {
            return Err(UnlockError::Refused(
                "drop uploads paused after panic until next unlock",
            ));
        }
        if let Err(wait) = self.check_drop_rate(device_id) {
            return Err(UnlockError::TooSoon(wait));
        }
        let mut limiter = self.0.limiter.lock().await;
        let now = Instant::now();
        if now < limiter.next_allowed {
            return Err(UnlockError::TooSoon((limiter.next_allowed - now).as_secs() + 1));
        }
        let header = self.header().map_err(|e| UnlockError::Other(e.to_string()))?;
        if header.drop_key().is_none() {
            return Err(UnlockError::Refused("vault has no drop key"));
        }
        let auth_table = kerosene_vault::read_auth_table(&self.0.config.data_dir)
            .map_err(|e| UnlockError::Other(e.to_string()))?;
        let blocked = self.blocked().map_err(|e| UnlockError::Other(e.to_string()))?;
        let allowed = auth_table
            .iter()
            .any(|e| e.device_id == device_id && e.role == DeviceRole::Uploader)
            && !header.has_device_slot(&device_id)
            && !blocked.contains(&device_id);
        if !allowed {
            self.backoff(&mut limiter).await;
            self.record_failed_unlock();
            return Err(UnlockError::BadCredentials);
        }
        let mut challenge = [0u8; 32];
        rand_core::Rng::fill_bytes(&mut kerosene_vault::os_rng(), &mut challenge);
        let mut map = self.0.drop_challenges.lock().unwrap();
        map.retain(|_, c| c.since.elapsed() < CHALLENGE_FOR);
        if map.len() >= MAX_CHALLENGES
            && let Some(oldest) = map.iter().min_by_key(|(_, c)| c.since).map(|(k, _)| *k)
        {
            map.remove(&oldest);
        }
        map.insert(
            challenge,
            PendingChallenge {
                device_id,
                since: Instant::now(),
            },
        );
        Ok((challenge, header.vault_id()))
    }

    /// Drop session step 2: verifies the uploader's hybrid signature under
    /// `"kerosene/suite1/drop-auth"` and returns a 1-hour drop-only token.
    pub async fn drop_session(
        &self,
        device_id: DeviceId,
        challenge: &[u8; 32],
        sig: &HybridSignature,
    ) -> Result<(String, u64), UnlockError> {
        if self.0.drop_paused.load(Ordering::SeqCst) {
            return Err(UnlockError::Refused(
                "drop uploads paused after panic until next unlock",
            ));
        }
        if let Err(wait) = self.check_drop_rate(device_id) {
            return Err(UnlockError::TooSoon(wait));
        }
        let mut limiter = self.0.limiter.lock().await;
        let now = Instant::now();
        if now < limiter.next_allowed {
            return Err(UnlockError::TooSoon((limiter.next_allowed - now).as_secs() + 1));
        }
        let pending = self.0.drop_challenges.lock().unwrap().remove(challenge);
        let valid_challenge =
            pending.is_some_and(|p| p.device_id == device_id && p.since.elapsed() < CHALLENGE_FOR);
        if !valid_challenge {
            self.backoff(&mut limiter).await;
            self.record_failed_unlock();
            return Err(UnlockError::BadCredentials);
        }
        let header = self.header().map_err(|e| UnlockError::Other(e.to_string()))?;
        let auth_table = kerosene_vault::read_auth_table(&self.0.config.data_dir)
            .map_err(|e| UnlockError::Other(e.to_string()))?;
        let blocked = self.blocked().map_err(|e| UnlockError::Other(e.to_string()))?;
        let Some(entry) = auth_table
            .into_iter()
            .find(|e| e.device_id == device_id && e.role == DeviceRole::Uploader)
        else {
            self.backoff(&mut limiter).await;
            self.record_failed_unlock();
            return Err(UnlockError::BadCredentials);
        };
        if header.has_device_slot(&device_id)
            || blocked.contains(&device_id)
            || verify_drop_auth_raw(
                &entry.pk_ed,
                &entry.pk_mldsa,
                &header.vault_id(),
                &device_id,
                challenge,
                sig,
            )
            .is_err()
        {
            self.backoff(&mut limiter).await;
            self.record_failed_unlock();
            return Err(UnlockError::BadCredentials);
        }
        limiter.failures = 0;
        let token = new_token();
        let expires_at = Instant::now() + DROP_SESSION_TTL;
        let mut sessions = self.0.drop_sessions.lock().unwrap();
        let now = Instant::now();
        sessions.retain(|_, s| s.expires_at > now);
        if sessions.len() >= MAX_DROP_SESSIONS
            && let Some(oldest) = sessions.iter().min_by_key(|(_, s)| s.expires_at).map(|(k, _)| *k)
        {
            sessions.remove(&oldest);
        }
        sessions.insert(
            token_hash(&token),
            DropSession {
                device_id,
                expires_at,
            },
        );
        Ok((token, DROP_SESSION_TTL.as_secs()))
    }

    /// Validates a 1-hour drop-only token, checking panic pause, expiry,
    /// enrolment, block list, and per-device rate limit.
    pub fn verify_drop_token(&self, token: &str) -> Result<DeviceId, UnlockError> {
        if self.0.drop_paused.load(Ordering::SeqCst) {
            return Err(UnlockError::Refused(
                "drop uploads paused after panic until next unlock",
            ));
        }
        let now = Instant::now();
        let device_id = {
            let mut sessions = self.0.drop_sessions.lock().unwrap();
            let h = token_hash(token);
            match sessions.get(&h) {
                Some(s) if s.expires_at > now => s.device_id,
                Some(_) => {
                    sessions.remove(&h);
                    return Err(UnlockError::BadCredentials);
                }
                None => return Err(UnlockError::BadCredentials),
            }
        };
        let other = |e: kerosene_vault::Error| UnlockError::Other(e.to_string());
        // The CLI can revoke a device while the server is locked, without
        // telling the server.
        let auth = kerosene_vault::read_auth_table(&self.0.config.data_dir).map_err(other)?;
        if !lists_uploader(&auth, &device_id) || self.blocked().map_err(other)?.contains(&device_id) {
            self.0
                .drop_sessions
                .lock()
                .unwrap()
                .retain(|_, s| s.device_id != device_id);
            return Err(UnlockError::BadCredentials);
        }
        if let Err(wait) = self.check_drop_rate(device_id) {
            return Err(UnlockError::TooSoon(wait));
        }
        Ok(device_id)
    }

    /// Live writer mutex for one resumable locked drop upload.
    pub fn live_drop_upload(&self, id: BlobId) -> Arc<tokio::sync::Mutex<LiveDropUpload>> {
        Arc::clone(self.0.drop_uploads.lock().unwrap().entry(id).or_default())
    }

    /// Removes the live writer entry when a drop upload completes or is cancelled.
    pub fn remove_live_drop_upload(&self, id: &BlobId) -> Option<Arc<tokio::sync::Mutex<LiveDropUpload>>> {
        self.0.drop_uploads.lock().unwrap().remove(id)
    }

    /// Validates only the public envelope of a kind-2 drop item and writes it
    /// atomically into `drop/`. The locked server opens nothing.
    pub fn submit_drop_upload_item(&self, raw: &[u8]) -> Result<BlobId, kerosene_vault::Error> {
        let (kind, epoch, ct) = check_sealed_drop_item(raw)?;
        if kind != DropKind::FileUpload {
            return Err(kerosene_vault::Error::Refused(
                "only kind-2 drop items may be uploaded",
            ));
        }
        let header = self.header()?;
        let Some(dk) = header.drop_key() else {
            return Err(kerosene_vault::Error::Refused("vault has no drop key"));
        };
        if epoch != dk.epoch {
            return Err(kerosene_vault::Error::Refused("drop item epoch mismatch"));
        }
        let store = DropStore::new(&self.0.config.data_dir);
        let Some(id) = store.write_item(&ct)? else {
            return Err(kerosene_vault::Error::QuotaExceeded);
        };
        Ok(id)
    }
}

pub(crate) fn new_token() -> String {
    let mut bytes = [0u8; 32];
    rand_core::Rng::fill_bytes(&mut kerosene_vault::os_rng(), &mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
