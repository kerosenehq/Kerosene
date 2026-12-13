//! Browser vault setup mode: 128-bit one-time setup code, constant-time
//! verification with global slowdown, strict binary `/api/setup` parsing,
//! and atomic vault creation + first write.
//!
//! Security invariants:
//! - The setup code is 128 bits of OS CSPRNG entropy, held in memory in a
//!   `Zeroizing<[u8; 16]>` and on disk at `DATA/setup-code` (mode 0600). It
//!   is NEVER logged, printed by `kerosene serve`, or echoed in errors.
//! - After 5 wrong codes (shared across `/api/setup/check` and `/api/setup`),
//!   the server enforces at most one attempt per 2 seconds. The code does NOT
//!   rotate on failed attempts (so a LAN attacker cannot invalidate the user's
//!   code); it only changes when the server restarts in setup mode.
//! - Once a vault exists, `SetupState` is `Done`, `DATA/setup-code` is deleted,
//!   and all `/api/setup*` endpoints return 404.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

use kerosene_crypto::secret::SecretBuf;
use kerosene_crypto::{AuthTarget, VaultHeader};
use zeroize::Zeroizing;

/// Filename inside the vault data directory holding the formatted one-time
/// setup code (mode 0600). Removed as soon as setup succeeds.
pub const SETUP_CODE_FILE: &str = "setup-code";

/// Hard upper bound for `POST /api/setup` request bodies (64 KiB).
pub const MAX_SETUP_BODY: usize = 64 * 1024;

/// Wrong-code attempts allowed before the global 2-second slowdown engages.
pub const SETUP_SLOWDOWN_AFTER: u32 = 5;

/// Minimum interval between attempts once [`SETUP_SLOWDOWN_AFTER`] failures
/// have occurred.
pub const SETUP_SLOWDOWN_INTERVAL: Duration = Duration::from_secs(2);

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Generates a fresh 128-bit random setup code from the OS CSPRNG.
pub fn generate_code() -> Zeroizing<[u8; 16]> {
    let mut code = Zeroizing::new([0u8; 16]);
    rand_core::Rng::fill_bytes(&mut kerosene_vault::os_rng(), &mut code[..]);
    code
}

/// Formats a 16-byte setup code as 26 uppercase RFC 4648 base32 characters
/// grouped with dashes (`XXXXX-XXXXX-XXXXX-XXXXX-XXXXXX`) for readability.
pub fn format_code(bytes: &[u8; 16]) -> Zeroizing<String> {
    let mut raw = Zeroizing::new(String::with_capacity(26));
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buf >> bits) & 0x1f) as usize;
            raw.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buf << (5 - bits)) & 0x1f) as usize;
        raw.push(BASE32_ALPHABET[idx] as char);
    }
    debug_assert_eq!(raw.len(), 26);
    let mut grouped = Zeroizing::new(String::with_capacity(30));
    for (i, ch) in raw.chars().enumerate() {
        if matches!(i, 5 | 10 | 15 | 20) {
            grouped.push('-');
        }
        grouped.push(ch);
    }
    grouped
}

/// Parses a formatted (or ungrouped, case-insensitive) 26-character RFC 4648
/// base32 setup code back into 16 raw bytes. Rejects invalid characters,
/// wrong length, or non-zero trailing padding bits.
pub fn parse_code(text: &str) -> Result<Zeroizing<[u8; 16]>, &'static str> {
    let mut vals = Zeroizing::new([0u8; 26]);
    let mut count = 0usize;
    for ch in text.chars() {
        if ch == '-' || ch.is_ascii_whitespace() {
            continue;
        }
        if count >= 26 {
            return Err("invalid setup code");
        }
        let v = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u8) - b'A',
            '2'..='7' => (ch as u8) - b'2' + 26,
            _ => return Err("invalid setup code"),
        };
        vals[count] = v;
        count += 1;
    }
    if count != 26 {
        return Err("invalid setup code");
    }
    let mut out = Zeroizing::new([0u8; 16]);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    let mut idx = 0usize;
    for &v in vals.iter() {
        buf = (buf << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out[idx] = ((buf >> bits) & 0xff) as u8;
            idx += 1;
        }
    }
    // 26 * 5 = 130 bits = 128 bits + 2 padding bits; padding bits MUST be zero.
    if idx != 16 || (buf & ((1 << bits) - 1)) != 0 {
        return Err("invalid setup code");
    }
    Ok(out)
}

/// Constant-time comparison of two 16-byte setup codes.
pub fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

/// Writes the formatted setup code atomically to `data_dir/setup-code` (0600).
pub fn write_code_file(data_dir: &Path, code: &[u8; 16]) -> std::io::Result<()> {
    let formatted = format_code(code);
    let mut content = Zeroizing::new(format!("{}\n", formatted.as_str()));
    let tmp = data_dir.join("setup-code.tmp");
    let dst = data_dir.join(SETUP_CODE_FILE);
    let _ = fs::remove_file(&tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(content.as_bytes())?;
    f.sync_all()?;
    drop(f);
    content.clear();
    fs::rename(&tmp, &dst)?;
    if let Ok(d) = File::open(data_dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// Reads and parses `data_dir/setup-code`.
pub fn read_code_file(data_dir: &Path) -> Result<Zeroizing<[u8; 16]>, String> {
    let path = data_dir.join(SETUP_CODE_FILE);
    let text = Zeroizing::new(
        fs::read_to_string(&path).map_err(|e| format!("could not read {}: {e}", path.display()))?,
    );
    parse_code(text.trim()).map_err(|_| format!("{} is malformed", path.display()))
}

/// Deletes `data_dir/setup-code` (and any stale temp file) and fsyncs `data_dir`.
pub fn remove_code_file(data_dir: &Path) {
    let _ = fs::remove_file(data_dir.join(SETUP_CODE_FILE));
    let _ = fs::remove_file(data_dir.join("setup-code.tmp"));
    if let Ok(d) = File::open(data_dir) {
        let _ = d.sync_all();
    }
}

/// Prepares `data_dir` to enter setup mode when `vault.header` does not exist:
/// - If `setup-code` is present and the directory holds only clean
///   interrupted-setup artifacts (`index.db*`, `vault.lock`, `vault.header.tmp`,
///   and empty-of-files `blobs/` + `staging/`), rolls those artifacts back so
///   an interrupted setup recovers cleanly.
/// - Otherwise, refuses if any vault data (`index.db`, `blobs`, `staging`,
///   `vault.lock`, `vault.roster`, `drop`) already exists.
/// - Creates `data_dir` (`0700`) if missing, generates a fresh 128-bit setup
///   code, writes `DATA/setup-code` (`0600`), and returns the code.
pub fn prepare_setup_dir(data_dir: &Path) -> Result<Zeroizing<[u8; 16]>, String> {
    if data_dir.join("vault.header").exists() {
        return Err(format!(
            "vault.header already exists in {}; refusing to enter setup mode",
            data_dir.display()
        ));
    }
    if data_dir.join(SETUP_CODE_FILE).exists()
        && kerosene_vault::Store::has_only_interrupted_setup_artifacts(data_dir)
            .map_err(|e| format!("inspect {}: {e}", data_dir.display()))?
    {
        kerosene_vault::Store::rollback_setup_artifacts(data_dir);
    }
    let has_leftovers = [
        "index.db",
        "index.db-wal",
        "index.db-shm",
        "blobs",
        "staging",
        "vault.lock",
        "vault.roster",
        "drop",
    ]
    .iter()
    .any(|name| data_dir.join(name).exists());
    if has_leftovers {
        return Err(format!(
            "vault.header is missing, but vault data already exists in {}; refusing to enter setup mode",
            data_dir.display()
        ));
    }
    if !data_dir.exists() {
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(data_dir).map_err(|e| format!("create {}: {e}", data_dir.display()))?;
        fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod {}: {e}", data_dir.display()))?;
    }
    let code = generate_code();
    write_code_file(data_dir, &code).map_err(|e| format!("write setup-code: {e}"))?;
    Ok(code)
}

/// Outcome of checking a setup code against [`SetupState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupCodeError {
    /// Setup is already complete (vault exists); caller MUST return 404.
    NotInSetupMode,
    /// Too many wrong attempts; wait this many seconds before retrying.
    TooSoon(u64),
    /// The setup code did not match.
    WrongCode,
}

/// Server-side setup-mode state machine (guarded by a mutex in `AppState`).
pub enum SetupState {
    Active {
        code: Zeroizing<[u8; 16]>,
        failures: u32,
        next_allowed: Instant,
    },
    Done,
}

impl SetupState {
    /// Active setup mode with a fresh code.
    pub fn active(code: Zeroizing<[u8; 16]>) -> Self {
        SetupState::Active {
            code,
            failures: 0,
            next_allowed: Instant::now(),
        }
    }

    /// True while setup mode is active (no vault created yet).
    pub fn is_active(&self) -> bool {
        matches!(self, SetupState::Active { .. })
    }

    /// Verifies `candidate` in constant time, applying the global 2-second
    /// slowdown once [`SETUP_SLOWDOWN_AFTER`] wrong attempts have occurred.
    /// Does not consume the code; `POST /api/setup` calls [`Self::mark_done`]
    /// only after the vault and its initial write are durable on disk.
    pub fn verify_code(&mut self, candidate: &[u8; 16], now: Instant) -> Result<(), SetupCodeError> {
        let SetupState::Active {
            code,
            failures,
            next_allowed,
        } = self
        else {
            return Err(SetupCodeError::NotInSetupMode);
        };
        if *failures >= SETUP_SLOWDOWN_AFTER && now < *next_allowed {
            let wait = (*next_allowed - now).as_secs().max(1);
            return Err(SetupCodeError::TooSoon(wait));
        }
        if ct_eq_16(code, candidate) {
            Ok(())
        } else {
            *failures = failures.saturating_add(1);
            if *failures >= SETUP_SLOWDOWN_AFTER {
                *next_allowed = now + SETUP_SLOWDOWN_INTERVAL;
            }
            Err(SetupCodeError::WrongCode)
        }
    }

    /// Zeroizes the setup code and leaves setup mode permanently.
    pub fn mark_done(&mut self) {
        *self = SetupState::Done;
    }
}

/// Parsed binary body of `POST /api/setup`.
pub struct ParsedSetupBody {
    pub code: Zeroizing<[u8; 16]>,
    pub server_key: SecretBuf,
    pub header_bytes: Vec<u8>,
    pub write_bytes: Vec<u8>,
}

/// Parses the strict binary framing of `POST /api/setup`:
///
/// ```text
/// code (16) || server_key (32) || header_len (u32 be) || header || write_len (u32 be) || write
/// ```
///
/// Rejects bodies over [`MAX_SETUP_BODY`], zero-length parts, truncated
/// lengths, or any trailing bytes.
pub fn parse_setup_body(body: &[u8]) -> Result<ParsedSetupBody, &'static str> {
    if body.len() > MAX_SETUP_BODY {
        return Err("setup body too large");
    }
    // Minimum size: 16 (code) + 32 (server_key) + 4 (header_len) + 4 (write_len) = 56 bytes.
    if body.len() < 56 {
        return Err("setup body too short");
    }
    let mut code = Zeroizing::new([0u8; 16]);
    code.copy_from_slice(&body[0..16]);
    let server_key = SecretBuf::from_slice(&body[16..48]).map_err(|_| "memory error")?;

    let header_len = u32::from_be_bytes(body[48..52].try_into().expect("4 bytes")) as usize;
    if header_len == 0 || header_len > MAX_SETUP_BODY {
        return Err("invalid header length");
    }
    let header_end = 52usize.checked_add(header_len).ok_or("invalid header length")?;
    if header_end + 4 > body.len() {
        return Err("truncated setup header");
    }
    let header_bytes = body[52..header_end].to_vec();

    let write_len =
        u32::from_be_bytes(body[header_end..header_end + 4].try_into().expect("4 bytes")) as usize;
    if write_len == 0 || write_len > MAX_SETUP_BODY {
        return Err("invalid write length");
    }
    let write_start = header_end + 4;
    let write_end = write_start.checked_add(write_len).ok_or("invalid write length")?;
    if write_end != body.len() {
        return Err("setup body length mismatch or trailing bytes");
    }
    let write_bytes = body[write_start..write_end].to_vec();

    Ok(ParsedSetupBody {
        code,
        server_key,
        header_bytes,
        write_bytes,
    })
}

/// Checks that a setup-submitted `VaultHeader` matches every requirement of
/// `Vault::init`: Argon2id >= 256 MiB / 1 lane, both password and recovery
/// verifiers, drop public key (epoch 1), vault signing key (epoch 1), and no
/// pre-enrolled device or hardware-2FA slots.
pub fn validate_setup_header(header: &VaultHeader) -> Result<(), &'static str> {
    let public = header.public_params().ok_or("header missing password slot")?;
    public
        .check_floor(None)
        .map_err(|_| "Argon2id cost below the 256 MiB / 1-lane floor")?;
    if !header.has_verifier(AuthTarget::Password) {
        return Err("header missing password verifier");
    }
    if !header.has_verifier(AuthTarget::Recovery) {
        return Err("header missing recovery verifier");
    }
    if header.drop_key().is_none_or(|d| d.epoch != 1) {
        return Err("header missing epoch-1 drop key");
    }
    if header.vault_sign_key().is_none_or(|v| v.epoch != 1) {
        return Err("header missing epoch-1 vault signing key");
    }
    if header.has_hw_factor() || !header.device_ids().is_empty() || header.roster_digest().is_some() {
        return Err("unexpected extra slots in initial vault header");
    }
    // Exact slots produced by Vault::init: password (1), recovery (2),
    // two verifiers (3), drop key (7), vault sign key (8).
    if header.slot_count() != 6 {
        return Err("initial vault header must carry all 6 standard slots");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_format_and_parse_round_trip_and_rejects_bad_input() {
        let code = generate_code();
        let formatted = format_code(&code);
        assert_eq!(formatted.len(), 30); // 26 chars + 4 dashes
        assert_eq!(*parse_code(&formatted).unwrap(), *code);
        assert_eq!(
            *parse_code(&formatted.to_lowercase().replace('-', " ")).unwrap(),
            *code
        );

        assert!(parse_code("").is_err());
        assert!(parse_code("AAAAA-AAAAA").is_err());
        // Invalid base32 chars '0', '1', '8', '9'
        assert!(parse_code("00000-00000-00000-00000-000000").is_err());
        // Non-zero trailing padding bits in the 26th char ('B' = 1 -> low 2 bits non-zero)
        assert!(parse_code("AAAAA-AAAAA-AAAAA-AAAAA-AAAAAB").is_err());
    }

    #[test]
    fn slowdown_engages_after_five_failures_without_rotating_code() {
        let code = generate_code();
        let mut wrong = *code;
        wrong[0] ^= 0xff;
        let mut st = SetupState::active(code.clone());
        let t0 = Instant::now();

        for _ in 0..4 {
            assert_eq!(st.verify_code(&wrong, t0), Err(SetupCodeError::WrongCode));
        }
        // 5th failure arms the 2-second slowdown.
        assert_eq!(st.verify_code(&wrong, t0), Err(SetupCodeError::WrongCode));
        // Immediately after, even the right code is rate-limited.
        assert!(matches!(
            st.verify_code(&code, t0 + Duration::from_millis(500)),
            Err(SetupCodeError::TooSoon(_))
        ));
        // After 2 seconds, the original code still works (no rotation).
        assert_eq!(st.verify_code(&code, t0 + SETUP_SLOWDOWN_INTERVAL), Ok(()));

        st.mark_done();
        assert_eq!(
            st.verify_code(&code, t0 + SETUP_SLOWDOWN_INTERVAL),
            Err(SetupCodeError::NotInSetupMode)
        );
    }

    #[test]
    fn parse_setup_body_rejects_bad_lengths_and_trailing_bytes() {
        let code = [0x11u8; 16];
        let sk = [0x22u8; 32];
        let hdr = b"HEADER";
        let wr = b"{\"base_seq\":0}";

        let mut good = Vec::new();
        good.extend_from_slice(&code);
        good.extend_from_slice(&sk);
        good.extend_from_slice(&(hdr.len() as u32).to_be_bytes());
        good.extend_from_slice(hdr);
        good.extend_from_slice(&(wr.len() as u32).to_be_bytes());
        good.extend_from_slice(wr);

        let parsed = parse_setup_body(&good).unwrap();
        assert_eq!(*parsed.code, code);
        assert_eq!(parsed.server_key.as_slice(), &sk);
        assert_eq!(parsed.header_bytes, hdr);
        assert_eq!(parsed.write_bytes, wr);

        // Trailing byte rejected.
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(parse_setup_body(&trailing).is_err());

        // Truncated rejected.
        assert!(parse_setup_body(&good[..good.len() - 1]).is_err());

        // Zero header_len rejected.
        let mut zero_hdr = good.clone();
        zero_hdr[48..52].copy_from_slice(&0u32.to_be_bytes());
        assert!(parse_setup_body(&zero_hdr).is_err());

        // Over 64 KiB rejected.
        let oversized = vec![0u8; MAX_SETUP_BODY + 1];
        assert!(parse_setup_body(&oversized).is_err());
    }
}
