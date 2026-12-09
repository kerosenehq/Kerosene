//! Locks all of this process's memory (`mlockall`), so that no page of it,
//! keys, plaintext chunks, SQLite's page cache, decoded file names, ever
//! reaches swap or a hibernation image.
//!
//! `MCL_FUTURE` also locks memory mapped later, and an allocation past
//! `RLIMIT_MEMLOCK` then fails, which aborts a Rust program. So the limit is
//! checked first: under [`MIN_MEMLOCK`] Kerosene refuses to start (or, with
//! `--allow-unlocked-memory`, continues without locking) instead of
//! crashing later. `MCL_ONFAULT` locks pages as they are first touched, so
//! thread stacks and allocator reservations cost only what they use.

use std::io;

/// The smallest memlock limit Kerosene accepts: the 256 MiB Argon2id
/// working memory, SQLCipher's page cache, upload and download buffers
/// and the caches all have to fit.
pub const MIN_MEMLOCK: u64 = 1024 * 1024 * 1024;

/// Linux capability that exempts a process from `RLIMIT_MEMLOCK`.
const CAP_IPC_LOCK: u32 = 14;

fn has_cap_ipc_lock() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))
        .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        .is_some_and(|caps| caps & (1 << CAP_IPC_LOCK) != 0)
}

fn memlock_limit() -> Option<u64> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit fills a valid struct.
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut lim) } != 0 {
        return Some(0);
    }
    (lim.rlim_cur != libc::RLIM_INFINITY).then_some(lim.rlim_cur)
}

/// Locks current and future memory. The error says what to change.
pub fn lock_all() -> Result<(), String> {
    if !has_cap_ipc_lock()
        && let Some(limit) = memlock_limit()
        && limit < MIN_MEMLOCK
    {
        return Err(format!(
            "the locked-memory limit is {} MiB; Kerosene keeps all its memory out of swap and needs at least {} MiB. \
             Raise it (LimitMEMLOCK= in the systemd unit, or memlock in /etc/security/limits.conf), \
             or pass --allow-unlocked-memory to run without that protection",
            limit / (1024 * 1024),
            MIN_MEMLOCK / (1024 * 1024)
        ));
    }
    // glibc reserves a 64 MiB arena per thread (up to 8 per core); with
    // MCL_FUTURE each reservation counts against the limit in full.
    // SAFETY: mallopt with a valid parameter.
    unsafe { libc::mallopt(libc::M_ARENA_MAX, 4) };
    // SAFETY: mlockall takes flags only.
    let r = unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE | libc::MCL_ONFAULT) };
    if r != 0 {
        return Err(format!("mlockall failed: {}", io::Error::last_os_error()));
    }
    Ok(())
}
