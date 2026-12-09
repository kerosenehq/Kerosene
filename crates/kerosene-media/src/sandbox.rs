//! The worker's sandbox, entered before it reads any input.
//!
//! 1. No core dumps, not ptrace-able, no new privileges; resource limits on
//!    memory, file size (0: no file can grow) and open files.
//! 2. Landlock with every filesystem and TCP right handled and nothing
//!    granted: the process cannot open, create, write, execute or connect to
//!    anything, and (ABI 6+) cannot signal or reach processes outside it.
//! 3. A seccomp allowlist: memory management, reading stdin, writing
//!    stdout, time, randomness and exiting. Every other system call, from
//!    `openat` to `socket`, `connect` and `execve`, fails with EPERM. `clone`
//!    is allowed for threads only (they share the sandbox), never for a new
//!    process; `clone3` answers ENOSYS so libc falls back to `clone`.

use std::collections::BTreeMap;

use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetStatus, Scope,
};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule,
    TargetArch,
};

/// Memory a worker may map: big enough for a 200-megapixel decode.
const ADDRESS_SPACE: u64 = 4 * 1024 * 1024 * 1024;

fn set_limit(resource: libc::__rlimit_resource_t, value: u64) -> Result<(), String> {
    let lim = libc::rlimit {
        rlim_cur: value,
        rlim_max: value,
    };
    // SAFETY: setrlimit with a valid struct.
    if unsafe { libc::setrlimit(resource, &lim) } != 0 {
        return Err(format!("setrlimit({resource}) failed"));
    }
    Ok(())
}

fn allowed_syscalls() -> Vec<i64> {
    let mut v = vec![
        libc::SYS_read,
        libc::SYS_readv,
        libc::SYS_write,
        libc::SYS_writev,
        libc::SYS_close,
        libc::SYS_lseek,
        libc::SYS_fstat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_mprotect,
        libc::SYS_brk,
        libc::SYS_madvise,
        libc::SYS_futex,
        libc::SYS_getrandom,
        libc::SYS_clock_gettime,
        libc::SYS_clock_getres,
        libc::SYS_gettid,
        libc::SYS_getpid,
        libc::SYS_tgkill,
        libc::SYS_sched_yield,
        libc::SYS_sched_getaffinity,
        libc::SYS_rt_sigreturn,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigaction,
        libc::SYS_sigaltstack,
        libc::SYS_restart_syscall,
        libc::SYS_exit,
        libc::SYS_exit_group,
        // Threads (decoders such as dav1d start some): bookkeeping calls.
        libc::SYS_set_robust_list,
        libc::SYS_rseq,
        libc::SYS_getcpu,
    ];
    v.sort_unstable();
    v.dedup();
    v
}

/// Enters the sandbox. Fails (and the worker exits) if Landlock or seccomp
/// cannot be enforced.
pub fn enter() -> Result<String, String> {
    // SAFETY: plain prctl calls on this process.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err("PR_SET_NO_NEW_PRIVS failed".into());
        }
    }
    set_limit(libc::RLIMIT_CORE, 0)?;

    // Handle every access right and grant none.
    let abi = ABI::V8;
    let status = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(abi))
        .and_then(|r| r.handle_access(AccessNet::from_all(abi)))
        .and_then(|r| r.scope(Scope::from_all(abi)))
        .and_then(|r| r.create())
        .and_then(|r| r.restrict_self())
        .map_err(|e| format!("landlock: {e}"))?;
    if status.ruleset == RulesetStatus::NotEnforced {
        return Err("landlock is not available in this kernel; refusing to decode untrusted media".into());
    }

    // After Landlock: creating the ruleset needs a file descriptor, and its
    // errors must still be reportable on stderr.
    set_limit(libc::RLIMIT_AS, ADDRESS_SPACE)?;
    // stdin, stdout, stderr and nothing else.
    set_limit(libc::RLIMIT_NOFILE, 3)?;
    set_limit(libc::RLIMIT_FSIZE, 0)?;

    let arch = TargetArch::try_from(std::env::consts::ARCH).map_err(|e| format!("seccomp arch: {e}"))?;
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> =
        allowed_syscalls().into_iter().map(|s| (s, Vec::new())).collect();
    // clone only for threads: a new thread shares the sandbox; a new
    // process (fork) is refused.
    let thread_only = SeccompCondition::new(
        0,
        SeccompCmpArgLen::Qword,
        SeccompCmpOp::MaskedEq(libc::CLONE_THREAD as u64),
        libc::CLONE_THREAD as u64,
    )
    .map_err(|e| format!("seccomp: {e}"))?;
    rules.insert(
        libc::SYS_clone,
        vec![SeccompRule::new(vec![thread_only]).map_err(|e| format!("seccomp: {e}"))?],
    );
    // clone3 passes its flags in memory, out of a filter's reach: it must
    // answer ENOSYS so glibc falls back to clone, where the flags are
    // checked. A first filter returns ENOSYS for it; the allowlist, last
    // (it forbids the prctl that installing another filter needs), lets
    // clone3 through, and the kernel picks ERRNO over ALLOW across filters.
    rules.insert(libc::SYS_clone3, Vec::new());
    let no_clone3 = SeccompFilter::new(
        [(libc::SYS_clone3, Vec::new())].into(),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        arch,
    )
    .map_err(|e| format!("seccomp: {e}"))?;
    let allowlist = SeccompFilter::new(
        rules,
        SeccompAction::Errno(libc::EPERM as u32),
        SeccompAction::Allow,
        arch,
    )
    .map_err(|e| format!("seccomp: {e}"))?;
    for filter in [no_clone3, allowlist] {
        let program: BpfProgram = filter.try_into().map_err(|e| format!("seccomp: {e:?}"))?;
        seccompiler::apply_filter(&program).map_err(|e| format!("seccomp: {e}"))?;
    }
    Ok(format!(
        "landlock {:?}, seccomp allowlist of {} syscalls",
        status.ruleset,
        allowed_syscalls().len()
    ))
}
