//! The server's own sandbox, entered on the main thread before the async
//! runtime starts (Landlock and seccomp bind the calling thread and the
//! threads it creates later).
//!
//! Landlock, filesystem: read and write inside the data directory only,
//! and connect to the system D-Bus socket (sleep lock). Nothing else may be
//! read, not even `/usr`: every library is loaded before the sandbox. A
//! stray read or write anywhere else fails with EACCES.
//!
//! Landlock, network: TCP bind on the configured ports only, no outgoing
//! TCP connection at all.
//!
//! seccomp: a deny list. An allowlist for tokio, rustls and SQLite would
//! break on the next library update; instead the calls that a compromised
//! server could use to get out or leak are refused: new processes (`fork`,
//! `vfork`, `clone` without `CLONE_THREAD`; `clone3` answers ENOSYS so the
//! C library makes threads with `clone`) and running programs (`execve`),
//! tracing and reading other processes, mounts and namespaces,
//! kernel modules, BPF, perf, userfaultfd, keyrings, io_uring,
//! `memfd_create` (memfd pages can be swapped), clock changes, and `socket`
//! for anything but Unix sockets and TCP (Landlock does not cover UDP, raw
//! or netlink sockets).

use std::collections::BTreeMap;
use std::path::Path;

use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, PathBeneath, PathFd, Ruleset,
    RulesetAttr, RulesetCreatedAttr, RulesetStatus,
};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule,
    TargetArch,
};

/// The system D-Bus socket, for logind's sleep signal.
pub const SYSTEM_BUS: &str = "/run/dbus/system_bus_socket";

/// What the sandbox enforces, for the startup log.
#[derive(Debug)]
pub struct Report {
    pub landlock: RulesetStatus,
    pub denied_syscalls: usize,
}

/// Enters the sandbox. `ports` are the TCP ports to listen on.
/// When `backup_dir` is `Some`, it is also added to Landlock (read/write, no
/// execute); `execve` and `mount` stay denied, so remote targets are mounts
/// set up before the server starts (e.g. systemd).
/// When `tls_dir` is `Some` (e.g. `/etc/kerosene/tls` outside `data_dir`), it
/// is added to Landlock read-only (no write, no execute).
pub fn enter(
    data_dir: &Path,
    backup_dir: Option<&Path>,
    tls_dir: Option<&Path>,
    ports: &[u16],
) -> Result<Report, String> {
    // SAFETY: plain prctl on this process. Required for unprivileged seccomp.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err("PR_SET_NO_NEW_PRIVS failed".into());
    }
    let landlock = landlock(data_dir, backup_dir, tls_dir, ports)?;
    let denied_syscalls = seccomp()?;
    Ok(Report {
        landlock,
        denied_syscalls,
    })
}

fn landlock(
    data_dir: &Path,
    backup_dir: Option<&Path>,
    tls_dir: Option<&Path>,
    ports: &[u16],
) -> Result<RulesetStatus, String> {
    let abi = ABI::V9;
    let err = |e: landlock::RulesetError| format!("landlock: {e}");
    let rule = |path: &Path, access, required: bool| -> Result<Option<PathBeneath<PathFd>>, String> {
        match PathFd::new(path) {
            Ok(fd) => Ok(Some(PathBeneath::new(fd, access))),
            Err(_) if !required => Ok(None),
            Err(e) => Err(format!("landlock: {}: {e}", path.display())),
        }
    };
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(abi))
        .and_then(|r| r.handle_access(AccessNet::from_all(abi)))
        .and_then(|r| r.create())
        .map_err(err)?;
    let rw_no_exec = AccessFs::from_all(abi) & !AccessFs::Execute;
    let mut rules = vec![
        rule(data_dir, rw_no_exec, true)?,
        rule(Path::new(SYSTEM_BUS), AccessFs::ResolveUnix.into(), false)?,
    ];
    if let Some(dir) = backup_dir {
        rules.push(rule(dir, rw_no_exec, true)?);
    }
    if let Some(dir) = tls_dir {
        let ro_no_exec = AccessFs::from_read(abi) & !AccessFs::Execute;
        rules.push(rule(dir, ro_no_exec, true)?);
    }
    for r in rules.into_iter().flatten() {
        ruleset = ruleset.add_rule(r).map_err(err)?;
    }
    for &port in ports {
        ruleset = ruleset
            .add_rule(NetPort::new(port, AccessNet::BindTcp))
            .map_err(err)?;
    }
    let status = ruleset.restrict_self().map_err(err)?;
    if status.ruleset == RulesetStatus::NotEnforced {
        return Err("landlock is not available in this kernel; refusing to serve without it".into());
    }
    Ok(status.ruleset)
}

fn denied() -> Vec<i64> {
    #[allow(unused_mut)]
    let mut v = vec![
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_pidfd_getfd,
        libc::SYS_kcmp,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_fsopen,
        libc::SYS_fsmount,
        libc::SYS_move_mount,
        libc::SYS_open_tree,
        libc::SYS_mount_setattr,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_memfd_create,
        libc::SYS_memfd_secret,
        libc::SYS_personality,
        libc::SYS_acct,
        libc::SYS_quotactl,
        libc::SYS_open_by_handle_at,
        libc::SYS_name_to_handle_at,
        libc::SYS_syslog,
        libc::SYS_settimeofday,
        libc::SYS_clock_settime,
        libc::SYS_clock_adjtime,
        libc::SYS_adjtimex,
        libc::SYS_mknodat,
        libc::SYS_vhangup,
        libc::SYS_lookup_dcookie,
    ];
    // Legacy x86_64-only syscalls (aarch64 uses clone and mknodat instead).
    #[cfg(target_arch = "x86_64")]
    v.extend([
        libc::SYS_fork,
        libc::SYS_vfork,
        libc::SYS_iopl,
        libc::SYS_ioperm,
        libc::SYS_mknod,
    ]);
    v
}

fn seccomp() -> Result<usize, String> {
    let err = |e: seccompiler::BackendError| format!("seccomp: {e}");
    let cond = |arg, op, value| SeccompCondition::new(arg, SeccompCmpArgLen::Dword, op, value).map_err(err);
    let arch = TargetArch::try_from(std::env::consts::ARCH).map_err(|e| format!("seccomp arch: {e}"))?;
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = denied().into_iter().map(|s| (s, Vec::new())).collect();
    let count = rules.len();

    // socket(): refuse every family but AF_UNIX, AF_INET and AF_INET6, and
    // every IP socket type but SOCK_STREAM. The type argument also carries
    // SOCK_NONBLOCK and SOCK_CLOEXEC, so only its low 4 bits are compared.
    let (unix, inet, inet6) = (libc::AF_UNIX as u64, libc::AF_INET as u64, libc::AF_INET6 as u64);
    let mut socket = vec![
        SeccompRule::new(vec![
            cond(0, SeccompCmpOp::Ne, unix)?,
            cond(0, SeccompCmpOp::Ne, inet)?,
            cond(0, SeccompCmpOp::Ne, inet6)?,
        ])
        .map_err(err)?,
    ];
    for family in [inet, inet6] {
        for kind in [
            libc::SOCK_DGRAM,
            libc::SOCK_RAW,
            libc::SOCK_RDM,
            libc::SOCK_SEQPACKET,
            10, // SOCK_PACKET: the obsolete packet socket on AF_INET
        ] {
            socket.push(
                SeccompRule::new(vec![
                    cond(0, SeccompCmpOp::Eq, family)?,
                    cond(1, SeccompCmpOp::MaskedEq(0xf), kind as u64)?,
                ])
                .map_err(err)?,
            );
        }
    }
    rules.insert(libc::SYS_socket, socket);

    // clone(): threads only. The flags are the first argument on x86_64
    // and aarch64.
    rules.insert(
        libc::SYS_clone,
        vec![
            SeccompRule::new(vec![
                SeccompCondition::new(
                    0,
                    SeccompCmpArgLen::Qword,
                    SeccompCmpOp::MaskedEq(libc::CLONE_THREAD as u64),
                    0,
                )
                .map_err(err)?,
            ])
            .map_err(err)?,
        ],
    );

    // Rules that match are refused with EPERM; everything else is allowed.
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        arch,
    )
    .map_err(err)?;
    let program: BpfProgram = filter.try_into().map_err(|e| format!("seccomp: {e:?}"))?;
    // TSYNC: every thread that already exists gets the filter too.
    seccompiler::apply_filter_all_threads(&program).map_err(|e| format!("seccomp: {e}"))?;
    // clone3() passes its flags in memory, out of a filter's reach: refuse
    // it as unknown, and the C library falls back to clone() for threads.
    let clone3 = SeccompFilter::new(
        BTreeMap::from([(libc::SYS_clone3, Vec::new())]),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        arch,
    )
    .map_err(err)?;
    let program: BpfProgram = clone3.try_into().map_err(|e| format!("seccomp: {e:?}"))?;
    seccompiler::apply_filter_all_threads(&program).map_err(|e| format!("seccomp: {e}"))?;
    Ok(count + 3)
}
