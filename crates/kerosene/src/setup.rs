//! `kerosene setup`: configure and start the Kerosene systemd service.
//!
//! Runs as root after the package (`.deb` / `.rpm`) or `dist/install.sh` has
//! installed the binary and systemd units. Handles listen address detection,
//! optional systemd drop-in (`10-install.conf`), host mDNS / avahi check,
//! browser-setup mode (default) or terminal `init` / `--no-init`, enabling
//! `kerosene.service` and `kerosene-listen-check.timer`, waiting for startup,
//! printing connection details (or `setup-code`), and running `kerosene doctor`.

use std::collections::HashSet;
use std::ffi::CString;
use std::fs;
use std::io::{self, BufRead, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use crate::detect_listen::{self, DetectOutcome};
use crate::doctor;
use crate::secrets::anyhow_lite::Result;

const DEFAULT_DATA_DIR: &str = "/var/lib/kerosene";
const DROPIN_DIR: &str = "/etc/systemd/system/kerosene.service.d";
const ETC_UNIT_PATH: &str = "/etc/systemd/system/kerosene.service";
const PKG_UNIT_PATH: &str = "/usr/lib/systemd/system/kerosene.service";
const LOCAL_BIN_PATH: &str = "/usr/local/bin/kerosene";
const PKG_BIN_PATH: &str = "/usr/bin/kerosene";
const SYSUSERS_CONF: &str = "/usr/lib/sysusers.d/kerosene.conf";
const AVAHI_CONF: &str = "/etc/avahi/avahi-daemon.conf";
const AVAHI_BACKUP: &str = "/etc/avahi/avahi-daemon.conf.kerosene-bak";
pub(crate) const RESOLVED_CONF: &str = "/etc/systemd/resolved.conf";
const HOSTNAME_PATH: &str = "/proc/sys/kernel/hostname";

/// How `kerosene setup` handles initial vault creation when no vault exists yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupMode {
    /// Start in browser setup mode and print the setup link, QR, and one-time code.
    BrowserSetup,
    /// Run interactive terminal `kerosene init` as the `kerosene` user.
    Init,
    /// Skip vault initialization and do not start the service if no vault exists.
    NoInit,
}

/// Whether `kerosene setup` restricts `avahi-daemon` to the detected LAN interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvahiMode {
    Ask,
    Yes,
    No,
}

/// Options for [`run`].
#[derive(Debug, Clone)]
pub struct SetupOptions {
    pub data_dir: PathBuf,
    pub listen: Vec<SocketAddr>,
    pub tailscale: bool,
    pub avahi: AvahiMode,
    pub mode: SetupMode,
    pub port: u16,
    pub allow_unlocked_memory: bool,
}

/// Runs `kerosene setup`.
pub fn run(opts: &SetupOptions) -> Result<ExitCode> {
    validate_options(opts)?;
    // SAFETY: geteuid has no preconditions and never fails.
    ensure_root(unsafe { libc::geteuid() })?;

    // Lock memory before reading any setup code; root normally has CAP_IPC_LOCK.
    if let Err(e) = crate::memlock::lock_all() {
        if !opts.allow_unlocked_memory {
            return Err(e.to_string().into());
        }
        eprintln!("warning: memory is not locked (--allow-unlocked-memory): {e}");
    }

    if !command_exists("systemctl") {
        return Err("systemctl not found; `kerosene setup` requires systemd".into());
    }

    let bin_path = resolve_binary_path();
    check_install_coexistence(
        &bin_path,
        Path::new(ETC_UNIT_PATH),
        Path::new(PKG_UNIT_PATH),
        Path::new(LOCAL_BIN_PATH),
    )?;
    for warning in stale_dropin_warnings(&bin_path, Path::new(DROPIN_DIR)) {
        eprintln!("warning: {warning}");
    }

    ensure_kerosene_user_and_data_dir(&opts.data_dir)?;

    let dropin_dir = Path::new(DROPIN_DIR);
    let dropin_path = dropin_dir.join("10-install.conf");
    let has_dropin = dir_has_conf_files(dropin_dir);

    // 1. Resolve Tailscale IPv6 and automatic/explicit listen addresses.
    let ts_listen = if opts.tailscale {
        Some(detect_tailscale_listen(opts.port)?)
    } else {
        None
    };

    let mut explicit_listens = opts.listen.clone();
    let mut detected_iface: Option<String> = None;
    let mut detected_ips: Vec<IpAddr> = Vec::new();

    if explicit_listens.is_empty() && !has_dropin {
        let exclude_ips: HashSet<IpAddr> = ts_listen.into_iter().map(|a| a.ip()).collect();
        let fixture = detect_listen::collect_live_fixture()
            .map_err(|e| format!("could not query network interfaces: {e}"))?;
        match detect_listen::detect_from_fixture(
            &fixture,
            opts.port,
            &exclude_ips,
            Some(Path::new("/sys/class/net")),
        ) {
            DetectOutcome::Detected { iface, addrs } => {
                let list = addrs
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(" ");
                println!("== Detected LAN address(es) on {iface}: {list} (bound dynamically at start)");
                detected_iface = Some(iface);
                detected_ips = addrs.iter().map(SocketAddr::ip).collect();
            }
            DetectOutcome::None => {
                return Err(format!(
                    "no private LAN address found (RFC 1918 IPv4 or IPv6 ULA).\n\
                     Rerun with --listen ADDR:{}, for example:\n  \
                     sudo kerosene setup --listen 192.168.1.20:{}",
                    opts.port, opts.port
                )
                .into());
            }
            DetectOutcome::Ambiguous { candidates } => {
                let first = candidates
                    .first()
                    .and_then(|c| c.split_whitespace().next())
                    .unwrap_or("192.168.1.20:8443");
                let listed = candidates
                    .iter()
                    .map(|c| format!("  {c}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                return Err(format!(
                    "multiple private LAN addresses found; refusing to guess:\n{listed}\n\
                     Rerun with --listen ADDR:{} (repeatable), for example:\n  \
                     sudo kerosene setup --listen {first}",
                    opts.port
                )
                .into());
            }
        }
    } else if !explicit_listens.is_empty()
        && let Some(ts) = ts_listen
        && !explicit_listens.contains(&ts)
    {
        explicit_listens.push(ts);
    }

    let was_active = systemctl_is_active("kerosene.service");

    // 2. Write /etc/systemd/system/kerosene.service.d/10-install.conf only if needed.
    let needs_tailscaled = opts.tailscale || explicit_listens.iter().any(is_tailscale_v6);
    if let Some(content) = render_dropin(
        &bin_path,
        &opts.data_dir,
        &explicit_listens,
        ts_listen,
        needs_tailscaled,
        has_dropin,
        opts.port,
    ) {
        write_dropin(dropin_dir, &dropin_path, &content)?;
        println!("== Wrote systemd override: {}", dropin_path.display());
    }

    run_systemctl(&["daemon-reload"])?;

    // 3. Check host mDNS responder and optionally restrict avahi-daemon.
    let local_host = check_and_configure_mdns(
        detected_iface.as_deref(),
        opts.avahi,
        Path::new(AVAHI_CONF),
        Path::new(AVAHI_BACKUP),
        Path::new(HOSTNAME_PATH),
    )?;

    // 3b. Prepare persistent TLS certificate in /etc/kerosene/tls:
    //     migrate DATA/tls on upgrade from 1.3.x, reuse if valid and still
    //     naming this host, or generate a new one and explain why.
    let (_, kerosene_gid) = lookup_kerosene_ids().ok_or("system group 'kerosene' does not exist")?;
    let required_names = required_tls_names(local_host.as_deref(), &explicit_listens, &detected_ips);
    let gen_names = generate_tls_names(&required_names, &explicit_listens, ts_listen, &detected_ips);
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    prepare_system_tls(
        &opts.data_dir,
        Path::new(kerosene_server::tls::SYSTEM_TLS_DIR),
        kerosene_gid,
        &required_names,
        &gen_names,
        now_unix,
    )?;

    // 4. Optional terminal `init` when requested and no vault exists yet.
    let header_path = opts.data_dir.join("vault.header");
    if !header_path.exists() && opts.mode == SetupMode::Init {
        println!();
        println!("== Initializing a new vault in {}", opts.data_dir.display());
        println!("   Write down the 24-word recovery phrase printed below.");
        println!();
        let status = Command::new("systemd-run")
            .args([
                "--pty",
                "--wait",
                "--uid=kerosene",
                "--gid=kerosene",
                "-E",
                "KEROSENE_USE_SYSTEM_TLS=1",
                "-p",
                "LimitMEMLOCK=infinity",
            ])
            .arg(&bin_path)
            .arg("--data")
            .arg(&opts.data_dir)
            .arg("init")
            .status()
            .map_err(|e| format!("failed to run systemd-run for init: {e}"))?;
        if !status.success() {
            return Err("`kerosene init` failed".into());
        }
    } else if header_path.exists() {
        println!(
            "== Existing vault found in {}; skipping init",
            opts.data_dir.display()
        );
    }

    // 5. Enable service and (unless pinned with --listen) the 60s listen-check timer.
    run_systemctl(&["enable", "kerosene.service"])?;
    let exec_final = systemctl_show_value("ExecStart", "kerosene.service").unwrap_or_default();
    if !exec_final.contains("--listen") {
        run_systemctl(&["enable", "--now", "kerosene-listen-check.timer"])?;
    }

    if !header_path.exists() && opts.mode == SetupMode::NoInit {
        println!();
        println!(
            "Kerosene is installed, but no vault exists in {} yet (--no-init).",
            opts.data_dir.display()
        );
        println!("Initialize or restore a vault, then start the service with:");
        println!("  sudo systemctl start kerosene");
        return Ok(ExitCode::SUCCESS);
    }

    // 6. Start or restart the service and wait until it is listening.
    if was_active {
        println!("== Restarting kerosene.service");
        run_systemctl(&["restart", "kerosene.service"])?;
    } else {
        println!("== Starting kerosene.service");
        run_systemctl(&["start", "kerosene.service"])?;
    }

    let invocation_id = systemctl_show_value("InvocationID", "kerosene.service").unwrap_or_default();
    let expected = expected_listen_count(&exec_final, Path::new(detect_listen::DEFAULT_LISTEN_ENV_PATH));
    let startup_logs = wait_for_startup(&invocation_id, expected)?;

    // 7. Browser-setup mode output, or running vault summary.
    if !header_path.exists() && opts.mode == SetupMode::BrowserSetup {
        println!();
        println!("Kerosene is running in setup mode.");
        println!("Open the link below (or scan the QR code) to create your vault in the browser:");
        println!();
        let code = crate::print_setup_code(&opts.data_dir, None)?;
        println!("  Reminder: open your listening port (default 8443/tcp) on your LAN firewall");
        println!("  if enabled. kerosene-listen-check.timer checks every 60 s and restarts");
        println!("  Kerosene if this host's LAN IP changes.");
        run_doctor(opts);
        return Ok(code);
    }

    print_running_summary(
        &opts.data_dir,
        &startup_logs,
        &explicit_listens,
        local_host.as_deref(),
    );
    run_doctor(opts);
    Ok(ExitCode::SUCCESS)
}

fn validate_options(opts: &SetupOptions) -> Result<()> {
    for addr in &opts.listen {
        if addr.ip().is_unspecified() {
            return Err("refusing to listen on all interfaces; give the LAN address instead".into());
        }
    }
    if opts.port == 0 {
        return Err("--port must be non-zero".into());
    }
    Ok(())
}

fn ensure_root(euid: u32) -> Result<()> {
    if euid != 0 {
        return Err("run `kerosene setup` with sudo or as root".into());
    }
    Ok(())
}

fn resolve_binary_path() -> PathBuf {
    std::env::current_exe()
        .and_then(fs::canonicalize)
        .unwrap_or_else(|_| PathBuf::from(PKG_BIN_PATH))
}

fn is_packaged_binary(bin: &Path) -> bool {
    bin == Path::new(PKG_BIN_PATH)
}

fn check_install_coexistence(
    bin_path: &Path,
    etc_unit: &Path,
    pkg_unit: &Path,
    local_bin: &Path,
) -> Result<()> {
    // Only block when running the packaged binary (or when a packaged unit exists
    // and we are not explicitly invoked as /usr/local/bin/kerosene by install.sh).
    let running_packaged = is_packaged_binary(bin_path) || (pkg_unit.exists() && bin_path != local_bin);
    if !running_packaged {
        return Ok(());
    }
    let has_etc_unit = etc_unit.exists();
    let has_local_bin = local_bin.exists();
    if has_etc_unit || has_local_bin {
        let mut found = Vec::new();
        if has_etc_unit {
            found.push(etc_unit.display().to_string());
        }
        if has_local_bin {
            found.push(local_bin.display().to_string());
        }
        return Err(format!(
            "an install.sh installation is still present ({}) and overrides the packaged service.\n\
             Switch over without touching your vault:\n  \
             sudo ./install.sh --uninstall\n  \
             sudo kerosene setup",
            found.join(", ")
        )
        .into());
    }
    Ok(())
}

fn stale_dropin_warnings(bin_path: &Path, dropin_dir: &Path) -> Vec<String> {
    if !is_packaged_binary(bin_path) {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(dropin_dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("conf"))
        .collect();
    paths.sort();

    let mut warnings = Vec::new();
    for path in paths {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let references_local = text.lines().any(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty()
                && !trimmed.starts_with('#')
                && !trimmed.starts_with(';')
                && trimmed.contains(LOCAL_BIN_PATH)
        });
        if references_local {
            warnings.push(format!(
                "drop-in {} references {LOCAL_BIN_PATH}; update it to {PKG_BIN_PATH} (file left untouched)",
                path.display()
            ));
        }
    }
    warnings
}

pub(crate) fn lookup_kerosene_ids() -> Option<(u32, u32)> {
    let name = CString::new("kerosene").ok()?;
    // SAFETY: getpwnam/getgrnam take a valid NUL-terminated string. Called
    // single-threaded in the setup CLI before any worker threads exist.
    unsafe {
        let pw = libc::getpwnam(name.as_ptr());
        let gr = libc::getgrnam(name.as_ptr());
        if pw.is_null() || gr.is_null() {
            None
        } else {
            Some(((*pw).pw_uid, (*gr).gr_gid))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TlsSetupAction {
    MigratedAndReused(String),
    Reused(String),
    Replaced { reason: String, fingerprint: String },
    Created(String),
}

fn required_tls_names(
    local_host: Option<&str>,
    explicit_listens: &[SocketAddr],
    detected_ips: &[IpAddr],
) -> Vec<String> {
    let mut req = Vec::new();
    if let Some(h) = local_host {
        req.push(h.to_owned());
    }
    for addr in explicit_listens {
        let ip = addr.ip().to_string();
        if !req.contains(&ip) {
            req.push(ip);
        }
    }
    if req.is_empty() {
        req.push("localhost".to_owned());
        for ip in detected_ips {
            let s = ip.to_string();
            if !req.contains(&s) {
                req.push(s);
            }
        }
    }
    req
}

/// Names for a new certificate. Includes every required one: the name in
/// `/etc/hostname` can differ from the kernel's, and a certificate without it
/// would be replaced on every setup.
fn generate_tls_names(
    required: &[String],
    explicit_listens: &[SocketAddr],
    ts_listen: Option<SocketAddr>,
    detected_ips: &[IpAddr],
) -> Vec<String> {
    let mut names = kerosene_server::tls::default_names();
    names.extend(required.iter().cloned());
    for addr in explicit_listens.iter().chain(ts_listen.iter()) {
        let ip = addr.ip().to_string();
        if !names.contains(&ip) {
            names.push(ip);
        }
    }
    for ip in detected_ips {
        let s = ip.to_string();
        if !names.contains(&s) {
            names.push(s);
        }
    }
    names.sort();
    names.dedup();
    names
}

fn prepare_system_tls(
    data_dir: &Path,
    system_tls_dir: &Path,
    kerosene_gid: u32,
    required_names: &[String],
    gen_names: &[String],
    now_unix: i64,
) -> Result<TlsSetupAction> {
    let migrated = kerosene_server::tls::migrate_dir_to_system(data_dir, system_tls_dir, kerosene_gid)
        .map_err(|e| {
            format!(
                "failed to migrate TLS certificate to {}: {e}",
                system_tls_dir.display()
            )
        })?;
    if migrated {
        println!(
            "== Moved TLS certificate from {}/tls to {}",
            data_dir.display(),
            system_tls_dir.display()
        );
    }

    // The server prefers the certificate of a vault outside the default folder
    // that has its own; the system one can belong to another vault.
    let in_use = kerosene_server::tls::resolve_dir_with(data_dir, system_tls_dir);
    let own = in_use != system_tls_dir && in_use.join("ca.crt").exists();
    let tls_dir = if own { in_use.as_path() } else { system_tls_dir };
    let generate = || {
        if own {
            kerosene_server::tls::generate(data_dir, gen_names)
        } else {
            kerosene_server::tls::generate_system(system_tls_dir, gen_names, kerosene_gid)
        }
    };

    if tls_dir.exists() {
        match kerosene_server::tls::check_reusable(tls_dir, required_names, now_unix) {
            Ok(fp) => {
                if !own {
                    kerosene_server::tls::ensure_system_perms(tls_dir, kerosene_gid)
                        .map_err(|e| format!("failed to update permissions on {}: {e}", tls_dir.display()))?;
                }
                println!(
                    "== Reusing TLS certificate in {} (CA fingerprint {fp})",
                    tls_dir.display()
                );
                return Ok(if migrated {
                    TlsSetupAction::MigratedAndReused(fp)
                } else {
                    TlsSetupAction::Reused(fp)
                });
            }
            Err(reason) => {
                println!("== Replacing TLS certificate in {} ({reason})", tls_dir.display());
                let fp = generate().map_err(|e| {
                    format!("failed to generate TLS certificate in {}: {e}", tls_dir.display())
                })?;
                println!(
                    "== Created new TLS certificate in {} (CA fingerprint {fp})",
                    tls_dir.display()
                );
                return Ok(TlsSetupAction::Replaced {
                    reason,
                    fingerprint: fp,
                });
            }
        }
    }

    let fp = generate()
        .map_err(|e| format!("failed to generate TLS certificate in {}: {e}", tls_dir.display()))?;
    println!(
        "== Created TLS certificate in {} (CA fingerprint {fp})",
        tls_dir.display()
    );
    Ok(TlsSetupAction::Created(fp))
}

fn ensure_kerosene_user_and_data_dir(data_dir: &Path) -> Result<()> {
    let ids = match lookup_kerosene_ids() {
        Some(ids) => ids,
        None => {
            if Path::new(SYSUSERS_CONF).exists() && command_exists("systemd-sysusers") {
                let _ = Command::new("systemd-sysusers").arg(SYSUSERS_CONF).status();
            }
            lookup_kerosene_ids().ok_or(
                "system user/group 'kerosene' does not exist; run `systemd-sysusers` or reinstall the package",
            )?
        }
    };
    let (uid, gid) = ids;

    if !data_dir.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(data_dir)
            .map_err(|e| format!("failed to create {}: {e}", data_dir.display()))?;
        fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod {} failed: {e}", data_dir.display()))?;
        let cpath =
            CString::new(data_dir.as_os_str().as_bytes()).map_err(|_| "invalid data directory path")?;
        // SAFETY: cpath is a valid NUL-terminated path and uid/gid came from getpwnam/getgrnam.
        if unsafe { libc::chown(cpath.as_ptr(), uid, gid) } != 0 {
            let e = io::Error::last_os_error();
            return Err(format!("chown {} failed: {e}", data_dir.display()).into());
        }
    } else if !data_dir.is_dir() {
        return Err(format!("{} exists and is not a directory", data_dir.display()).into());
    }
    Ok(())
}

fn detect_tailscale_listen(port: u16) -> Result<SocketAddr> {
    let out = Command::new("tailscale")
        .args(["ip", "-6"])
        .output()
        .map_err(|_| "--tailscale requested but `tailscale` is not installed")?;
    let line = String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_owned();
    if line.is_empty() {
        return Err("could not get a Tailscale IPv6 address (`tailscale ip -6`); is tailscaled up?".into());
    }
    let ip: IpAddr = line
        .parse()
        .map_err(|_| format!("invalid Tailscale IPv6 address returned by `tailscale ip -6`: {line}"))?;
    Ok(SocketAddr::new(ip, port))
}

fn is_tailscale_v6(addr: &SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V6(v6) => v6.segments()[0] == 0xfd7a,
        IpAddr::V4(_) => false,
    }
}

fn dir_has_conf_files(dir: &Path) -> bool {
    fs::read_dir(dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| e.path().extension().and_then(|s| s.to_str()) == Some("conf"))
}

fn render_dropin(
    bin: &Path,
    data_dir: &Path,
    explicit_listens: &[SocketAddr],
    ts_listen: Option<SocketAddr>,
    needs_tailscaled: bool,
    has_dropin: bool,
    port: u16,
) -> Option<String> {
    let is_custom_data = data_dir != Path::new(DEFAULT_DATA_DIR);
    let bin_s = bin.display();
    let data_s = data_dir.display();

    if !explicit_listens.is_empty() {
        let mut out = String::new();
        if needs_tailscaled {
            out.push_str("[Unit]\nAfter=tailscaled.service\nWants=tailscaled.service\n\n");
        }
        let mut exec = format!("{bin_s} --data {data_s} serve");
        for addr in explicit_listens {
            exec.push_str(&format!(" --listen {addr}"));
        }
        out.push_str("[Service]\n");
        out.push_str("ExecStartPre=\n");
        out.push_str("ExecStart=\n");
        out.push_str(&format!("ExecStart={exec}\n"));
        if is_custom_data {
            out.push_str(&format!("ReadWritePaths={data_s}\n"));
        }
        return Some(out);
    }

    if needs_tailscaled || (!has_dropin && is_custom_data) || port != 8443 {
        let mut out = String::new();
        if needs_tailscaled {
            out.push_str("[Unit]\nAfter=tailscaled.service\nWants=tailscaled.service\n\n");
        }
        out.push_str("[Service]\n");
        if ts_listen.is_some() || port != 8443 {
            let mut pre = format!("{bin_s} detect-listen --port {port}");
            if let Some(ts) = ts_listen {
                pre.push_str(&format!(" --extra {ts}"));
            }
            out.push_str("ExecStartPre=\n");
            out.push_str(&format!("ExecStartPre=+{pre}\n"));
        }
        if is_custom_data {
            out.push_str("ExecStart=\n");
            out.push_str(&format!("ExecStart={bin_s} --data {data_s} serve\n"));
            out.push_str(&format!("ReadWritePaths={data_s}\n"));
        }
        return Some(out);
    }

    None
}

fn write_atomic_file_0644(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        fs::DirBuilder::new().recursive(true).mode(0o755).create(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o755))?;
    }
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| format!("getrandom failed: {e}"))?;
    let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = path.with_file_name(format!("{file_name}.kerosene-tmp.{}.{hex}", std::process::id()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o644)
        .open(&tmp)?;
    f.write_all(content.as_bytes())?;
    // Explicitly override the 0077 umask set by harden_process.
    f.set_permissions(fs::Permissions::from_mode(0o644))?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    Ok(())
}

fn write_dropin(dropin_dir: &Path, dropin_path: &Path, content: &str) -> Result<()> {
    if !dropin_dir.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(dropin_dir)?;
        fs::set_permissions(dropin_dir, fs::Permissions::from_mode(0o755))?;
    }
    write_atomic_file_0644(dropin_path, content)
}

fn local_mdns_hostname(host_file: &Path) -> Option<String> {
    let raw = fs::read_to_string(host_file).ok()?;
    let host = raw.trim().trim_end_matches('.');
    if host.is_empty() || host.eq_ignore_ascii_case("localhost") {
        return None;
    }
    if host.to_ascii_lowercase().ends_with(".local") {
        let base = &host[..host.len() - ".local".len()];
        if base.is_empty() || base.eq_ignore_ascii_case("localhost") {
            return None;
        }
        Some(host.to_owned())
    } else {
        Some(format!("{host}.local"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MdnsResponder {
    Avahi,
    Resolved,
    None,
}

pub(crate) fn detect_mdns_responder(resolved_conf: &Path) -> MdnsResponder {
    if systemctl_is_active("avahi-daemon.service") {
        return MdnsResponder::Avahi;
    }
    if systemctl_is_active("systemd-resolved.service") {
        if let Ok(out) = Command::new("resolvectl").arg("mdns").output() {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.lines().any(line_has_colon_yes) {
                return MdnsResponder::Resolved;
            }
        }
        if file_enables_multicast_dns(resolved_conf) {
            return MdnsResponder::Resolved;
        }
        let dropin_dir = PathBuf::from(format!("{}.d", resolved_conf.display()));
        if let Ok(entries) = fs::read_dir(&dropin_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("conf") && file_enables_multicast_dns(&p) {
                    return MdnsResponder::Resolved;
                }
            }
        }
    }
    MdnsResponder::None
}

fn line_has_colon_yes(line: &str) -> bool {
    let Some((_, val)) = line.split_once(':') else {
        return false;
    };
    val.split_whitespace()
        .next()
        .is_some_and(|w| w.eq_ignore_ascii_case("yes"))
}

fn file_enables_multicast_dns(path: &Path) -> bool {
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    text.lines().any(|line| {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            k.trim().eq_ignore_ascii_case("MulticastDNS")
                && v.split_whitespace()
                    .next()
                    .is_some_and(|w| w.eq_ignore_ascii_case("yes"))
        } else {
            false
        }
    })
}

fn print_mdns_hint() {
    let has_avahi_unit = Command::new("systemctl")
        .args(["list-unit-files", "avahi-daemon.service"])
        .output()
        .ok()
        .is_some_and(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .any(|l| l.starts_with("avahi-daemon.service"))
        });
    if has_avahi_unit {
        println!("  sudo systemctl enable --now avahi-daemon");
    } else if command_exists("apt-get") {
        println!("  sudo apt install avahi-daemon libnss-mdns");
    } else if command_exists("dnf") {
        println!("  sudo dnf install avahi nss-mdns && sudo systemctl enable --now avahi-daemon");
    } else if command_exists("pacman") {
        println!("  sudo pacman -S avahi nss-mdns && sudo systemctl enable --now avahi-daemon");
    } else if command_exists("zypper") {
        println!("  sudo zypper install avahi nss-mdns && sudo systemctl enable --now avahi-daemon");
    } else {
        println!("  Install and enable avahi-daemon (or enable MulticastDNS=yes in systemd-resolved).");
    }
}

fn avahi_has_allow_interface(iface: &str, conf: &Path) -> bool {
    let Ok(text) = fs::read_to_string(conf) else {
        return false;
    };
    let mut in_server = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_server = trimmed == "[server]";
            continue;
        }
        if in_server
            && !trimmed.starts_with('#')
            && !trimmed.starts_with(';')
            && let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == "allow-interfaces"
            && v.trim() == iface
        {
            return true;
        }
    }
    false
}

/// Records the original `allow-interfaces` line under `[server]` once in
/// `backup` (same format as `install.sh`), updates `conf` atomically to set
/// `allow-interfaces=<iface>`, and restarts `avahi-daemon.service` if active.
fn configure_avahi_allow_interfaces(iface: &str, conf: &Path, backup: &Path) -> Result<()> {
    if iface.is_empty() || !conf.is_file() {
        return Err("avahi-daemon.conf not found or interface is empty".into());
    }
    let text = fs::read_to_string(conf)?;
    if !backup.exists() {
        let backup_content = extract_avahi_backup_record(&text);
        write_atomic_file_0644(backup, &backup_content)?;
    }
    let updated = rewrite_avahi_allow_interfaces(&text, iface);
    write_atomic_file_0644(conf, &updated)?;
    if systemctl_is_active("avahi-daemon.service") {
        run_systemctl(&["restart", "avahi-daemon.service"])?;
    }
    Ok(())
}

fn extract_avahi_backup_record(conf_text: &str) -> String {
    let mut in_server = false;
    let mut active: Option<&str> = None;
    let mut commented: Option<&str> = None;
    for line in conf_text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_server = trimmed == "[server]";
            continue;
        }
        if !in_server {
            continue;
        }
        if active.is_none()
            && !trimmed.starts_with('#')
            && !trimmed.starts_with(';')
            && let Some((k, _)) = trimmed.split_once('=')
            && k.trim() == "allow-interfaces"
        {
            active = Some(line);
        } else if commented.is_none()
            && let Some(rest) = trimmed.strip_prefix('#')
            && let Some((k, _)) = rest.trim().split_once('=')
            && k.trim() == "allow-interfaces"
        {
            commented = Some(line);
        }
    }
    match active.or(commented) {
        Some(orig) => format!("state=present\nline={orig}\n"),
        None => "state=absent\n".to_owned(),
    }
}

fn rewrite_avahi_allow_interfaces(conf_text: &str, iface: &str) -> String {
    let mut out = String::with_capacity(conf_text.len() + 64);
    let mut in_server = false;
    let mut saw_server = false;
    let mut written = false;

    for line in conf_text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            if in_server && !written {
                out.push_str(&format!("allow-interfaces={iface}\n"));
                written = true;
            }
            if trimmed == "[server]" {
                in_server = true;
                saw_server = true;
            } else {
                in_server = false;
            }
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if in_server && is_allow_interfaces_line(trimmed) {
            if !written {
                out.push_str(&format!("allow-interfaces={iface}\n"));
                written = true;
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }

    if !saw_server {
        out.push_str(&format!("\n[server]\nallow-interfaces={iface}\n"));
    } else if in_server && !written {
        out.push_str(&format!("allow-interfaces={iface}\n"));
    }
    out
}

fn is_allow_interfaces_line(trimmed: &str) -> bool {
    let s = trimmed.strip_prefix('#').map_or(trimmed, str::trim_start);
    matches!(s.split_once('='), Some((k, _)) if k.trim() == "allow-interfaces")
}

fn check_and_configure_mdns(
    iface: Option<&str>,
    avahi_mode: AvahiMode,
    avahi_conf: &Path,
    avahi_backup: &Path,
    host_file: &Path,
) -> Result<Option<String>> {
    let responder = detect_mdns_responder(Path::new(RESOLVED_CONF));
    let local_host = local_mdns_hostname(host_file);

    match responder {
        MdnsResponder::Avahi => {
            println!("== mDNS responder: avahi-daemon is active");
            if let Some(iface) = iface
                && avahi_conf.is_file()
                && !avahi_has_allow_interface(iface, avahi_conf)
            {
                let do_avahi = match avahi_mode {
                    AvahiMode::Yes => true,
                    AvahiMode::No => false,
                    AvahiMode::Ask => {
                        if crate::secrets::is_tty(0) {
                            let host_label = local_host.as_deref().unwrap_or("<hostname>.local");
                            print!(
                                "Restrict avahi-daemon to interface '{iface}' so Docker/VPN addresses are not advertised for {host_label}? (backs up {}) [y/N]: ",
                                avahi_conf.display()
                            );
                            let _ = io::stdout().flush();
                            let mut ans = String::new();
                            let _ = io::stdin().lock().read_line(&mut ans);
                            let ans = ans.trim().to_ascii_lowercase();
                            ans == "y" || ans == "yes"
                        } else {
                            println!(
                                "  Note: pass --configure-avahi to restrict avahi-daemon to {iface} (or set allow-interfaces={iface} in {}).",
                                avahi_conf.display()
                            );
                            false
                        }
                    }
                };
                if do_avahi {
                    configure_avahi_allow_interfaces(iface, avahi_conf, avahi_backup)?;
                    println!(
                        "== Configured avahi-daemon allow-interfaces={iface} (backup: {})",
                        avahi_backup.display()
                    );
                }
            }
        }
        MdnsResponder::Resolved => {
            println!("== mDNS responder: systemd-resolved (MulticastDNS enabled)");
        }
        MdnsResponder::None => {
            let host_label = local_host.as_deref().unwrap_or("<hostname>.local");
            println!("== Note: no active mDNS responder found (needed for https://{host_label}:8443)");
            println!("   To enable .local names on your LAN, run:");
            print_mdns_hint();
        }
    }

    Ok(local_host)
}

fn expected_listen_count(exec_line: &str, listen_env_path: &Path) -> usize {
    let flag_count = exec_line.matches("--listen").count();
    if flag_count >= 1 {
        return flag_count;
    }
    if let Some(env) = detect_listen::read_listen_env(listen_env_path)
        && !env.listen.is_empty()
    {
        return env.listen.len();
    }
    1
}

fn wait_for_startup(invocation_id: &str, expected_listens: usize) -> Result<String> {
    if invocation_id.is_empty() {
        return Err("could not determine InvocationID for kerosene.service".into());
    }
    let deadline = Instant::now() + Duration::from_secs(30);

    while Instant::now() < deadline {
        let cur_inv = systemctl_show_value("InvocationID", "kerosene.service").unwrap_or_default();
        let active = systemctl_show_value("ActiveState", "kerosene.service").unwrap_or_default();
        let sub = systemctl_show_value("SubState", "kerosene.service").unwrap_or_default();

        if cur_inv != invocation_id
            || matches!(active.as_str(), "failed" | "inactive" | "deactivating")
            || matches!(sub.as_str(), "auto-restart" | "dead" | "failed" | "exited")
        {
            std::thread::sleep(Duration::from_millis(200));
            eprintln!("error: kerosene.service exited during startup (state: {active}/{sub})");
            dump_invocation_journal(invocation_id);
            return Err("kerosene.service failed during startup".into());
        }

        if active == "active" && sub == "running" {
            let logs = read_invocation_logs(invocation_id);
            let listening_count = logs
                .lines()
                .filter(|l| l.starts_with("listening on https://"))
                .count();
            if listening_count >= expected_listens {
                let cur_inv2 = systemctl_show_value("InvocationID", "kerosene.service").unwrap_or_default();
                let active2 = systemctl_show_value("ActiveState", "kerosene.service").unwrap_or_default();
                let sub2 = systemctl_show_value("SubState", "kerosene.service").unwrap_or_default();
                if cur_inv2 == invocation_id && active2 == "active" && sub2 == "running" {
                    return Ok(logs);
                }
            }
        }

        std::thread::sleep(Duration::from_millis(250));
    }

    eprintln!("error: timed out after 30s waiting for kerosene.service to start listening");
    dump_invocation_journal(invocation_id);
    Err("timed out waiting for kerosene.service to start listening".into())
}

fn read_invocation_logs(invocation_id: &str) -> String {
    Command::new("journalctl")
        .args([
            "--no-pager",
            "-o",
            "cat",
            &format!("_SYSTEMD_INVOCATION_ID={invocation_id}"),
        ])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

fn dump_invocation_journal(invocation_id: &str) {
    eprintln!("Journal output for this start (InvocationID {invocation_id}):");
    if let Ok(out) = Command::new("journalctl")
        .args([
            "--no-pager",
            &format!("_SYSTEMD_INVOCATION_ID={invocation_id}"),
            "+",
            &format!("INVOCATION_ID={invocation_id}"),
        ])
        .output()
    {
        let _ = io::stderr().write_all(&out.stdout);
    }
}

fn extract_qr_block(startup_logs: &str) -> String {
    let mut out = Vec::new();
    let mut show = false;
    for line in startup_logs.lines() {
        if line.starts_with("Add a device:") {
            show = true;
        } else if line.starts_with("sandbox:")
            || line.starts_with("backups:")
            || line.starts_with("listening on https://")
        {
            show = false;
        }
        if show {
            out.push(line);
        }
    }
    out.join("\n")
}

fn print_running_summary(
    data_dir: &Path,
    startup_logs: &str,
    explicit_listens: &[SocketAddr],
    local_host: Option<&str>,
) {
    let ca_fingerprint = kerosene_server::tls::ca_fingerprint(data_dir).ok();
    let mut urls = Vec::new();
    let mut lan_urls = Vec::new();
    for line in startup_logs.lines() {
        if let Some(url) = line.strip_prefix("listening on ")
            && url.starts_with("https://")
        {
            urls.push(url.to_owned());
            if !url.starts_with("https://127.0.0.1:") && !url.starts_with("https://[::1]:") {
                lan_urls.push(url.to_owned());
            }
        }
    }
    if urls.is_empty() && !explicit_listens.is_empty() {
        for addr in explicit_listens {
            let url = format!("https://{addr}");
            urls.push(url.clone());
            if !addr.ip().is_loopback() {
                lan_urls.push(url);
            }
        }
    }

    let primary_port = lan_urls
        .first()
        .or(urls.first())
        .and_then(|u| u.rsplit_once(':'))
        .map(|(_, p)| p)
        .unwrap_or("8443");

    let qr_block = extract_qr_block(startup_logs);

    println!();
    println!("Kerosene is running.");
    if let Some(host) = local_host
        && !lan_urls.is_empty()
    {
        println!("  URL: https://{host}:{primary_port}");
        for url in &lan_urls {
            println!("  Fallback (IP): {url}");
        }
    } else {
        for url in &urls {
            println!("  URL: {url}");
        }
    }
    if let Some(fp) = ca_fingerprint {
        println!("  CA fingerprint: {fp}");
        println!("  Compare this fingerprint when your browser or phone asks to trust the certificate.");
    }
    println!(
        "  CA certificate: {}",
        kerosene_server::tls::TlsPaths::new(data_dir).ca_cert.display()
    );
    if !qr_block.is_empty() {
        println!();
        println!("{qr_block}");
    }
    println!();
    println!("  Reminder: open your listening port (default 8443/tcp) on your LAN firewall");
    println!("  if enabled. kerosene-listen-check.timer checks every 60 s and restarts");
    println!("  Kerosene if this host's LAN IP changes.");
}

fn run_doctor(opts: &SetupOptions) {
    println!();
    println!("== Running kerosene doctor");
    let code = doctor::run(&doctor::DoctorOptions {
        explicit_data_dir: Some(opts.data_dir.clone()),
        json: false,
        url: None,
        backup_dir: None,
    });
    if code != ExitCode::SUCCESS {
        eprintln!("warning: kerosene doctor reported issues above");
    }
}

fn command_exists(name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file()
            && fs::metadata(&candidate)
                .map(|m| m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

fn systemctl_is_active(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .is_ok_and(|s| s.success())
}

fn systemctl_show_value(prop: &str, unit: &str) -> Option<String> {
    let out = Command::new("systemctl")
        .args(["show", "-p", prop, "--value", unit])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn run_systemctl(args: &[&str]) -> Result<()> {
    let status = Command::new("systemctl")
        .args(args)
        .status()
        .map_err(|e| format!("failed to execute systemctl {}: {e}", args.join(" ")))?;
    if !status.success() {
        return Err(format!("systemctl {} failed", args.join(" ")).into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("kerosene-setup-test-{tag}-{hex}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn refuses_non_root() {
        let err = ensure_root(1000).unwrap_err().to_string();
        assert!(err.contains("sudo") || err.contains("root"), "got: {err}");
        assert!(ensure_root(0).is_ok());
    }

    #[test]
    fn validates_options_rejects_unspecified_and_zero_port() {
        let mut opts = SetupOptions {
            data_dir: PathBuf::from(DEFAULT_DATA_DIR),
            listen: vec!["0.0.0.0:8443".parse().unwrap()],
            tailscale: false,
            avahi: AvahiMode::Ask,
            mode: SetupMode::BrowserSetup,
            port: 8443,
            allow_unlocked_memory: false,
        };
        assert!(validate_options(&opts).is_err());

        opts.listen = vec!["[::]:8443".parse().unwrap()];
        assert!(validate_options(&opts).is_err());

        opts.listen = vec!["192.168.1.20:8443".parse().unwrap()];
        assert!(validate_options(&opts).is_ok());

        opts.port = 0;
        assert!(validate_options(&opts).is_err());
    }

    #[test]
    fn render_dropin_handles_automatic_explicit_tailscale_and_custom_data() {
        let pkg = Path::new(PKG_BIN_PATH);
        let default_data = Path::new(DEFAULT_DATA_DIR);
        let custom_data = Path::new("/srv/vault");

        // Pure automatic default needs no drop-in.
        assert_eq!(
            render_dropin(pkg, default_data, &[], None, false, false, 8443),
            None
        );

        // Explicit --listen uses the running binary path and clears ExecStartPre.
        let explicit = render_dropin(
            pkg,
            default_data,
            &["192.168.1.20:8443".parse().unwrap()],
            None,
            false,
            false,
            8443,
        )
        .unwrap();
        assert!(explicit.contains("ExecStartPre=\n"));
        assert!(explicit.contains(
            "ExecStart=/usr/bin/kerosene --data /var/lib/kerosene serve --listen 192.168.1.20:8443\n"
        ));
        assert!(!explicit.contains("ReadWritePaths="));
        assert!(!explicit.contains("tailscaled.service"));

        // Automatic + Tailscale + custom data dir.
        let ts: SocketAddr = "[fd7a:115c:a1e0::1]:8443".parse().unwrap();
        let auto_ts = render_dropin(
            Path::new(LOCAL_BIN_PATH),
            custom_data,
            &[],
            Some(ts),
            true,
            false,
            8443,
        )
        .unwrap();
        assert!(auto_ts.contains("After=tailscaled.service\n"));
        assert!(auto_ts.contains("Wants=tailscaled.service\n"));
        assert!(auto_ts.contains(
            "ExecStartPre=+/usr/local/bin/kerosene detect-listen --port 8443 --extra [fd7a:115c:a1e0::1]:8443\n"
        ));
        assert!(auto_ts.contains("ExecStart=/usr/local/bin/kerosene --data /srv/vault serve\n"));
        assert!(auto_ts.contains("ReadWritePaths=/srv/vault\n"));
    }

    #[test]
    fn coexistence_blocks_packaged_setup_when_install_sh_exists() {
        let d = temp_dir("coexist");
        let etc_unit = d.join("etc-kerosene.service");
        let pkg_unit = d.join("pkg-kerosene.service");
        let local_bin = d.join("local-kerosene");

        fs::write(&pkg_unit, "[Unit]\n").unwrap();
        // Clean package install: allowed.
        assert!(check_install_coexistence(Path::new(PKG_BIN_PATH), &etc_unit, &pkg_unit, &local_bin).is_ok());

        // /etc unit present: blocked with switch-over guidance.
        fs::write(&etc_unit, "[Unit]\n").unwrap();
        let err = check_install_coexistence(Path::new(PKG_BIN_PATH), &etc_unit, &pkg_unit, &local_bin)
            .unwrap_err()
            .to_string();
        assert!(err.contains("install.sh --uninstall"), "got: {err}");
        assert!(err.contains("kerosene setup"), "got: {err}");

        // Running as /usr/local/bin/kerosene (from install.sh) is NOT blocked.
        assert!(check_install_coexistence(&local_bin, &etc_unit, &pkg_unit, &local_bin).is_ok());

        // Only /usr/local/bin/kerosene present: still blocked for packaged setup.
        fs::remove_file(&etc_unit).unwrap();
        fs::write(&local_bin, "bin").unwrap();
        assert!(
            check_install_coexistence(Path::new(PKG_BIN_PATH), &etc_unit, &pkg_unit, &local_bin).is_err()
        );

        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn stale_dropin_warnings_flags_usr_local_bin_without_modifying_files() {
        let d = temp_dir("dropins");
        let ovr = d.join("override.conf");
        let content = "[Service]\nExecStart=\nExecStart=/usr/local/bin/kerosene serve\n";
        fs::write(&ovr, content).unwrap();

        let warns = stale_dropin_warnings(Path::new(PKG_BIN_PATH), &d);
        assert_eq!(warns.len(), 1);
        assert!(warns[0].contains("override.conf"));
        assert!(warns[0].contains("/usr/local/bin/kerosene"));
        // File must never be modified.
        assert_eq!(fs::read_to_string(&ovr).unwrap(), content);

        // Commented-only reference does not warn.
        fs::write(
            &ovr,
            "# /usr/local/bin/kerosene\n[Service]\nExecStart=/usr/bin/kerosene serve\n",
        )
        .unwrap();
        assert!(stale_dropin_warnings(Path::new(PKG_BIN_PATH), &d).is_empty());

        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn avahi_backup_and_rewrite_match_install_sh_format() {
        let orig = "[server]\nuse-ipv4=yes\n#allow-interfaces=eth0\nratelimit-interval-usec=1000000\n\n[wide-area]\nenable-wide-area=yes\n";
        let bak = extract_avahi_backup_record(orig);
        assert_eq!(bak, "state=present\nline=#allow-interfaces=eth0\n");

        let updated = rewrite_avahi_allow_interfaces(orig, "enp3s0");
        assert!(updated.contains("allow-interfaces=enp3s0\n"));
        assert!(!updated.contains("#allow-interfaces=eth0"));
        assert!(updated.contains("enable-wide-area=yes\n"));

        let no_line = "[server]\nuse-ipv4=yes\n\n[publish]\npublish-addresses=yes\n";
        assert_eq!(extract_avahi_backup_record(no_line), "state=absent\n");
        let updated2 = rewrite_avahi_allow_interfaces(no_line, "eth0");
        assert!(updated2.contains("allow-interfaces=eth0\n[publish]"));
        assert!(updated2.contains("use-ipv4=yes\n"));
        assert!(updated2.contains("publish-addresses=yes\n"));
    }

    #[test]
    fn expected_listen_count_uses_flags_or_listen_env() {
        let d = temp_dir("listen-count");
        let env_file = d.join("listen.env");
        fs::write(
            &env_file,
            "KEROSENE_LISTEN=127.0.0.1:8443,192.168.1.20:8443,[fd00::20]:8443\n",
        )
        .unwrap();

        assert_eq!(expected_listen_count("/usr/bin/kerosene serve", &env_file), 3);
        assert_eq!(
            expected_listen_count("/usr/bin/kerosene serve --listen 192.168.1.20:8443", &env_file),
            1
        );
        assert_eq!(
            expected_listen_count(
                "/usr/bin/kerosene serve --listen 127.0.0.1:8443 --listen 192.168.1.20:8443",
                &env_file
            ),
            2
        );
        assert_eq!(
            expected_listen_count("/usr/bin/kerosene serve", &d.join("missing.env")),
            1
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn extract_qr_block_and_local_hostname_behave_like_install_sh() {
        let logs = "\
CA certificate: /var/lib/kerosene/tls/ca.crt
CA fingerprint: AA:BB:CC:DD

Add a device: scan this code, or open https://nas.local:8443/setup#fp=aabbccdd
████████
  Fallback (IP): https://192.168.1.20:8443/setup#fp=aabbccdd
sandbox: landlock PartiallyEnforced, seccomp denies 58 system calls
listening on https://127.0.0.1:8443
";
        let qr = extract_qr_block(logs);
        assert!(qr.contains("Add a device:"));
        assert!(qr.contains("████████"));
        assert!(qr.contains("Fallback (IP):"));
        assert!(!qr.contains("sandbox:"));

        let d = temp_dir("host");
        let h1 = d.join("h1");
        fs::write(&h1, "nas\n").unwrap();
        assert_eq!(local_mdns_hostname(&h1).as_deref(), Some("nas.local"));
        fs::write(&h1, "nas.local\n").unwrap();
        assert_eq!(local_mdns_hostname(&h1).as_deref(), Some("nas.local"));
        fs::write(&h1, "localhost\n").unwrap();
        assert_eq!(local_mdns_hostname(&h1), None);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn prepare_system_tls_migrates_reuses_and_replaces_with_reason() {
        let d = temp_dir("tls");
        let data = d.join("data");
        let sys = d.join("etc/kerosene/tls");
        fs::create_dir_all(&data).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let cert_names = vec!["localhost".into(), "nas.local".into(), "192.168.1.20".into()];

        // 1. Fresh install creates /etc/kerosene/tls.
        let created = prepare_system_tls(&data, &sys, 0, &["nas.local".into()], &cert_names, now).unwrap();
        let TlsSetupAction::Created(fp1) = created else {
            panic!("expected Created, got {created:?}");
        };

        // 2. Purge vault (delete data dir) + reinstall on same host reuses the CA.
        fs::remove_dir_all(&data).unwrap();
        fs::create_dir_all(&data).unwrap();
        let reused = prepare_system_tls(&data, &sys, 0, &["nas.local".into()], &cert_names, now).unwrap();
        assert_eq!(reused, TlsSetupAction::Reused(fp1.clone()));

        // A host whose /etc/hostname differs from the kernel's name keeps its CA too.
        let required = required_tls_names(Some("only-in-etc-hostname.local"), &[], &[]);
        let names = generate_tls_names(&required, &[], None, &[]);
        let other = d.join("other/tls");
        let first = prepare_system_tls(&data, &other, 0, &required, &names, now).unwrap();
        let TlsSetupAction::Created(fp) = first else {
            panic!("expected Created, got {first:?}");
        };
        let again = prepare_system_tls(&data, &other, 0, &required, &names, now).unwrap();
        assert_eq!(again, TlsSetupAction::Reused(fp));

        // 3. Reinstall after hostname change replaces and reports why.
        let new_gen = vec!["localhost".into(), "renamed.local".into(), "192.168.1.20".into()];
        let replaced = prepare_system_tls(&data, &sys, 0, &["renamed.local".into()], &new_gen, now).unwrap();
        match replaced {
            TlsSetupAction::Replaced { reason, fingerprint } => {
                assert!(reason.contains("renamed.local"), "{reason}");
                assert_ne!(fingerprint, fp1);
            }
            other => panic!("expected Replaced, got {other:?}"),
        }

        // 4. Expired certificate is replaced with reason.
        let expired = prepare_system_tls(
            &data,
            &sys,
            0,
            &["renamed.local".into()],
            &new_gen,
            now + 900 * 86_400,
        )
        .unwrap();
        match expired {
            TlsSetupAction::Replaced { reason, .. } => assert!(reason.contains("expired"), "{reason}"),
            other => panic!("expected Replaced for expired cert, got {other:?}"),
        }

        // 5. Upgrade from 1.3.x migrates DATA/tls -> /etc/kerosene/tls once and deletes old files.
        fs::remove_dir_all(&sys).unwrap();
        let legacy_fp = kerosene_server::tls::generate(&data, &cert_names).unwrap();
        let migrated = prepare_system_tls(&data, &sys, 0, &["nas.local".into()], &cert_names, now).unwrap();
        assert_eq!(migrated, TlsSetupAction::MigratedAndReused(legacy_fp));
        assert!(!data.join("tls").exists());
        assert!(sys.join("ca.crt").is_file());

        fs::remove_dir_all(&d).unwrap();
    }

    /// The server uses the certificate of a vault outside the default folder
    /// that has its own, so setup checks and replaces that one.
    #[test]
    fn prepare_system_tls_uses_the_certificate_the_server_uses() {
        use kerosene_server::tls::{ca_fingerprint_in_dir, generate, generate_system, resolve_dir_with};
        let d = temp_dir("tls-own");
        let data = d.join("vault");
        let sys = d.join("etc/kerosene/tls");
        fs::create_dir_all(&data).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let sys_fp = generate_system(&sys, &["nas.local".into()], 0).unwrap();
        let own_fp = generate(&data, &["vault.local".into()]).unwrap();
        assert_eq!(resolve_dir_with(&data, &sys), data.join("tls"));

        // Only the vault's own certificate has this name.
        let names = vec!["vault.local".into()];
        let action = prepare_system_tls(&data, &sys, 0, &names, &names, now).unwrap();
        assert_eq!(action, TlsSetupAction::Reused(own_fp.clone()));

        // Only the system certificate has this name.
        let names = vec!["nas.local".into()];
        let action = prepare_system_tls(&data, &sys, 0, &names, &names, now).unwrap();
        let TlsSetupAction::Replaced { reason, fingerprint } = action else {
            panic!("expected Replaced, got {action:?}");
        };
        assert!(reason.contains("nas.local"), "{reason}");
        assert_ne!(fingerprint, own_fp);
        assert_eq!(resolve_dir_with(&data, &sys), data.join("tls"));
        assert_eq!(ca_fingerprint_in_dir(&data.join("tls")).unwrap(), fingerprint);

        // Files that are links stay in use.
        fs::rename(data.join("tls/names.txt"), d.join("names.txt")).unwrap();
        std::os::unix::fs::symlink(d.join("names.txt"), data.join("tls/names.txt")).unwrap();
        let action = prepare_system_tls(&data, &sys, 0, &names, &names, now).unwrap();
        assert_eq!(action, TlsSetupAction::Reused(fingerprint));

        fs::remove_file(data.join("tls/server.key")).unwrap();
        let action = prepare_system_tls(&data, &sys, 0, &names, &names, now).unwrap();
        let TlsSetupAction::Replaced { reason, .. } = action else {
            panic!("expected Replaced, got {action:?}");
        };
        assert_eq!(reason, "missing server.key");
        assert_eq!(ca_fingerprint_in_dir(&sys).unwrap(), sys_fp);

        fs::remove_dir_all(&d).unwrap();
    }
}
