//! `kerosene doctor`: non-secret health check for a Kerosene server install.
//!
//! Reads and prints nothing secret (no vault password, no keys, no decrypted
//! filenames). Exits 1 if any check reports `FAIL`.

use std::collections::{HashSet, VecDeque};
use std::ffi::{CStr, CString};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::setup::{MdnsResponder, RESOLVED_CONF, detect_mdns_responder};

const BINARY_VERSION: &str = env!("CARGO_PKG_VERSION");
const SHIPPED_UNIT: &str = include_str!("../../../dist/kerosene.service");
const ETC_UNIT_PATH: &str = "/etc/systemd/system/kerosene.service";
const PKG_UNIT_PATH: &str = "/usr/lib/systemd/system/kerosene.service";
const LOCAL_BIN_PATH: &str = "/usr/local/bin/kerosene";
const PKG_BIN_PATH: &str = "/usr/bin/kerosene";
const DROPIN_DIR: &str = "/etc/systemd/system/kerosene.service.d";
const MIN_MEMLOCK_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
const WARN_FREE_BYTES: u64 = 5 * 1024 * 1024 * 1024; // 5 GiB
const WARN_FREE_PCT: f64 = 10.0;
const CERT_WARN_DAYS: i64 = 30;
const BACKUP_STALE_SECS: i64 = 48 * 3600;
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
/// Above a vault of 100,000 photos with their thumbnails, previews and up to
/// 65,536 shard folders, so only far larger vaults get a partial scan.
const OWNERSHIP_SCAN_LIMIT: usize = 1_000_000;

/// Options for [`run`].
pub struct DoctorOptions {
    /// Explicitly configured `--data` or `KEROSENE_DATA`, if any.
    pub explicit_data_dir: Option<PathBuf>,
    pub json: bool,
    pub url: Option<String>,
    pub backup_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Ok,
    Warn,
    Fail,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Status::Ok => "OK",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Check {
    id: &'static str,
    status: Status,
    message: String,
    fix: Option<String>,
}

impl Check {
    fn ok(id: &'static str, message: impl Into<String>) -> Self {
        Check {
            id,
            status: Status::Ok,
            message: message.into(),
            fix: None,
        }
    }

    fn warn(id: &'static str, message: impl Into<String>, fix: impl Into<String>) -> Self {
        Check {
            id,
            status: Status::Warn,
            message: message.into(),
            fix: Some(fix.into()),
        }
    }

    fn fail(id: &'static str, message: impl Into<String>, fix: impl Into<String>) -> Self {
        Check {
            id,
            status: Status::Fail,
            message: message.into(),
            fix: Some(fix.into()),
        }
    }

    fn format_line(&self) -> String {
        match &self.fix {
            Some(fix) => format!(
                "{:<4} {}: {} — {}",
                self.status.as_str(),
                self.id,
                self.message,
                fix
            ),
            None => format!("{:<4} {}: {}", self.status.as_str(), self.id, self.message),
        }
    }

    fn to_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("id".into(), json!(self.id));
        obj.insert("status".into(), json!(self.status.as_str()));
        obj.insert("message".into(), json!(self.message));
        if let Some(fix) = &self.fix {
            obj.insert("fix".into(), json!(fix));
        }
        Value::Object(obj)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ServiceInfo {
    load_state: String,
    active_state: String,
    sub_state: String,
    main_pid: u32,
    user: Option<String>,
    group: Option<String>,
    data_dir: Option<PathBuf>,
    listen_addrs: Vec<SocketAddr>,
    backup_dir: Option<PathBuf>,
}

/// Runs all health checks and prints the report. Returns exit code 1 if any
/// check reports `FAIL`, otherwise 0.
pub fn run(opts: &DoctorOptions) -> ExitCode {
    let in_docker = is_container_or_no_systemd();
    let mut checks = Vec::new();

    let service_info = if !in_docker {
        let info = query_systemd_service();
        checks.push(check_service(&info));
        Some(info)
    } else {
        None
    };

    let data_dir = opts
        .explicit_data_dir
        .clone()
        .or_else(|| service_info.as_ref().and_then(|s| s.data_dir.clone()))
        .unwrap_or_else(|| PathBuf::from("/var/lib/kerosene"));

    // Determine listen addresses to verify against live interfaces, cert SANs,
    // and `/api/status`.
    let listen_addrs = resolve_listen_addrs(opts, service_info.as_ref());

    // 1. Binary version vs running service `/api/status`.
    checks.push(check_version(
        opts,
        &data_dir,
        service_info.as_ref(),
        &listen_addrs,
        in_docker,
    ));

    // 2. Listen addresses still on a local interface AND covered by the TLS certificate.
    checks.push(check_addresses(&data_dir, &listen_addrs, in_docker));

    // 3. Certificate .local hostname still matches this host's current hostname.
    checks.push(check_cert_hostname(&data_dir));

    // 4. mDNS resolution of <hostname>.local through the system resolver.
    checks.push(check_mdns(&listen_addrs));

    // 5. Certificate expiry (server.crt and ca.crt).
    checks.push(check_cert_expiry(&data_dir));

    // 6. Locked-memory limit >= 1 GiB.
    checks.push(check_memlock(service_info.as_ref(), in_docker));

    // 7. Kernel Landlock ABI (network rules need 6.7+ / ABI v4+).
    checks.push(check_landlock());

    // 8. Free space on data dir: WARN under 10% or 5 GiB.
    checks.push(check_disk_space(&data_dir));

    // 9. Ownership of the vault directory and its entries. The service's
    //    User=/Group= only apply to the service's own data directory.
    let owner_svc = service_info
        .as_ref()
        .filter(|s| same_dir(&data_dir, &service_data_dir(s)));
    checks.push(check_ownership(&data_dir, owner_svc));

    // 9b. Persistent system TLS directory (/etc/kerosene/tls) ownership and modes.
    if !in_docker
        && kerosene_server::tls::resolve_dir(&data_dir) == Path::new(kerosene_server::tls::SYSTEM_TLS_DIR)
    {
        checks.push(check_system_tls_permissions(
            Path::new(kerosene_server::tls::SYSTEM_TLS_DIR),
            owner_svc,
        ));
    }

    // 10. Backups: configured or not, age of newest snapshot, pending signatures.
    let backup_dir = opts
        .backup_dir
        .clone()
        .or_else(|| service_info.as_ref().and_then(|s| s.backup_dir.clone()));
    checks.push(check_backups(backup_dir.as_deref()));

    // 11. Installed systemd unit matches the unit shipped by this release
    //     (packaged /usr/lib unit or install.sh /etc unit), plus dual-install
    //     and stale drop-in warnings.
    if !in_docker {
        checks.push(check_unit_file(
            Path::new(ETC_UNIT_PATH),
            Path::new(PKG_UNIT_PATH),
            Path::new(LOCAL_BIN_PATH),
            Path::new(PKG_BIN_PATH),
            SHIPPED_UNIT,
        ));
        if Path::new(PKG_UNIT_PATH).exists()
            && !Path::new(ETC_UNIT_PATH).exists()
            && let Some(warn) = check_packaged_dropins(Path::new(DROPIN_DIR))
        {
            checks.push(warn);
        }
    }

    let failed = checks.iter().any(|c| c.status == Status::Fail);
    if opts.json {
        let report = json!({
            "ok": !failed,
            "binary_version": BINARY_VERSION,
            "data_dir": data_dir.display().to_string(),
            "docker": in_docker,
            "checks": checks.iter().map(Check::to_json).collect::<Vec<_>>(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("json serialization")
        );
    } else {
        for c in &checks {
            println!("{}", c.format_line());
        }
    }

    if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn is_container_or_no_systemd() -> bool {
    Path::new("/.dockerenv").exists()
        || Path::new("/run/.containerenv").exists()
        || !Path::new("/run/systemd/system").is_dir()
}

/// Resolves configured listen addresses from `kerosene.service` (when systemd
/// is running), `KEROSENE_LISTEN`, or `/run/kerosene/listen.env`. Used by both
/// `doctor` and `setup-code`.
pub(crate) fn detected_listen_addrs() -> Vec<SocketAddr> {
    if !is_container_or_no_systemd() {
        let svc = query_systemd_service();
        if !svc.listen_addrs.is_empty() {
            return svc.listen_addrs;
        }
    }
    if let Ok(env_listen) = std::env::var("KEROSENE_LISTEN")
        && let Ok(addrs) = crate::detect_listen::parse_listen_list(&env_listen)
        && !addrs.is_empty()
    {
        return addrs;
    }
    if let Some(env) =
        crate::detect_listen::read_listen_env(Path::new(crate::detect_listen::DEFAULT_LISTEN_ENV_PATH))
        && !env.listen.is_empty()
    {
        return env.listen;
    }
    Vec::new()
}

fn resolve_listen_addrs(opts: &DoctorOptions, svc: Option<&ServiceInfo>) -> Vec<SocketAddr> {
    if let Some(url) = &opts.url
        && let Some(addr) = parse_url_socket_addr(url)
    {
        return vec![addr];
    }
    if let Some(info) = svc
        && !info.listen_addrs.is_empty()
    {
        return info.listen_addrs.clone();
    }
    if let Ok(env_listen) = std::env::var("KEROSENE_LISTEN")
        && let Ok(addrs) = crate::detect_listen::parse_listen_list(&env_listen)
        && !addrs.is_empty()
    {
        return addrs;
    }
    Vec::new()
}

fn parse_url_socket_addr(url: &str) -> Option<SocketAddr> {
    let rest = url.strip_prefix("https://")?.trim_end_matches('/');
    let host_port = rest.split('/').next()?;
    if let Ok(addr) = host_port.parse::<SocketAddr>() {
        return Some(addr);
    }
    // Try bare IP without port (default 443).
    let bare = host_port.trim_start_matches('[').trim_end_matches(']');
    bare.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 443))
}

fn query_systemd_service() -> ServiceInfo {
    let Ok(out) = Command::new("systemctl")
        .args([
            "show",
            "-p",
            "LoadState",
            "-p",
            "ActiveState",
            "-p",
            "SubState",
            "-p",
            "MainPID",
            "-p",
            "User",
            "-p",
            "Group",
            "-p",
            "ExecStart",
            "kerosene.service",
        ])
        .output()
    else {
        return ServiceInfo::default();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut info = parse_systemctl_show(&text);
    if info.listen_addrs.is_empty() {
        info.listen_addrs =
            crate::detect_listen::read_listen_env(Path::new(crate::detect_listen::DEFAULT_LISTEN_ENV_PATH))
                .map(|e| e.listen)
                .unwrap_or_default();
    }
    info
}

fn parse_systemctl_show(text: &str) -> ServiceInfo {
    let mut info = ServiceInfo::default();
    let mut exec_raw = String::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let trimmed = v.trim();
            match k {
                "LoadState" => info.load_state = trimmed.to_owned(),
                "ActiveState" => info.active_state = trimmed.to_owned(),
                "SubState" => info.sub_state = trimmed.to_owned(),
                "MainPID" => info.main_pid = trimmed.parse().unwrap_or(0),
                "User" if !trimmed.is_empty() => info.user = Some(trimmed.to_owned()),
                "Group" if !trimmed.is_empty() => info.group = Some(trimmed.to_owned()),
                "ExecStart" => exec_raw = v.to_owned(),
                _ => {}
            }
        }
    }
    let parsed = parse_exec_start(&exec_raw);
    info.data_dir = parsed.data_dir;
    info.listen_addrs = parsed.listen_addrs;
    info.backup_dir = parsed.backup_dir;
    info
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ParsedExec {
    data_dir: Option<PathBuf>,
    listen_addrs: Vec<SocketAddr>,
    backup_dir: Option<PathBuf>,
}

/// Parses `--data`, `--listen` and `--backup-dir` from either `systemctl show`'s
/// `{ path=... ; argv[]=... ; ... }` format or a plain `ExecStart=` command line.
fn parse_exec_start(raw: &str) -> ParsedExec {
    let argv_str = if let Some(start) = raw.find("argv[]=") {
        let rest = &raw[start + "argv[]=".len()..];
        rest.split(" ; ").next().unwrap_or(rest).trim()
    } else {
        raw.trim()
    };
    let tokens = split_shell_words(argv_str);
    let mut out = ParsedExec::default();
    let mut i = 0;
    while i < tokens.len() {
        match tokens[i].as_str() {
            "--data" => {
                if let Some(val) = tokens.get(i + 1) {
                    out.data_dir = Some(PathBuf::from(val));
                }
                i += 2;
            }
            arg if arg.starts_with("--data=") => {
                out.data_dir = Some(PathBuf::from(&arg["--data=".len()..]));
                i += 1;
            }
            "--listen" => {
                if let Some(val) = tokens.get(i + 1)
                    && let Ok(addr) = val.parse::<SocketAddr>()
                {
                    out.listen_addrs.push(addr);
                }
                i += 2;
            }
            arg if arg.starts_with("--listen=") => {
                if let Ok(addr) = arg["--listen=".len()..].parse::<SocketAddr>() {
                    out.listen_addrs.push(addr);
                }
                i += 1;
            }
            "--backup-dir" => {
                if let Some(val) = tokens.get(i + 1) {
                    out.backup_dir = Some(PathBuf::from(val));
                }
                i += 2;
            }
            arg if arg.starts_with("--backup-dir=") => {
                out.backup_dir = Some(PathBuf::from(&arg["--backup-dir=".len()..]));
                i += 1;
            }
            _ => i += 1,
        }
    }
    out
}

fn split_shell_words(s: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for c in s.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if c == '\'' || c == '"' => quote = Some(c),
            None if c.is_whitespace() => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(c),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

fn check_service(info: &ServiceInfo) -> Check {
    if info.load_state.is_empty() {
        return Check::fail(
            "service",
            "could not query kerosene.service via systemctl",
            "Ensure systemd is running and kerosene.service is installed.",
        );
    }
    if info.load_state == "not-found" {
        return Check::fail(
            "service",
            "kerosene.service is not installed",
            "Install the service with `sudo kerosene setup` or `sudo ./install.sh`.",
        );
    }
    if info.active_state == "active" {
        let listens = if info.listen_addrs.is_empty() {
            "127.0.0.1:8443".to_owned()
        } else {
            info.listen_addrs
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        Check::ok(
            "service",
            format!(
                "kerosene.service is active (PID {}), listening on {listens}",
                info.main_pid
            ),
        )
    } else {
        Check::fail(
            "service",
            format!("kerosene.service is {} ({})", info.active_state, info.sub_state),
            "Check `sudo journalctl -u kerosene -n 50` and start with `sudo systemctl start kerosene`.",
        )
    }
}

fn check_version(
    opts: &DoctorOptions,
    data_dir: &Path,
    svc: Option<&ServiceInfo>,
    listen_addrs: &[SocketAddr],
    in_docker: bool,
) -> Check {
    let target_url = if let Some(u) = &opts.url {
        Some(u.clone())
    } else if let Some(loopback) = listen_addrs.iter().find(|a| a.ip().is_loopback()) {
        Some(format!("https://{loopback}"))
    } else if let Some(first) = listen_addrs.first() {
        Some(format!("https://{first}"))
    } else if in_docker {
        None
    } else if svc.is_some_and(|s| s.active_state == "active") {
        Some("https://127.0.0.1:8443".to_owned())
    } else {
        None
    };

    let Some(url) = target_url else {
        return if in_docker {
            Check::ok(
                "version",
                format!(
                    "binary v{BINARY_VERSION} (set KEROSENE_LISTEN or pass --url to check a running server)"
                ),
            )
        } else {
            Check::warn(
                "version",
                format!("binary v{BINARY_VERSION}, service is not running"),
                "Start kerosene.service to compare with the running server.",
            )
        };
    };

    let ca_path = kerosene_server::tls::default_ca_path(data_dir);
    if !ca_path.exists() {
        return Check::fail(
            "version",
            format!(
                "binary v{BINARY_VERSION}, cannot query {url}: {} missing",
                ca_path.display()
            ),
            "Initialize the vault or run `kerosene tls renew`.",
        );
    }

    // Right after `systemctl start`, the unit is active before the server has bound its
    // sockets; give a local, active service a few seconds instead of reporting a false FAIL.
    let retry_local = opts.url.is_none() && !in_docker && svc.is_some_and(|s| s.active_state == "active");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut status = fetch_status(&url, &ca_path);
    while retry_local && status.is_err() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(500));
        status = fetch_status(&url, &ca_path);
    }

    match status {
        Ok((running, setup)) if running == BINARY_VERSION => {
            let mode = if setup { ", setup mode" } else { "" };
            Check::ok(
                "version",
                format!("binary v{BINARY_VERSION} matches running service v{running} ({url}{mode})"),
            )
        }
        Ok((running, _)) => Check::warn(
            "version",
            format!("binary is v{BINARY_VERSION} but running service reports v{running}"),
            if in_docker {
                "Recreate the container with `docker compose up -d` so it runs the new image."
            } else {
                "Restart the service with `sudo systemctl restart kerosene` so it runs the installed binary."
            },
        ),
        Err(e) => {
            if in_docker && opts.url.is_none() {
                Check::warn(
                    "version",
                    format!("binary v{BINARY_VERSION}; could not reach {url}: {e}"),
                    "Ensure the server container is running (`docker compose up -d`).",
                )
            } else {
                Check::fail(
                    "version",
                    format!("binary v{BINARY_VERSION}; could not query {url}/api/status: {e}"),
                    "Check that kerosene.service is listening on this address and its TLS certificate covers it.",
                )
            }
        }
    }
}

fn fetch_status(url: &str, ca: &Path) -> Result<(String, bool), String> {
    let mut http = crate::remote::Http::new(url, ca)
        .map_err(|e| e.to_string())?
        .with_timeout(Duration::from_secs(5));
    let body = http
        .request("GET", "/api/status", &[], None, &[])
        .map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_slice(&body).map_err(|e| format!("invalid JSON: {e}"))?;
    let ver = v["version"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "missing version field in /api/status".to_owned())?;
    let setup = v["setup"].as_bool().unwrap_or(false);
    Ok((ver, setup))
}

fn check_addresses(data_dir: &Path, listen_addrs: &[SocketAddr], in_docker: bool) -> Check {
    let cert_names = match kerosene_server::tls::names(data_dir) {
        Ok(n) => n,
        Err(e) => {
            return Check::fail(
                "addresses",
                format!("cannot read TLS certificate names ({e})"),
                "Initialize the vault or run `kerosene tls renew`.",
            );
        }
    };
    let live_ips: HashSet<IpAddr> = kerosene_server::tls::interface_addresses().into_iter().collect();
    let host_local = kerosene_server::tls::host_local_name();
    evaluate_addresses(
        data_dir,
        listen_addrs,
        &live_ips,
        &cert_names,
        host_local.as_deref(),
        in_docker,
    )
}

fn evaluate_addresses(
    data_dir: &Path,
    listen_addrs: &[SocketAddr],
    live_ips: &HashSet<IpAddr>,
    cert_names: &[String],
    host_local: Option<&str>,
    in_docker: bool,
) -> Check {
    let cert_set: HashSet<String> = cert_names.iter().map(|n| n.to_ascii_lowercase()).collect();
    let covered_by_local = host_local
        .map(|h| cert_set.contains(&h.to_ascii_lowercase()))
        .unwrap_or(false);
    let renew_fix = format!(
        "The machine's address changed: set a DHCP reservation on your router so your LAN IP stays fixed, or run `sudo kerosene --data {} tls renew` (warning: every device must trust the new CA afterwards).",
        data_dir.display()
    );

    if listen_addrs.is_empty() {
        if in_docker {
            // Without an explicit listen address in Docker, check non-loopback IPs in the cert.
            let missing: Vec<String> = cert_names
                .iter()
                .filter_map(|n| n.parse::<IpAddr>().ok().filter(|ip| !ip.is_loopback()))
                .filter(|ip| !live_ips.contains(ip))
                .map(|ip| ip.to_string())
                .collect();
            return if missing.is_empty() || covered_by_local {
                Check::ok("addresses", "certificate addresses match active host interfaces")
            } else {
                Check::fail(
                    "addresses",
                    format!(
                        "address changed: certificate IP(s) {} are no longer on any local interface",
                        missing.join(", ")
                    ),
                    renew_fix,
                )
            };
        }
        return Check::warn(
            "addresses",
            "no --listen address found in service configuration",
            "Ensure kerosene-listen-check.timer is active or pass --listen HOST:8443 in /etc/systemd/system/kerosene.service.d/.",
        );
    }

    let mut problems = Vec::new();
    let mut via_local_only = Vec::new();
    for addr in listen_addrs {
        let ip = addr.ip();
        let on_iface = live_ips.contains(&ip);
        let in_cert = cert_set.contains(&ip.to_string().to_ascii_lowercase());
        if !on_iface && !in_cert && !covered_by_local {
            problems.push(format!(
                "{addr} is neither on a local interface nor in the certificate"
            ));
        } else if !on_iface {
            problems.push(format!("{addr} is no longer assigned to any local interface"));
        } else if !in_cert {
            if covered_by_local {
                via_local_only.push(addr.to_string());
            } else {
                problems.push(format!("{addr} is not covered by the TLS certificate"));
            }
        }
    }

    if problems.is_empty() {
        let list = listen_addrs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        if listen_addrs.iter().all(|a| a.ip().is_loopback()) {
            Check::warn(
                "addresses",
                format!("{list} (loopback only; other devices on your LAN cannot connect)"),
                "Check `kerosene detect-listen --print` for missing/ambiguous LAN interfaces, or pin a LAN address with --listen HOST:8443 in /etc/systemd/system/kerosene.service.d/.",
            )
        } else if via_local_only.is_empty() {
            Check::ok(
                "addresses",
                format!("{list} present on interfaces and in TLS certificate"),
            )
        } else {
            let local = host_local.unwrap_or("<hostname>.local");
            Check::ok(
                "addresses",
                format!(
                    "{list} present on interfaces ({} reached via {local} without regenerating CA)",
                    via_local_only.join(", ")
                ),
            )
        }
    } else {
        Check::fail(
            "addresses",
            format!("address changed: {}", problems.join("; ")),
            renew_fix,
        )
    }
}

fn check_cert_hostname(data_dir: &Path) -> Check {
    let cert_names = match kerosene_server::tls::names(data_dir) {
        Ok(n) => n,
        Err(_) => {
            return Check::warn(
                "cert_hostname",
                "cannot read TLS certificate names",
                "Initialize the vault or run `kerosene tls renew`.",
            );
        }
    };
    let host_local = kerosene_server::tls::host_local_name();
    evaluate_cert_hostname(data_dir, host_local.as_deref(), &cert_names)
}

fn evaluate_cert_hostname(data_dir: &Path, host_local: Option<&str>, cert_names: &[String]) -> Check {
    let Some(expected) = host_local else {
        return Check::ok(
            "cert_hostname",
            "host name is localhost; no .local certificate name expected",
        );
    };
    if cert_names.iter().any(|n| n.eq_ignore_ascii_case(expected)) {
        return Check::ok("cert_hostname", format!("certificate covers {expected}"));
    }
    let existing_locals: Vec<&str> = cert_names
        .iter()
        .map(String::as_str)
        .filter(|n| {
            let low = n.to_ascii_lowercase();
            low.ends_with(".local") && low != "localhost.local"
        })
        .collect();
    let msg = if existing_locals.is_empty() {
        format!("certificate has no .local name matching this host ({expected})")
    } else {
        format!(
            "hostname changed since init: certificate covers {} instead of {expected}",
            existing_locals.join(", ")
        )
    };
    Check::warn(
        "cert_hostname",
        msg,
        format!(
            "Change the hostname back, or run `sudo kerosene --data {} tls renew` so the certificate covers {expected} (warning: every device must trust the new CA afterwards).",
            data_dir.display()
        ),
    )
}

fn check_mdns(listen_addrs: &[SocketAddr]) -> Check {
    let host_local = kerosene_server::tls::host_local_name();
    let Some(name) = host_local else {
        return Check::warn(
            "mdns",
            "host name is localhost; cannot resolve a .local mDNS name",
            "Give this machine a non-localhost hostname (e.g. `sudo hostnamectl set-hostname myserver`).",
        );
    };
    let resolved = resolve_system_ips(&name);
    // A container cannot see the responder running on its host.
    let no_responder = !is_container_or_no_systemd()
        && detect_mdns_responder(Path::new(RESOLVED_CONF)) == MdnsResponder::None;
    evaluate_mdns(
        &name,
        listen_addrs,
        resolved.as_deref().map_err(String::as_str),
        no_responder,
    )
}

fn resolve_system_ips(host: &str) -> Result<Vec<IpAddr>, String> {
    use std::net::ToSocketAddrs;
    let addrs = (host, 8443u16).to_socket_addrs().map_err(|e| e.to_string())?;
    let mut ips = Vec::new();
    for sa in addrs {
        if !ips.contains(&sa.ip()) {
            ips.push(sa.ip());
        }
    }
    Ok(ips)
}

fn evaluate_mdns(
    local_name: &str,
    listen_addrs: &[SocketAddr],
    resolved: Result<&[IpAddr], &str>,
    no_responder: bool,
) -> Check {
    let lan_listen_ips: HashSet<IpAddr> = listen_addrs
        .iter()
        .map(SocketAddr::ip)
        .filter(|ip| !ip.is_loopback())
        .collect();
    let all_listen_ips: HashSet<IpAddr> = listen_addrs.iter().map(SocketAddr::ip).collect();

    let ips = match resolved {
        Ok(list) if !list.is_empty() => list,
        Ok(_) => {
            return Check::warn(
                "mdns",
                format!("{local_name} resolved to no addresses on this host"),
                "Install/enable an mDNS responder (`avahi-daemon` or `systemd-resolved` with MulticastDNS=yes) and `libnss-mdns` so this host can resolve .local names.",
            );
        }
        Err(err) => {
            return Check::warn(
                "mdns",
                format!("this host cannot resolve {local_name} ({err})"),
                "Ensure an mDNS responder (`avahi-daemon` or `systemd-resolved` with MulticastDNS=yes) is running; if phones can reach it but this host cannot, install `libnss-mdns` (nss-mdns).",
            );
        }
    };

    if all_listen_ips.is_empty() {
        let list = ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
        return Check::warn(
            "mdns",
            format!("{local_name} resolves to {list}, but no listen addresses are configured"),
            "Check kerosene.service listen configuration.",
        );
    }

    // systemd (nss-myhostname, systemd-resolved) answers for this host's own
    // name without mDNS, so resolving here proves nothing about other devices.
    if no_responder {
        return Check::warn(
            "mdns",
            format!("no mDNS responder is running, so other devices cannot resolve {local_name}"),
            "Install/enable `avahi-daemon` (or `systemd-resolved` with MulticastDNS=yes), or use the LAN IP address on your devices.",
        );
    }

    let matched: Vec<IpAddr> = ips
        .iter()
        .copied()
        .filter(|ip| all_listen_ips.contains(ip))
        .collect();
    let extra: Vec<IpAddr> = ips
        .iter()
        .copied()
        .filter(|ip| !all_listen_ips.contains(ip))
        .collect();

    let fmt_ips = |list: &[IpAddr]| {
        list.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };

    if matched.is_empty() {
        return Check::warn(
            "mdns",
            format!(
                "{local_name} resolves to {}, which Kerosene does not listen on",
                fmt_ips(&extra)
            ),
            "Restrict avahi-daemon with `allow-interfaces=<lan-iface>` in /etc/avahi/avahi-daemon.conf (or check that kerosene.service is bound to the active LAN IP).",
        );
    }

    if !extra.is_empty() {
        return Check::warn(
            "mdns",
            format!(
                "{local_name} resolves to {} (listening) and also {} (not listening)",
                fmt_ips(&matched),
                fmt_ips(&extra)
            ),
            "Set `allow-interfaces=<lan-iface>` in /etc/avahi/avahi-daemon.conf (or run `sudo kerosene setup --configure-avahi`) so virtual/link-local addresses are not advertised.",
        );
    }

    if !lan_listen_ips.is_empty() && matched.iter().all(IpAddr::is_loopback) {
        return Check::warn(
            "mdns",
            format!(
                "{local_name} resolves only to loopback ({}) instead of LAN listen address",
                fmt_ips(&matched)
            ),
            "Check /etc/hosts and avahi-daemon so other devices resolve the LAN IP.",
        );
    }

    Check::ok("mdns", format!("{local_name} resolves to {}", fmt_ips(&matched)))
}

fn check_cert_expiry(data_dir: &Path) -> Check {
    let paths = kerosene_server::tls::TlsPaths::new(data_dir);
    let leaf = match kerosene_server::tls::cert_validity(&paths.server_cert) {
        Ok(v) => v,
        Err(e) => {
            return Check::fail(
                "cert_expiry",
                format!("cannot read server certificate ({e})"),
                format!("Run `sudo kerosene --data {} tls renew`.", data_dir.display()),
            );
        }
    };
    let ca = match kerosene_server::tls::cert_validity(&paths.ca_cert) {
        Ok(v) => v,
        Err(e) => {
            return Check::fail(
                "cert_expiry",
                format!("cannot read CA certificate ({e})"),
                format!("Run `sudo kerosene --data {} tls renew`.", data_dir.display()),
            );
        }
    };
    let now = now_secs();
    evaluate_cert_expiry(data_dir, &leaf, &ca, now)
}

fn evaluate_cert_expiry(
    data_dir: &Path,
    leaf: &kerosene_server::tls::CertValidity,
    ca: &kerosene_server::tls::CertValidity,
    now_unix: i64,
) -> Check {
    let leaf_days = (leaf.not_after_unix - now_unix) / 86_400;
    let ca_days = (ca.not_after_unix - now_unix) / 86_400;
    let renew = format!(
        "Run `sudo kerosene --data {} tls renew` (warning: every device must trust the new CA afterwards).",
        data_dir.display()
    );
    if now_unix < leaf.not_before_unix || now_unix >= leaf.not_after_unix {
        return Check::fail(
            "cert_expiry",
            format!("server certificate is expired (notAfter {})", leaf.not_after_date),
            renew,
        );
    }
    if now_unix < ca.not_before_unix || now_unix >= ca.not_after_unix {
        return Check::fail(
            "cert_expiry",
            format!("CA certificate is expired (notAfter {})", ca.not_after_date),
            renew,
        );
    }
    if leaf_days < CERT_WARN_DAYS {
        return Check::warn(
            "cert_expiry",
            format!(
                "server certificate expires in {leaf_days} day(s) (on {})",
                leaf.not_after_date
            ),
            renew,
        );
    }
    if ca_days < CERT_WARN_DAYS {
        return Check::warn(
            "cert_expiry",
            format!(
                "CA certificate expires in {ca_days} day(s) (on {})",
                ca.not_after_date
            ),
            renew,
        );
    }
    Check::ok(
        "cert_expiry",
        format!(
            "server certificate valid for {leaf_days} days (until {}); CA valid for {ca_days} days",
            leaf.not_after_date
        ),
    )
}

fn check_memlock(svc: Option<&ServiceInfo>, in_docker: bool) -> Check {
    let (path, fix) = if in_docker {
        (
            PathBuf::from("/proc/self/limits"),
            "Set `ulimits.memlock: { soft: -1, hard: -1 }` in compose.yaml.",
        )
    } else {
        match svc {
            Some(info) if info.main_pid > 0 => (
                PathBuf::from(format!("/proc/{}/limits", info.main_pid)),
                "Set `LimitMEMLOCK=infinity` in kerosene.service and restart the service.",
            ),
            _ => {
                return Check::warn(
                    "memlock",
                    "kerosene.service is not running; cannot inspect /proc/PID/limits",
                    "Start kerosene.service and re-run `sudo kerosene doctor`.",
                );
            }
        }
    };

    match fs::read_to_string(&path) {
        Ok(text) => evaluate_memlock(&text, fix, in_docker),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Check::warn(
            "memlock",
            format!("cannot read {} (permission denied)", path.display()),
            "Run `sudo kerosene doctor` to inspect the service process limits.",
        ),
        Err(e) => Check::fail("memlock", format!("cannot read {}: {e}", path.display()), fix),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemlockLimit {
    Unlimited,
    Bytes(u64),
}

fn parse_proc_limits_memlock(text: &str) -> Option<MemlockLimit> {
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("Max locked memory") else {
            continue;
        };
        let soft = rest.split_whitespace().next()?;
        if soft == "unlimited" {
            return Some(MemlockLimit::Unlimited);
        }
        return soft.parse::<u64>().ok().map(MemlockLimit::Bytes);
    }
    None
}

fn evaluate_memlock(proc_limits: &str, fix: &str, in_docker: bool) -> Check {
    let scope = if in_docker {
        " (this container's limit; compose gives the server the same ulimits)"
    } else {
        ""
    };
    match parse_proc_limits_memlock(proc_limits) {
        Some(MemlockLimit::Unlimited) => {
            Check::ok("memlock", format!("Max locked memory is unlimited{scope}"))
        }
        Some(MemlockLimit::Bytes(n)) if n >= MIN_MEMLOCK_BYTES => Check::ok(
            "memlock",
            format!("Max locked memory is {} (>= 1 GiB){scope}", format_bytes(n)),
        ),
        Some(MemlockLimit::Bytes(n)) => Check::fail(
            "memlock",
            format!("Max locked memory is {} (need >= 1 GiB){scope}", format_bytes(n)),
            fix,
        ),
        None => Check::fail(
            "memlock",
            "could not parse Max locked memory from /proc limits",
            fix,
        ),
    }
}

fn kernel_landlock_abi() -> Result<i64, std::io::Error> {
    // SAFETY: landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)
    // is a read-only Linux syscall that queries the supported Landlock ABI.
    let res = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if res < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(res)
    }
}

fn check_landlock() -> Check {
    evaluate_landlock(kernel_landlock_abi().ok())
}

fn evaluate_landlock(abi: Option<i64>) -> Check {
    match abi {
        Some(v) if v >= 4 => Check::ok(
            "landlock",
            format!("Landlock ABI v{v} (filesystem and TCP network rules supported)"),
        ),
        Some(v) if v >= 1 => Check::warn(
            "landlock",
            format!("Landlock ABI v{v} (filesystem rules only; TCP network rules need Linux 6.7+ / ABI v4)"),
            "Upgrade to Linux 6.7 or newer for Landlock TCP port restrictions.",
        ),
        _ => Check::fail(
            "landlock",
            "Landlock is not enabled in this kernel",
            "Boot a Linux 5.13+ kernel (6.7+ for network rules) with CONFIG_SECURITY_LANDLOCK=y.",
        ),
    }
}

fn check_disk_space(data_dir: &Path) -> Check {
    if !data_dir.exists() {
        return Check::fail(
            "disk_space",
            format!("data directory {} does not exist", data_dir.display()),
            "Pass --data DIR or initialize the vault first.",
        );
    }
    let Ok(cpath) = CString::new(data_dir.as_os_str().as_bytes()) else {
        return Check::fail(
            "disk_space",
            "invalid data directory path",
            "Pass a valid --data path.",
        );
    };
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `cpath` is a valid NUL-terminated path and `st` is valid writable storage.
    if unsafe { libc::statvfs(cpath.as_ptr(), &mut st) } != 0 {
        let e = std::io::Error::last_os_error();
        return Check::fail(
            "disk_space",
            format!("statvfs({}) failed: {e}", data_dir.display()),
            "Check permissions on the data directory.",
        );
    }
    let frsize = st.f_frsize as u64;
    let total = (st.f_blocks as u64).saturating_mul(frsize);
    let avail = (st.f_bavail as u64).saturating_mul(frsize);
    evaluate_disk_space(data_dir, avail, total)
}

fn evaluate_disk_space(data_dir: &Path, avail: u64, total: u64) -> Check {
    let pct = if total > 0 {
        (avail as f64 / total as f64) * 100.0
    } else {
        0.0
    };
    let summary = format!(
        "{} free ({pct:.1}%) on {}",
        format_bytes(avail),
        data_dir.display()
    );
    if avail < WARN_FREE_BYTES || pct < WARN_FREE_PCT {
        Check::warn(
            "disk_space",
            format!("{summary} (below 5 GiB or 10%)"),
            "Free up disk space or move the vault directory to a larger filesystem.",
        )
    } else {
        Check::ok("disk_space", summary)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OwnerSpec {
    uid: u32,
    gid: u32,
    user: Option<String>,
    group: Option<String>,
}

impl OwnerSpec {
    fn from_ids(uid: u32, gid: u32) -> Self {
        OwnerSpec {
            uid,
            gid,
            user: lookup_user_by_uid(uid),
            group: lookup_group_by_gid(gid),
        }
    }

    fn display_pair(&self) -> String {
        let u = self
            .user
            .as_deref()
            .map(str::to_owned)
            .unwrap_or_else(|| self.uid.to_string());
        let g = self
            .group
            .as_deref()
            .map(str::to_owned)
            .unwrap_or_else(|| self.gid.to_string());
        format!("{u}:{g}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ServiceOwnerLookup {
    None,
    Resolved(OwnerSpec),
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OwnershipScan {
    dir_owner: Option<OwnerSpec>,
    service_owner: ServiceOwnerLookup,
    checked: usize,
    mismatched: usize,
    unreadable_dirs: usize,
    io_error: Option<String>,
    truncated: bool,
    missing: bool,
}

fn lookup_user_by_uid(uid: u32) -> Option<String> {
    // SAFETY: libc::passwd is a plain C struct for which all-zeros is valid.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0u8; 4096];
    let mut res: *mut libc::passwd = std::ptr::null_mut();
    // Retry with a bigger buffer on ERANGE.
    let rc = loop {
        // SAFETY: getpwuid_r writes into our valid passwd struct and buffer.
        let rc = unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr().cast(), buf.len(), &mut res) };
        if rc == libc::ERANGE && buf.len() < 1 << 20 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        break rc;
    };
    if rc == 0 && !res.is_null() && !pwd.pw_name.is_null() {
        // SAFETY: pw_name points to a NUL-terminated string inside `buf`.
        unsafe { CStr::from_ptr(pwd.pw_name) }
            .to_str()
            .ok()
            .map(str::to_owned)
    } else {
        None
    }
}

fn lookup_group_by_gid(gid: u32) -> Option<String> {
    // SAFETY: libc::group is a plain C struct for which all-zeros is valid.
    let mut grp: libc::group = unsafe { std::mem::zeroed() };
    let mut buf = vec![0u8; 4096];
    let mut res: *mut libc::group = std::ptr::null_mut();
    // A long group member list can need more than 4 KiB (ERANGE).
    let rc = loop {
        // SAFETY: getgrgid_r writes into our valid group struct and buffer.
        let rc = unsafe { libc::getgrgid_r(gid, &mut grp, buf.as_mut_ptr().cast(), buf.len(), &mut res) };
        if rc == libc::ERANGE && buf.len() < 1 << 20 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        break rc;
    };
    if rc == 0 && !res.is_null() && !grp.gr_name.is_null() {
        // SAFETY: gr_name points to a NUL-terminated string inside `buf`.
        unsafe { CStr::from_ptr(grp.gr_name) }
            .to_str()
            .ok()
            .map(str::to_owned)
    } else {
        None
    }
}

fn lookup_user_by_name(name: &str) -> Option<(u32, u32, String)> {
    let cname = CString::new(name).ok()?;
    // SAFETY: libc::passwd is a plain C struct for which all-zeros is valid.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0u8; 4096];
    let mut res: *mut libc::passwd = std::ptr::null_mut();
    // Retry with a bigger buffer on ERANGE.
    let rc = loop {
        // SAFETY: getpwnam_r with valid NUL-terminated name, passwd struct, and buffer.
        let rc = unsafe {
            libc::getpwnam_r(
                cname.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut res,
            )
        };
        if rc == libc::ERANGE && buf.len() < 1 << 20 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        break rc;
    };
    if rc == 0 && !res.is_null() && !pwd.pw_name.is_null() {
        // SAFETY: pw_name points to a NUL-terminated string inside `buf`.
        let canon = unsafe { CStr::from_ptr(pwd.pw_name) }
            .to_str()
            .ok()
            .map(str::to_owned)
            .unwrap_or_else(|| name.to_owned());
        Some((pwd.pw_uid, pwd.pw_gid, canon))
    } else {
        None
    }
}

fn lookup_group_by_name(name: &str) -> Option<(u32, String)> {
    let cname = CString::new(name).ok()?;
    // SAFETY: libc::group is a plain C struct for which all-zeros is valid.
    let mut grp: libc::group = unsafe { std::mem::zeroed() };
    let mut buf = vec![0u8; 4096];
    let mut res: *mut libc::group = std::ptr::null_mut();
    // A long group member list can need more than 4 KiB (ERANGE).
    let rc = loop {
        // SAFETY: getgrnam_r with valid NUL-terminated name, group struct, and buffer.
        let rc = unsafe {
            libc::getgrnam_r(
                cname.as_ptr(),
                &mut grp,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut res,
            )
        };
        if rc == libc::ERANGE && buf.len() < 1 << 20 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        break rc;
    };
    if rc == 0 && !res.is_null() && !grp.gr_name.is_null() {
        // SAFETY: gr_name points to a NUL-terminated string inside `buf`.
        let canon = unsafe { CStr::from_ptr(grp.gr_name) }
            .to_str()
            .ok()
            .map(str::to_owned)
            .unwrap_or_else(|| name.to_owned());
        Some((grp.gr_gid, canon))
    } else {
        None
    }
}

fn resolve_service_owner(svc: Option<&ServiceInfo>) -> ServiceOwnerLookup {
    let Some(info) = svc else {
        return ServiceOwnerLookup::None;
    };
    if info.load_state != "loaded" {
        return ServiceOwnerLookup::None;
    }
    let Some(user_str) = info.user.as_deref() else {
        return ServiceOwnerLookup::None;
    };
    let (uid, primary_gid, user_name) = if let Some((u, g, name)) = lookup_user_by_name(user_str) {
        (u, g, Some(name))
    } else if let Ok(num_uid) = user_str.parse::<u32>() {
        // SAFETY: libc::passwd is a plain C struct for which all-zeros is valid.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut buf = vec![0u8; 4096];
        let mut res: *mut libc::passwd = std::ptr::null_mut();
        // Retry with a bigger buffer on ERANGE.
        let rc = loop {
            // SAFETY: getpwuid_r writes into our valid passwd struct and buffer.
            let rc =
                unsafe { libc::getpwuid_r(num_uid, &mut pwd, buf.as_mut_ptr().cast(), buf.len(), &mut res) };
            if rc == libc::ERANGE && buf.len() < 1 << 20 {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            break rc;
        };
        if rc == 0 && !res.is_null() {
            let name = (!pwd.pw_name.is_null())
                .then(|| {
                    // SAFETY: pw_name points to a NUL-terminated string inside `buf`.
                    unsafe { CStr::from_ptr(pwd.pw_name) }
                        .to_str()
                        .ok()
                        .map(str::to_owned)
                })
                .flatten();
            (num_uid, pwd.pw_gid, name)
        } else {
            (num_uid, num_uid, None)
        }
    } else {
        return ServiceOwnerLookup::Unknown(format!(
            "service user '{user_str}' from kerosene.service does not exist"
        ));
    };

    let (gid, group_name) = match info.group.as_deref() {
        Some(group_str) => {
            if let Some((g, name)) = lookup_group_by_name(group_str) {
                (g, Some(name))
            } else if let Ok(num_gid) = group_str.parse::<u32>() {
                (num_gid, lookup_group_by_gid(num_gid))
            } else {
                return ServiceOwnerLookup::Unknown(format!(
                    "service group '{group_str}' from kerosene.service does not exist"
                ));
            }
        }
        None => (primary_gid, lookup_group_by_gid(primary_gid)),
    };

    ServiceOwnerLookup::Resolved(OwnerSpec {
        uid,
        gid,
        user: user_name,
        group: group_name,
    })
}

/// The data directory `kerosene.service` uses (`--data`, else the default).
fn service_data_dir(svc: &ServiceInfo) -> PathBuf {
    svc.data_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from("/var/lib/kerosene"))
}

fn same_dir(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

fn shell_quote_path(path: &Path) -> String {
    let s = path.display().to_string();
    // A leading `-` would be read as an option by chown/find.
    let s = if s.starts_with('-') { format!("./{s}") } else { s };
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+'))
    {
        s
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn check_system_tls_permissions(tls_dir: &Path, svc: Option<&ServiceInfo>) -> Check {
    let expected_gid = match resolve_service_owner(svc) {
        ServiceOwnerLookup::Resolved(owner) => {
            Some((owner.gid, owner.group.unwrap_or_else(|| "kerosene".to_owned())))
        }
        _ => crate::setup::lookup_kerosene_ids().map(|(_, gid)| (gid, "kerosene".to_owned())),
    };
    let dir_meta = match fs::symlink_metadata(tls_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Check::warn(
                "tls_permissions",
                format!("cannot inspect {}: permission denied", tls_dir.display()),
                "Run `sudo kerosene doctor` to check TLS certificate permissions.",
            );
        }
        Err(e) => {
            return Check::fail(
                "tls_permissions",
                format!("cannot inspect {}: {e}", tls_dir.display()),
                "Run `sudo kerosene setup` to repair /etc/kerosene/tls.",
            );
        }
    };
    let key_path = tls_dir.join("server.key");
    let key_meta = match fs::symlink_metadata(&key_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Check::warn(
                "tls_permissions",
                format!("cannot inspect {}: permission denied", key_path.display()),
                "Run `sudo kerosene doctor` to check TLS key permissions.",
            );
        }
        Err(e) => {
            return Check::fail(
                "tls_permissions",
                format!("cannot inspect {}: {e}", key_path.display()),
                "Run `sudo kerosene setup` to repair /etc/kerosene/tls.",
            );
        }
    };
    evaluate_system_tls_permissions(
        tls_dir,
        dir_meta.uid(),
        dir_meta.gid(),
        dir_meta.permissions().mode() & 0o777,
        key_meta.uid(),
        key_meta.gid(),
        key_meta.permissions().mode() & 0o777,
        expected_gid.as_ref().map(|(g, name)| (*g, name.as_str())),
    )
}

#[allow(clippy::too_many_arguments)]
fn evaluate_system_tls_permissions(
    tls_dir: &Path,
    dir_uid: u32,
    dir_gid: u32,
    dir_mode: u32,
    key_uid: u32,
    key_gid: u32,
    key_mode: u32,
    expected_group: Option<(u32, &str)>,
) -> Check {
    let mut problems = Vec::new();
    if dir_uid != 0 {
        problems.push(format!(
            "{} owner uid is {dir_uid}, expected 0 (root)",
            tls_dir.display()
        ));
    }
    if key_uid != 0 {
        problems.push(format!("server.key owner uid is {key_uid}, expected 0 (root)"));
    }
    if let Some((gid, name)) = expected_group {
        if dir_gid != gid {
            problems.push(format!(
                "{} group gid is {dir_gid}, expected {gid} ({name})",
                tls_dir.display()
            ));
        }
        if key_gid != gid {
            problems.push(format!(
                "server.key group gid is {key_gid}, expected {gid} ({name})"
            ));
        }
    }
    if dir_mode != 0o750 {
        problems.push(format!(
            "{} mode is {dir_mode:04o}, expected 0750",
            tls_dir.display()
        ));
    }
    if key_mode != 0o640 {
        problems.push(format!("server.key mode is {key_mode:04o}, expected 0640"));
    }
    if !problems.is_empty() {
        let group_name = expected_group.map_or("kerosene", |(_, n)| n);
        return Check::fail(
            "tls_permissions",
            problems.join("; "),
            format!(
                "Run `sudo kerosene setup` or `sudo chown -R root:{group_name} {} && sudo chmod 0750 {} && sudo chmod 0640 {}/server.key`.",
                tls_dir.display(),
                tls_dir.display(),
                tls_dir.display()
            ),
        );
    }
    let group_name = expected_group.map_or("kerosene", |(_, n)| n);
    Check::ok(
        "tls_permissions",
        format!(
            "{} owned by root:{group_name} (dir 0750, key 0640)",
            tls_dir.display()
        ),
    )
}

fn check_ownership(data_dir: &Path, svc: Option<&ServiceInfo>) -> Check {
    let service_owner = resolve_service_owner(svc);
    // `chown -R` and `find` do not descend into a symlink given as their
    // argument, so report (and print commands for) the real directory.
    let real;
    let data_dir = if fs::symlink_metadata(data_dir).is_ok_and(|m| m.file_type().is_symlink()) {
        real = fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
        real.as_path()
    } else {
        data_dir
    };
    let scan = scan_ownership(data_dir, service_owner, OWNERSHIP_SCAN_LIMIT);
    evaluate_ownership(data_dir, &scan)
}

fn scan_ownership(data_dir: &Path, service_owner: ServiceOwnerLookup, scan_limit: usize) -> OwnershipScan {
    let mut scan = OwnershipScan {
        dir_owner: None,
        service_owner,
        checked: 0,
        mismatched: 0,
        unreadable_dirs: 0,
        io_error: None,
        truncated: false,
        missing: false,
    };

    let dir_meta = match fs::metadata(data_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            scan.missing = true;
            return scan;
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            scan.unreadable_dirs = 1;
            return scan;
        }
        Err(e) => {
            scan.io_error = Some(e.to_string());
            return scan;
        }
    };
    if !dir_meta.is_dir() {
        scan.io_error = Some("not a directory".into());
        return scan;
    }
    if matches!(scan.service_owner, ServiceOwnerLookup::Unknown(_)) {
        // Reported as FAIL without looking at the entries.
        return scan;
    }

    let dir_owner = OwnerSpec::from_ids(dir_meta.uid(), dir_meta.gid());
    let (expected_uid, expected_gid) = match &scan.service_owner {
        ServiceOwnerLookup::Resolved(svc) => (svc.uid, svc.gid),
        _ => (dir_owner.uid, dir_owner.gid),
    };
    scan.dir_owner = Some(dir_owner);

    // Breadth-first scan so top-level files (vault.header, index.db, tls/,
    // devices.*, vault.lock) and shard directories are checked before leaf blobs.
    let mut queue = VecDeque::new();
    queue.push_back(data_dir.to_path_buf());
    while let Some(dir) = queue.pop_front() {
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                scan.unreadable_dirs += 1;
                continue;
            }
            Err(e) => {
                scan.io_error.get_or_insert_with(|| e.to_string());
                continue;
            }
        };
        for entry in entries {
            if scan.checked >= scan_limit {
                scan.truncated = true;
                return scan;
            }
            let entry = match entry {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    scan.unreadable_dirs += 1;
                    continue;
                }
                Err(e) => {
                    scan.io_error.get_or_insert_with(|| e.to_string());
                    continue;
                }
            };
            let path = entry.path();
            // lstat: never follow symlinks inside the vault directory.
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    scan.unreadable_dirs += 1;
                    continue;
                }
                Err(e) => {
                    scan.io_error.get_or_insert_with(|| e.to_string());
                    continue;
                }
            };
            scan.checked += 1;
            if meta.uid() != expected_uid || meta.gid() != expected_gid {
                scan.mismatched += 1;
            }
            if meta.file_type().is_dir() {
                queue.push_back(path);
            }
        }
    }
    scan
}

fn evaluate_ownership(data_dir: &Path, scan: &OwnershipScan) -> Check {
    if scan.missing {
        return Check::fail(
            "ownership",
            format!("data directory {} does not exist", data_dir.display()),
            "Pass --data DIR or initialize the vault first.",
        );
    }
    if let ServiceOwnerLookup::Unknown(why) = &scan.service_owner {
        return Check::fail(
            "ownership",
            why.clone(),
            "Fix User=/Group= in kerosene.service or create the missing system user/group.",
        );
    }
    let Some(dir_owner) = &scan.dir_owner else {
        return if scan.unreadable_dirs > 0 {
            Check::warn(
                "ownership",
                format!("cannot inspect {} (permission denied)", data_dir.display()),
                "Run `sudo kerosene doctor` to check vault ownership.",
            )
        } else {
            Check::fail(
                "ownership",
                format!(
                    "cannot inspect {}: {}",
                    data_dir.display(),
                    scan.io_error.as_deref().unwrap_or("unknown error")
                ),
                "Check that the data directory exists and is accessible.",
            )
        };
    };

    let (expected, top_dir_mismatch) = match &scan.service_owner {
        ServiceOwnerLookup::Resolved(svc) => (svc, dir_owner.uid != svc.uid || dir_owner.gid != svc.gid),
        _ => (dir_owner, false),
    };
    let repair = format!(
        "Run `sudo chown -R {} {}`.",
        expected.display_pair(),
        shell_quote_path(data_dir)
    );

    if top_dir_mismatch {
        let mut msg = format!(
            "{} is owned by {}, expected {} (from kerosene.service)",
            data_dir.display(),
            dir_owner.display_pair(),
            expected.display_pair()
        );
        if scan.mismatched > 0 {
            let (noun, verb) = if scan.mismatched == 1 {
                ("entry", "has")
            } else {
                ("entries", "have")
            };
            msg.push_str(&format!(
                "; {} {noun} inside also {verb} a different owner",
                scan.mismatched
            ));
            if scan.truncated {
                msg.push_str(&format!(" (checked first {} entries)", scan.checked));
            }
        } else if scan.unreadable_dirs > 0 {
            msg.push_str("; could not read entries inside (permission denied)");
        }
        return Check::fail("ownership", msg, repair);
    }

    if scan.mismatched > 0 {
        let (noun, verb) = if scan.mismatched == 1 {
            ("entry", "has")
        } else {
            ("entries", "have")
        };
        let scope = if scan.truncated {
            format!(" (checked first {} entries)", scan.checked)
        } else {
            String::new()
        };
        let unread = if scan.unreadable_dirs > 0 {
            let dir_noun = if scan.unreadable_dirs == 1 {
                "directory"
            } else {
                "directories"
            };
            format!("; {} {dir_noun} could not be read", scan.unreadable_dirs)
        } else {
            String::new()
        };
        return Check::fail(
            "ownership",
            format!(
                "{} {noun} in {} {verb} a different owner than {}{scope}{unread}",
                scan.mismatched,
                data_dir.display(),
                expected.display_pair()
            ),
            repair,
        );
    }

    if scan.unreadable_dirs > 0 {
        let msg = if scan.checked == 0 {
            format!("cannot read {} (permission denied)", data_dir.display())
        } else {
            let dir_noun = if scan.unreadable_dirs == 1 {
                "directory"
            } else {
                "directories"
            };
            format!(
                "could not read {} {dir_noun} in {} (permission denied; {} entries checked)",
                scan.unreadable_dirs,
                data_dir.display(),
                scan.checked
            )
        };
        return Check::warn(
            "ownership",
            msg,
            "Run `sudo kerosene doctor` to check vault ownership.",
        );
    }

    if let Some(err) = &scan.io_error {
        return Check::fail(
            "ownership",
            format!("could not scan {}: {err}", data_dir.display()),
            "Check permissions and filesystem health on the data directory.",
        );
    }

    if scan.truncated {
        // Not OK: the entries left out may be the wrong ones.
        Check::warn(
            "ownership",
            format!(
                "first {} entries in {} match owner {}; the rest were not checked (scan limit)",
                scan.checked,
                data_dir.display(),
                expected.display_pair()
            ),
            format!(
                "To count wrongly owned entries in the whole vault, run `sudo find {} \\( ! -uid {} -o ! -gid {} \\) | wc -l`.",
                shell_quote_path(data_dir),
                expected.uid,
                expected.gid
            ),
        )
    } else {
        let noun = if scan.checked == 1 { "entry" } else { "entries" };
        Check::ok(
            "ownership",
            format!(
                "{} owned by {} ({} {noun} checked)",
                data_dir.display(),
                expected.display_pair(),
                scan.checked
            ),
        )
    }
}

fn check_backups(backup_dir: Option<&Path>) -> Check {
    let Some(dir) = backup_dir else {
        return Check::warn(
            "backups",
            "not configured",
            "Add `--backup-dir DIR --backup-every 6h` to `kerosene serve` (plus `ReadWritePaths=DIR` in systemd) or run `kerosene backup DIR` regularly.",
        );
    };
    if !dir.exists() {
        return Check::fail(
            "backups",
            format!("backup directory {} does not exist", dir.display()),
            "Mount or create the backup directory and make it writable by the kerosene user.",
        );
    }
    match kerosene_vault::list_generations(dir) {
        Ok(gens) => evaluate_backups(dir, &gens, now_ms()),
        Err(e) => Check::fail(
            "backups",
            format!("cannot read backups in {}: {e}", dir.display()),
            "Check permissions and verify with `kerosene backup verify`.",
        ),
    }
}

fn evaluate_backups(dir: &Path, gens: &[kerosene_vault::BackupGeneration], now_ms: i64) -> Check {
    if gens.is_empty() {
        return Check::warn(
            "backups",
            format!("configured at {}, no snapshots taken yet", dir.display()),
            "Unlock the vault in the browser or run `kerosene backup` to create the first snapshot.",
        );
    }
    let newest = gens.iter().max_by_key(|g| g.counter).expect("non-empty");
    let pending = gens.iter().filter(|g| !g.signed).count();
    let age_secs = ((now_ms - newest.created) / 1000).max(0);
    let age_text = format_age(age_secs);
    if pending > 0 {
        return Check::warn(
            "backups",
            format!(
                "configured at {}, newest snapshot #{} ({age_text} ago), {pending} snapshot(s) waiting for a signature",
                dir.display(),
                newest.counter
            ),
            "Unlock the vault in the browser (or run `kerosene backup --url ...`) to verify and sign pending snapshots.",
        );
    }
    if age_secs > BACKUP_STALE_SECS {
        return Check::warn(
            "backups",
            format!(
                "configured at {}, newest snapshot #{} is {age_text} old ({} generation(s), all signed)",
                dir.display(),
                newest.counter,
                gens.len()
            ),
            "Check that scheduled backups are running or take a fresh snapshot with `kerosene backup`.",
        );
    }
    Check::ok(
        "backups",
        format!(
            "configured at {}, newest snapshot #{} ({age_text} ago, signed), {} generation(s)",
            dir.display(),
            newest.counter,
            gens.len()
        ),
    )
}

fn packaged_shipped_unit(shipped_etc: &str) -> String {
    shipped_etc.replace(LOCAL_BIN_PATH, PKG_BIN_PATH)
}

fn check_unit_file(
    etc_unit: &Path,
    pkg_unit: &Path,
    local_bin: &Path,
    pkg_bin: &Path,
    shipped_etc: &str,
) -> Check {
    let has_etc = etc_unit.exists();
    let has_pkg = pkg_unit.exists();
    let has_local_bin = local_bin.exists();
    let has_pkg_bin = pkg_bin.exists();

    if has_etc && has_pkg {
        return Check::warn(
            "unit_file",
            format!(
                "both {} (install.sh) and {} (package) exist; the /etc unit overrides the packaged unit",
                etc_unit.display(),
                pkg_unit.display()
            ),
            "Run `sudo install.sh --uninstall` (keeps your vault), then `sudo kerosene setup` to switch to the packaged service.",
        );
    }

    if has_pkg && has_local_bin {
        return Check::warn(
            "unit_file",
            format!(
                "packaged unit {} is installed, but {} still exists and shadows {} on PATH",
                pkg_unit.display(),
                local_bin.display(),
                pkg_bin.display()
            ),
            "Run `sudo install.sh --uninstall` (keeps your vault), then `sudo kerosene setup`.",
        );
    }

    if has_etc && has_pkg_bin {
        return Check::warn(
            "unit_file",
            format!(
                "{} (install.sh) exists alongside packaged binary {}",
                etc_unit.display(),
                pkg_bin.display()
            ),
            "Run `sudo install.sh --uninstall` (keeps your vault), then `sudo kerosene setup` to switch to the packaged service.",
        );
    }

    if has_pkg {
        let shipped_pkg = packaged_shipped_unit(shipped_etc);
        return match fs::read_to_string(pkg_unit) {
            Ok(installed) if installed == shipped_pkg => Check::ok(
                "unit_file",
                format!("{} matches this release (v{BINARY_VERSION})", pkg_unit.display()),
            ),
            Ok(_) => Check::warn(
                "unit_file",
                format!(
                    "{} differs from the packaged unit shipped with v{BINARY_VERSION}",
                    pkg_unit.display()
                ),
                "Reinstall the kerosene package to restore the unit (keep custom flags in /etc/systemd/system/kerosene.service.d/).",
            ),
            Err(e) => Check::fail(
                "unit_file",
                format!("cannot read {}: {e}", pkg_unit.display()),
                "Run `sudo kerosene doctor`.",
            ),
        };
    }

    if has_etc {
        return match fs::read_to_string(etc_unit) {
            Ok(installed) if installed == shipped_etc => Check::ok(
                "unit_file",
                format!("{} matches this release (v{BINARY_VERSION})", etc_unit.display()),
            ),
            Ok(_) => Check::warn(
                "unit_file",
                format!(
                    "{} differs from the unit shipped with v{BINARY_VERSION}",
                    etc_unit.display()
                ),
                "Update it with `sudo ./install.sh --upgrade` (keep custom flags in /etc/systemd/system/kerosene.service.d/).",
            ),
            Err(e) => Check::fail(
                "unit_file",
                format!("cannot read {}: {e}", etc_unit.display()),
                "Run `sudo kerosene doctor`.",
            ),
        };
    }

    Check::fail(
        "unit_file",
        format!(
            "kerosene.service not found in {} or {}",
            pkg_unit.display(),
            etc_unit.display()
        ),
        "Install the service with `sudo kerosene setup` or `sudo ./install.sh --upgrade`.",
    )
}

fn check_packaged_dropins(dropin_dir: &Path) -> Option<Check> {
    let entries = fs::read_dir(dropin_dir).ok()?;
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("conf"))
        .collect();
    paths.sort();

    let mut stale = Vec::new();
    for path in paths {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let has_local = text.lines().any(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty()
                && !trimmed.starts_with('#')
                && !trimmed.starts_with(';')
                && trimmed.contains(LOCAL_BIN_PATH)
        });
        if has_local {
            stale.push(path.display().to_string());
        }
    }
    if stale.is_empty() {
        return None;
    }
    Some(Check::warn(
        "drop_ins",
        format!(
            "systemd drop-in(s) reference {LOCAL_BIN_PATH} instead of {PKG_BIN_PATH}: {}",
            stale.join(", ")
        ),
        "Update those drop-in file(s) to use /usr/bin/kerosene (or remove stale ones) and run `sudo systemctl daemon-reload && sudo systemctl restart kerosene`.",
    ))
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn format_bytes(b: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let f = b as f64;
    if f >= TIB {
        format!("{:.1} TiB", f / TIB)
    } else if f >= GIB {
        format!("{:.1} GiB", f / GIB)
    } else if f >= MIB {
        format!("{:.1} MiB", f / MIB)
    } else if f >= KIB {
        format!("{:.1} KiB", f / KIB)
    } else {
        format!("{b} B")
    }
}

fn format_age(secs: i64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86_400 {
        format!("{}h", secs / 3600)
    } else {
        format!("{}d", secs / 86_400)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_exec_start_extracts_listens_and_backup_dir() {
        let systemd_line = "{ path=/usr/local/bin/kerosene ; argv[]=/usr/local/bin/kerosene --data /var/lib/kerosene serve --listen 192.168.1.20:8443 --listen [fd00::20]:8443 --backup-dir /mnt/backup --backup-every 6h ; ignore_errors=no ; start_time=[n/a] }";
        let parsed = parse_exec_start(systemd_line);
        assert_eq!(parsed.data_dir, Some(PathBuf::from("/var/lib/kerosene")));
        assert_eq!(
            parsed.listen_addrs,
            vec![
                "192.168.1.20:8443".parse::<SocketAddr>().unwrap(),
                "[fd00::20]:8443".parse::<SocketAddr>().unwrap(),
            ]
        );
        assert_eq!(parsed.backup_dir, Some(PathBuf::from("/mnt/backup")));

        let eq_form = "/usr/local/bin/kerosene serve --listen=10.0.0.5:8443 --backup-dir=/srv/bk";
        let parsed2 = parse_exec_start(eq_form);
        assert_eq!(
            parsed2.listen_addrs,
            vec!["10.0.0.5:8443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(parsed2.backup_dir, Some(PathBuf::from("/srv/bk")));
    }

    #[test]
    fn parse_and_evaluate_memlock_limits() {
        let unlimited = "Limit                     Soft Limit           Hard Limit           Units     \n\
                         Max locked memory         unlimited            unlimited            bytes     \n";
        assert_eq!(
            parse_proc_limits_memlock(unlimited),
            Some(MemlockLimit::Unlimited)
        );
        assert_eq!(evaluate_memlock(unlimited, "fix", false).status, Status::Ok);
        let docker_ok = evaluate_memlock(unlimited, "fix", true);
        assert_eq!(docker_ok.status, Status::Ok);
        assert!(
            docker_ok
                .message
                .contains("this container's limit; compose gives the server the same ulimits")
        );

        let two_gib = "Max locked memory         2147483648           2147483648           bytes     \n";
        assert_eq!(evaluate_memlock(two_gib, "fix", false).status, Status::Ok);

        let low = "Max locked memory         67108864             67108864             bytes     \n";
        assert_eq!(evaluate_memlock(low, "fix", false).status, Status::Fail);
    }

    #[test]
    fn evaluate_addresses_detects_missing_iface_and_cert_mismatch() {
        let dir = Path::new("/var/lib/kerosene");
        let addr: SocketAddr = "192.168.1.20:8443".parse().unwrap();
        let mut live = HashSet::new();
        live.insert("192.168.1.20".parse().unwrap());
        let cert = vec!["127.0.0.1".into(), "192.168.1.20".into()];

        let ok = evaluate_addresses(dir, &[addr], &live, &cert, None, false);
        assert_eq!(ok.status, Status::Ok);

        // IP disappeared from interface (DHCP lease changed without rebind).
        let empty_live = HashSet::new();
        let moved = evaluate_addresses(dir, &[addr], &empty_live, &cert, None, false);
        assert_eq!(moved.status, Status::Fail);
        assert!(moved.message.contains("address changed"));
        assert!(moved.fix.as_deref().unwrap().contains("DHCP reservation"));
        assert!(moved.fix.as_deref().unwrap().contains("tls renew"));
        assert!(
            moved
                .fix
                .as_deref()
                .unwrap()
                .contains("every device must trust the new CA")
        );

        // IP on interface, not in certificate, and no matching .local name: FAIL.
        let cert_old = vec!["127.0.0.1".into(), "192.168.1.10".into()];
        let not_in_cert = evaluate_addresses(dir, &[addr], &live, &cert_old, None, false);
        assert_eq!(not_in_cert.status, Status::Fail);
        assert!(not_in_cert.message.contains("not covered by the TLS certificate"));

        // New DHCP IP on interface, old IP in cert, but cert covers <hostname>.local: OK.
        let cert_with_local = vec!["127.0.0.1".into(), "192.168.1.10".into(), "nas.local".into()];
        let healed = evaluate_addresses(dir, &[addr], &live, &cert_with_local, Some("nas.local"), false);
        assert_eq!(healed.status, Status::Ok);
        assert!(healed.message.contains("nas.local"));

        // Bound to loopback only: WARN (other devices cannot reach the server).
        let loopb: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let mut live_with_loop = live.clone();
        live_with_loop.insert("127.0.0.1".parse().unwrap());
        let loop_only = evaluate_addresses(
            dir,
            &[loopb],
            &live_with_loop,
            &cert_with_local,
            Some("nas.local"),
            false,
        );
        assert_eq!(loop_only.status, Status::Warn);
        assert!(loop_only.message.contains("loopback only"));

        // Loopback plus a LAN address: OK.
        let both = evaluate_addresses(
            dir,
            &[loopb, addr],
            &live_with_loop,
            &cert_with_local,
            Some("nas.local"),
            false,
        );
        assert_eq!(both.status, Status::Ok);
    }

    #[test]
    fn evaluate_cert_hostname_warns_when_hostname_changed() {
        let dir = Path::new("/var/lib/kerosene");
        let cert = vec!["localhost".into(), "oldbox.local".into(), "127.0.0.1".into()];

        let ok = evaluate_cert_hostname(dir, Some("oldbox.local"), &cert);
        assert_eq!(ok.status, Status::Ok);

        let renamed = evaluate_cert_hostname(dir, Some("newbox.local"), &cert);
        assert_eq!(renamed.status, Status::Warn);
        assert!(renamed.message.contains("oldbox.local"));
        assert!(renamed.message.contains("newbox.local"));
    }

    #[test]
    fn evaluate_mdns_pass_warn_extra_and_unresolved() {
        let listen: Vec<SocketAddr> = vec![
            "127.0.0.1:8443".parse().unwrap(),
            "192.168.1.20:8443".parse().unwrap(),
        ];
        let lan_ip: IpAddr = "192.168.1.20".parse().unwrap();
        let docker_ip: IpAddr = "172.17.0.1".parse().unwrap();
        let ll6_ip: IpAddr = "fe80::1".parse().unwrap();

        // PASS: resolves solely to a listen address.
        let pass = evaluate_mdns("nas.local", &listen, Ok(&[lan_ip]), false);
        assert_eq!(pass.status, Status::Ok);

        // WARN: resolves to listen address AND an address Kerosene does not listen on.
        let extra_v6 = evaluate_mdns("nas.local", &listen, Ok(&[ll6_ip, lan_ip]), false);
        assert_eq!(extra_v6.status, Status::Warn);
        assert!(extra_v6.message.contains("fe80::1"));

        let extra_docker = evaluate_mdns("nas.local", &listen, Ok(&[lan_ip, docker_ip]), false);
        assert_eq!(extra_docker.status, Status::Warn);
        assert!(extra_docker.message.contains("172.17.0.1"));

        // WARN: resolves only to non-listen address.
        let wrong = evaluate_mdns("nas.local", &listen, Ok(&[docker_ip]), false);
        assert_eq!(wrong.status, Status::Warn);

        // WARN with nss-mdns hint when host cannot resolve .local itself.
        let unres = evaluate_mdns("nas.local", &listen, Err("failed to lookup address"), false);
        assert_eq!(unres.status, Status::Warn);
        assert!(unres.fix.as_deref().unwrap().contains("nss-mdns"));

        // WARN: resolves through systemd alone, with no responder for other devices.
        let silent = evaluate_mdns("nas.local", &listen, Ok(&[lan_ip]), true);
        assert_eq!(silent.status, Status::Warn);
        assert!(silent.message.contains("no mDNS responder"));
    }

    #[test]
    fn evaluate_cert_expiry_thresholds() {
        let dir = Path::new("/var/lib/kerosene");
        let now = 1_750_000_000i64;
        let ok_leaf = kerosene_server::tls::CertValidity {
            not_before_unix: now - 86_400,
            not_after_unix: now + 400 * 86_400,
            not_after_date: "2027-07-01".into(),
        };
        let ok_ca = kerosene_server::tls::CertValidity {
            not_before_unix: now - 86_400,
            not_after_unix: now + 3000 * 86_400,
            not_after_date: "2034-01-01".into(),
        };
        assert_eq!(
            evaluate_cert_expiry(dir, &ok_leaf, &ok_ca, now).status,
            Status::Ok
        );

        let soon_leaf = kerosene_server::tls::CertValidity {
            not_before_unix: now - 86_400,
            not_after_unix: now + 10 * 86_400,
            not_after_date: "2026-06-25".into(),
        };
        assert_eq!(
            evaluate_cert_expiry(dir, &soon_leaf, &ok_ca, now).status,
            Status::Warn
        );

        let expired_leaf = kerosene_server::tls::CertValidity {
            not_before_unix: now - 10 * 86_400,
            not_after_unix: now - 10,
            not_after_date: "2026-06-14".into(),
        };
        assert_eq!(
            evaluate_cert_expiry(dir, &expired_leaf, &ok_ca, now).status,
            Status::Fail
        );
    }

    #[test]
    fn evaluate_landlock_and_disk_space_thresholds() {
        assert_eq!(evaluate_landlock(Some(5)).status, Status::Ok);
        assert_eq!(evaluate_landlock(Some(4)).status, Status::Ok);
        assert_eq!(evaluate_landlock(Some(3)).status, Status::Warn);
        assert_eq!(evaluate_landlock(None).status, Status::Fail);

        let dir = Path::new("/var/lib/kerosene");
        let gib = 1024u64 * 1024 * 1024;
        assert_eq!(evaluate_disk_space(dir, 20 * gib, 100 * gib).status, Status::Ok);
        // Under 5 GiB even if > 10%
        assert_eq!(evaluate_disk_space(dir, 4 * gib, 10 * gib).status, Status::Warn);
        // Under 10% even if > 5 GiB
        assert_eq!(evaluate_disk_space(dir, 8 * gib, 100 * gib).status, Status::Warn);
    }

    #[test]
    fn evaluate_backups_pending_and_fresh() {
        let dir = Path::new("/mnt/backup");
        let now_ms = 1_750_000_000_000i64;
        let dummy_manifest = kerosene_crypto::BackupManifest {
            vault_id: [0u8; 16],
            created: now_ms - 3600 * 1000,
            state_counter: 5,
            state_digest: [0u8; 32],
            roster_version: 0,
            header_sha256: [0u8; 32],
            index_sha256: [0u8; 32],
            blob_count: 0,
            blobs_sha256: [0u8; 32],
        };
        let signed_gen = kerosene_vault::BackupGeneration {
            counter: 5,
            created: now_ms - 3600 * 1000,
            signed: true,
            manifest: dummy_manifest.clone(),
            path: dir.join("snapshots/5"),
        };
        assert_eq!(evaluate_backups(dir, &[signed_gen], now_ms).status, Status::Ok);

        let pending_gen = kerosene_vault::BackupGeneration {
            counter: 6,
            created: now_ms - 600 * 1000,
            signed: false,
            manifest: dummy_manifest,
            path: dir.join("snapshots/6"),
        };
        let res = evaluate_backups(dir, &[pending_gen], now_ms);
        assert_eq!(res.status, Status::Warn);
        assert!(res.message.contains("1 snapshot(s) waiting for a signature"));
    }

    #[test]
    fn check_unit_file_handles_etc_packaged_and_dual_installs() {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("kerosene-doctor-unit-{hex}"));
        fs::create_dir_all(&dir).unwrap();

        let etc_unit = dir.join("etc.service");
        let pkg_unit = dir.join("pkg.service");
        let local_bin = dir.join("local-kerosene");
        let pkg_bin = dir.join("pkg-kerosene");
        let shipped_pkg = packaged_shipped_unit(SHIPPED_UNIT);

        // Neither installed -> FAIL.
        assert_eq!(
            check_unit_file(&etc_unit, &pkg_unit, &local_bin, &pkg_bin, SHIPPED_UNIT).status,
            Status::Fail
        );

        // Pure install.sh unit -> OK when matching, WARN when modified.
        fs::write(&etc_unit, SHIPPED_UNIT).unwrap();
        assert_eq!(
            check_unit_file(&etc_unit, &pkg_unit, &local_bin, &pkg_bin, SHIPPED_UNIT).status,
            Status::Ok
        );
        fs::write(&etc_unit, "# modified\n").unwrap();
        assert_eq!(
            check_unit_file(&etc_unit, &pkg_unit, &local_bin, &pkg_bin, SHIPPED_UNIT).status,
            Status::Warn
        );

        // Both units installed -> WARN with switch-over instructions.
        fs::write(&etc_unit, SHIPPED_UNIT).unwrap();
        fs::write(&pkg_unit, &shipped_pkg).unwrap();
        let both = check_unit_file(&etc_unit, &pkg_unit, &local_bin, &pkg_bin, SHIPPED_UNIT);
        assert_eq!(both.status, Status::Warn);
        assert!(both.fix.as_deref().unwrap().contains("install.sh --uninstall"));
        assert!(both.fix.as_deref().unwrap().contains("kerosene setup"));

        // Pure packaged unit -> OK when matching, WARN when modified.
        fs::remove_file(&etc_unit).unwrap();
        assert_eq!(
            check_unit_file(&etc_unit, &pkg_unit, &local_bin, &pkg_bin, SHIPPED_UNIT).status,
            Status::Ok
        );
        fs::write(&pkg_unit, "# modified\n").unwrap();
        assert_eq!(
            check_unit_file(&etc_unit, &pkg_unit, &local_bin, &pkg_bin, SHIPPED_UNIT).status,
            Status::Warn
        );

        // Packaged unit + leftover /usr/local/bin/kerosene -> WARN.
        fs::write(&pkg_unit, &shipped_pkg).unwrap();
        fs::write(&local_bin, "bin").unwrap();
        let shadow = check_unit_file(&etc_unit, &pkg_unit, &local_bin, &pkg_bin, SHIPPED_UNIT);
        assert_eq!(shadow.status, Status::Warn);
        assert!(shadow.message.contains("shadows"));

        // Drop-in referencing /usr/local/bin/kerosene -> WARN, never modifies file.
        let dropin_dir = dir.join("dropins");
        fs::create_dir_all(&dropin_dir).unwrap();
        let ovr = dropin_dir.join("override.conf");
        let ovr_text = "[Service]\nExecStart=\nExecStart=/usr/local/bin/kerosene serve\n";
        fs::write(&ovr, ovr_text).unwrap();
        let dropin_warn = check_packaged_dropins(&dropin_dir).unwrap();
        assert_eq!(dropin_warn.status, Status::Warn);
        assert!(dropin_warn.message.contains("override.conf"));
        assert_eq!(fs::read_to_string(&ovr).unwrap(), ovr_text);

        // Drop-in using /usr/bin/kerosene -> no warning.
        fs::write(&ovr, "[Service]\nExecStart=/usr/bin/kerosene serve\n").unwrap();
        assert!(check_packaged_dropins(&dropin_dir).is_none());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn parse_systemctl_show_reads_user_and_group() {
        let out = "\
LoadState=loaded
ActiveState=active
SubState=running
MainPID=1234
User=vaultsvc
Group=vaultgrp
ExecStart={ path=/usr/bin/kerosene ; argv[]=/usr/bin/kerosene --data /srv/kero serve ; ignore_errors=no }
";
        let info = parse_systemctl_show(out);
        assert_eq!(info.load_state, "loaded");
        assert_eq!(info.active_state, "active");
        assert_eq!(info.main_pid, 1234);
        assert_eq!(info.user.as_deref(), Some("vaultsvc"));
        assert_eq!(info.group.as_deref(), Some("vaultgrp"));
        assert_eq!(info.data_dir, Some(PathBuf::from("/srv/kero")));
    }

    #[test]
    fn evaluate_ownership_all_cases() {
        let dir = Path::new("/var/lib/kerosene");
        let kero = OwnerSpec {
            uid: 999,
            gid: 999,
            user: Some("kerosene".into()),
            group: Some("kerosene".into()),
        };
        let root = OwnerSpec {
            uid: 0,
            gid: 0,
            user: Some("root".into()),
            group: Some("root".into()),
        };
        let docker = OwnerSpec {
            uid: 10001,
            gid: 10001,
            user: None,
            group: None,
        };

        // 1. All correct.
        let ok = evaluate_ownership(
            dir,
            &OwnershipScan {
                dir_owner: Some(kero.clone()),
                service_owner: ServiceOwnerLookup::Resolved(kero.clone()),
                checked: 42,
                mismatched: 0,
                unreadable_dirs: 0,
                io_error: None,
                truncated: false,
                missing: false,
            },
        );
        assert_eq!(ok.id, "ownership");
        assert_eq!(ok.status, Status::Ok);
        assert!(ok.message.contains("kerosene:kerosene"));
        assert!(ok.message.contains("42 entries"));

        // 2. Some wrong entries -> FAIL with count and exact repair command.
        let wrong = evaluate_ownership(
            dir,
            &OwnershipScan {
                dir_owner: Some(kero.clone()),
                service_owner: ServiceOwnerLookup::Resolved(kero.clone()),
                checked: 50,
                mismatched: 3,
                unreadable_dirs: 0,
                io_error: None,
                truncated: false,
                missing: false,
            },
        );
        assert_eq!(wrong.status, Status::Fail);
        assert!(wrong.message.contains("3 entries"));
        assert_eq!(
            wrong.fix.as_deref(),
            Some("Run `sudo chown -R kerosene:kerosene /var/lib/kerosene`.")
        );

        // 3. Wrong top directory on a service install -> FAIL with service owner repair command.
        let wrong_top = evaluate_ownership(
            dir,
            &OwnershipScan {
                dir_owner: Some(root.clone()),
                service_owner: ServiceOwnerLookup::Resolved(kero.clone()),
                checked: 10,
                mismatched: 2,
                unreadable_dirs: 0,
                io_error: None,
                truncated: false,
                missing: false,
            },
        );
        assert_eq!(wrong_top.status, Status::Fail);
        assert!(wrong_top.message.contains("root:root"));
        assert!(wrong_top.message.contains("kerosene:kerosene"));
        assert!(wrong_top.message.contains("2 entries"));
        assert_eq!(
            wrong_top.fix.as_deref(),
            Some("Run `sudo chown -R kerosene:kerosene /var/lib/kerosene`.")
        );

        // 4. Unreadable directory -> WARN needing sudo (never OK).
        let unreadable = evaluate_ownership(
            dir,
            &OwnershipScan {
                dir_owner: Some(kero.clone()),
                service_owner: ServiceOwnerLookup::Resolved(kero.clone()),
                checked: 0,
                mismatched: 0,
                unreadable_dirs: 1,
                io_error: None,
                truncated: false,
                missing: false,
            },
        );
        assert_eq!(unreadable.status, Status::Warn);
        assert!(
            unreadable
                .fix
                .as_deref()
                .unwrap()
                .contains("sudo kerosene doctor")
        );

        // 5. Partially unreadable subdirectory -> still WARN (never OK).
        let partial_unreadable = evaluate_ownership(
            dir,
            &OwnershipScan {
                dir_owner: Some(kero.clone()),
                service_owner: ServiceOwnerLookup::None,
                checked: 15,
                mismatched: 0,
                unreadable_dirs: 2,
                io_error: None,
                truncated: false,
                missing: false,
            },
        );
        assert_eq!(partial_unreadable.status, Status::Warn);
        assert!(partial_unreadable.message.contains("2 directories"));

        // 6. Docker numeric fallback (uid 10001 with no passwd name).
        let docker_wrong = evaluate_ownership(
            Path::new("/data"),
            &OwnershipScan {
                dir_owner: Some(docker.clone()),
                service_owner: ServiceOwnerLookup::None,
                checked: 10,
                mismatched: 1,
                unreadable_dirs: 0,
                io_error: None,
                truncated: false,
                missing: false,
            },
        );
        assert_eq!(docker_wrong.status, Status::Fail);
        assert!(docker_wrong.message.contains("1 entry"));
        assert!(docker_wrong.message.contains("10001:10001"));
        assert_eq!(
            docker_wrong.fix.as_deref(),
            Some("Run `sudo chown -R 10001:10001 /data`.")
        );

        // 7. Truncated scan -> WARN, never OK for entries it did not check.
        let truncated = evaluate_ownership(
            dir,
            &OwnershipScan {
                dir_owner: Some(kero),
                service_owner: ServiceOwnerLookup::None,
                checked: OWNERSHIP_SCAN_LIMIT,
                mismatched: 0,
                unreadable_dirs: 0,
                io_error: None,
                truncated: true,
                missing: false,
            },
        );
        assert_eq!(truncated.status, Status::Warn);
        assert!(truncated.message.contains("the rest were not checked"));
        assert!(
            truncated
                .fix
                .as_deref()
                .unwrap()
                .contains("sudo find /var/lib/kerosene \\( ! -uid 999 -o ! -gid 999 \\)")
        );
    }

    #[test]
    fn scan_ownership_does_not_follow_symlinks_and_respects_limit() {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("kerosene-doctor-own-{hex}"));
        let outside = std::env::temp_dir().join(format!("kerosene-doctor-out-{hex}"));
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(&outside).unwrap();
        for i in 0..8 {
            fs::write(outside.join(format!("ext-{i}")), b"x").unwrap();
        }
        fs::write(dir.join("a"), b"1").unwrap();
        fs::write(dir.join("b"), b"2").unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("link-out")).unwrap();

        // Symlink to outside directory must be counted once (lstat) and not traversed.
        let full = scan_ownership(&dir, ServiceOwnerLookup::None, 100);
        assert_eq!(full.checked, 3);
        assert_eq!(full.mismatched, 0);
        assert!(!full.truncated);

        // Limit stops early and sets truncated.
        let capped = scan_ownership(&dir, ServiceOwnerLookup::None, 2);
        assert_eq!(capped.checked, 2);
        assert!(capped.truncated);

        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&outside).unwrap();
    }

    #[test]
    fn evaluate_system_tls_permissions_checks_owner_group_and_modes() {
        let dir = Path::new("/etc/kerosene/tls");
        let ok = evaluate_system_tls_permissions(dir, 0, 999, 0o750, 0, 999, 0o640, Some((999, "kerosene")));
        assert_eq!(ok.status, Status::Ok);
        assert!(ok.message.contains("root:kerosene"));

        let bad_mode =
            evaluate_system_tls_permissions(dir, 0, 999, 0o755, 0, 999, 0o644, Some((999, "kerosene")));
        assert_eq!(bad_mode.status, Status::Fail);
        assert!(bad_mode.message.contains("0755"));
        assert!(bad_mode.message.contains("0644"));
        assert!(bad_mode.fix.as_deref().unwrap().contains("chmod 0640"));

        let bad_gid =
            evaluate_system_tls_permissions(dir, 0, 998, 0o750, 0, 998, 0o640, Some((999, "kerosene")));
        assert_eq!(bad_gid.status, Status::Fail);
        assert!(bad_gid.message.contains("expected 999 (kerosene)"));
    }
}
