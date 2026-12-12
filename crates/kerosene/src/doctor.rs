//! `kerosene doctor`: non-secret health check for a Kerosene server install.
//!
//! Reads and prints nothing secret (no vault password, no keys, no decrypted
//! filenames). Exits 1 if any check reports `FAIL`.

use std::collections::HashSet;
use std::ffi::CString;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};

const BINARY_VERSION: &str = env!("CARGO_PKG_VERSION");
const SHIPPED_UNIT: &str = include_str!("../../../dist/kerosene.service");
const UNIT_PATH: &str = "/etc/systemd/system/kerosene.service";
const MIN_MEMLOCK_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
const WARN_FREE_BYTES: u64 = 5 * 1024 * 1024 * 1024; // 5 GiB
const WARN_FREE_PCT: f64 = 10.0;
const CERT_WARN_DAYS: i64 = 30;
const BACKUP_STALE_SECS: i64 = 48 * 3600;
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;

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

    // 2. Listen addresses still on a local interface AND in tls/names.txt.
    checks.push(check_addresses(&data_dir, &listen_addrs, in_docker));

    // 3. Certificate expiry (server.crt and ca.crt).
    checks.push(check_cert_expiry(&data_dir));

    // 4. Locked-memory limit >= 1 GiB.
    checks.push(check_memlock(service_info.as_ref(), in_docker));

    // 5. Kernel Landlock ABI (network rules need 6.7+ / ABI v4+).
    checks.push(check_landlock());

    // 6. Free space on data dir: WARN under 10% or 5 GiB.
    checks.push(check_disk_space(&data_dir));

    // 7. Backups: configured or not, age of newest snapshot, pending signatures.
    let backup_dir = opts
        .backup_dir
        .clone()
        .or_else(|| service_info.as_ref().and_then(|s| s.backup_dir.clone()));
    checks.push(check_backups(backup_dir.as_deref()));

    // 8. Installed systemd unit matches the unit shipped by this release.
    if !in_docker {
        checks.push(check_unit_file(Path::new(UNIT_PATH), SHIPPED_UNIT));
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
        && let Ok(addr) = env_listen.trim().parse::<SocketAddr>()
    {
        return vec![addr];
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
    let mut info = ServiceInfo::default();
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
            "ExecStart",
            "kerosene.service",
        ])
        .output()
    else {
        return info;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut exec_raw = String::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k {
                "LoadState" => info.load_state = v.trim().to_owned(),
                "ActiveState" => info.active_state = v.trim().to_owned(),
                "SubState" => info.sub_state = v.trim().to_owned(),
                "MainPID" => info.main_pid = v.trim().parse().unwrap_or(0),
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
            "Install the service with `sudo ./install.sh`.",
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

    let ca_path = data_dir.join("tls/ca.crt");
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

    match fetch_status_version(&url, &ca_path) {
        Ok(running) if running == BINARY_VERSION => Check::ok(
            "version",
            format!("binary v{BINARY_VERSION} matches running service v{running} ({url})"),
        ),
        Ok(running) => Check::warn(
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

fn fetch_status_version(url: &str, ca: &Path) -> Result<String, String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or("URL must start with https://")?
        .trim_end_matches('/');
    let (host, port): (&str, u16) = if let Some(after_open) = rest.strip_prefix('[') {
        let (h, tail) = after_open.split_once(']').ok_or("malformed IPv6 host")?;
        let p = match tail.strip_prefix(':') {
            Some(ps) => ps.parse().map_err(|_| "bad port")?,
            None if tail.is_empty() => 443,
            None => return Err("malformed URL".into()),
        };
        (h, p)
    } else if let Some((h, ps)) = rest.rsplit_once(':') {
        (h, ps.parse().map_err(|_| "bad port")?)
    } else {
        (rest, 443)
    };

    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(ca).map_err(|e| format!("read CA: {e}"))? {
        roots
            .add(cert.map_err(|e| format!("parse CA: {e}"))?)
            .map_err(|e| format!("add CA: {e}"))?;
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    let sni = ServerName::try_from(host.to_owned()).map_err(|_| "invalid server name")?;
    let sock_addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host}:{port}: {e}"))?
        .next()
        .ok_or("no address resolved")?;
    let tcp = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(5))
        .map_err(|e| format!("connect {sock_addr}: {e}"))?;
    tcp.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    tcp.set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;

    let conn = rustls::ClientConnection::new(Arc::new(cfg), sni).map_err(|e| format!("TLS: {e}"))?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let host_header = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let req = format!("GET /api/status HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes()).map_err(|e| format!("write: {e}"))?;
    let mut raw = Vec::new();
    let _ = tls.read_to_end(&mut raw);
    let text = String::from_utf8(raw).map_err(|_| "non-UTF-8 HTTP response")?;
    let (head, body) = text.split_once("\r\n\r\n").ok_or("incomplete HTTP response")?;
    let status_line = head.lines().next().unwrap_or("");
    if !status_line.contains(" 200 ") {
        return Err(format!("HTTP {status_line}"));
    }
    let body_json = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        decode_chunked(body)?
    } else {
        body.to_owned()
    };
    let v: Value = serde_json::from_str(&body_json).map_err(|e| format!("invalid JSON: {e}"))?;
    v["version"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "missing version field in /api/status".into())
}

fn decode_chunked(mut s: &str) -> Result<String, String> {
    let mut out = String::new();
    while !s.is_empty() {
        let Some((len_line, rest)) = s.split_once("\r\n") else {
            break;
        };
        let len = usize::from_str_radix(len_line.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "bad chunk length")?;
        if len == 0 {
            break;
        }
        if rest.len() < len {
            return Err("truncated chunk".into());
        }
        out.push_str(&rest[..len]);
        s = rest[len..].strip_prefix("\r\n").unwrap_or(&rest[len..]);
    }
    Ok(out)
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
    evaluate_addresses(data_dir, listen_addrs, &live_ips, &cert_names, in_docker)
}

fn evaluate_addresses(
    data_dir: &Path,
    listen_addrs: &[SocketAddr],
    live_ips: &HashSet<IpAddr>,
    cert_names: &[String],
    in_docker: bool,
) -> Check {
    let cert_set: HashSet<String> = cert_names.iter().map(|n| n.to_ascii_lowercase()).collect();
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
            return if missing.is_empty() {
                Check::ok(
                    "addresses",
                    "certificate IP addresses match active host interfaces",
                )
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
            "Pass --listen HOST:8443 in /etc/systemd/system/kerosene.service.d/.",
        );
    }

    let mut problems = Vec::new();
    for addr in listen_addrs {
        let ip = addr.ip();
        let on_iface = live_ips.contains(&ip);
        let in_cert = cert_set.contains(&ip.to_string().to_ascii_lowercase());
        if !on_iface && !in_cert {
            problems.push(format!(
                "{addr} is neither on a local interface nor in the certificate"
            ));
        } else if !on_iface {
            problems.push(format!("{addr} is no longer assigned to any local interface"));
        } else if !in_cert {
            problems.push(format!("{addr} is not covered by the TLS certificate"));
        }
    }

    if problems.is_empty() {
        let list = listen_addrs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        Check::ok(
            "addresses",
            format!("{list} present on interfaces and in TLS certificate"),
        )
    } else {
        Check::fail(
            "addresses",
            format!("address changed: {}", problems.join("; ")),
            renew_fix,
        )
    }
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
        Ok(text) => evaluate_memlock(&text, fix),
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

fn evaluate_memlock(proc_limits: &str, fix: &str) -> Check {
    match parse_proc_limits_memlock(proc_limits) {
        Some(MemlockLimit::Unlimited) => Check::ok("memlock", "Max locked memory is unlimited"),
        Some(MemlockLimit::Bytes(n)) if n >= MIN_MEMLOCK_BYTES => Check::ok(
            "memlock",
            format!("Max locked memory is {} (>= 1 GiB)", format_bytes(n)),
        ),
        Some(MemlockLimit::Bytes(n)) => Check::fail(
            "memlock",
            format!("Max locked memory is {} (need >= 1 GiB)", format_bytes(n)),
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

fn check_unit_file(installed_path: &Path, shipped: &str) -> Check {
    match fs::read_to_string(installed_path) {
        Ok(installed) if installed == shipped => Check::ok(
            "unit_file",
            format!(
                "{} matches this release (v{BINARY_VERSION})",
                installed_path.display()
            ),
        ),
        Ok(_) => Check::warn(
            "unit_file",
            format!(
                "{} differs from the unit shipped with v{BINARY_VERSION}",
                installed_path.display()
            ),
            "Update it with `sudo ./install.sh --upgrade` (keep custom flags in /etc/systemd/system/kerosene.service.d/).",
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Check::fail(
            "unit_file",
            format!("{} not found", installed_path.display()),
            "Install the service unit with `sudo ./install.sh --upgrade`.",
        ),
        Err(e) => Check::fail(
            "unit_file",
            format!("cannot read {}: {e}", installed_path.display()),
            "Run `sudo kerosene doctor`.",
        ),
    }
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
        assert_eq!(evaluate_memlock(unlimited, "fix").status, Status::Ok);

        let two_gib = "Max locked memory         2147483648           2147483648           bytes     \n";
        assert_eq!(evaluate_memlock(two_gib, "fix").status, Status::Ok);

        let low = "Max locked memory         67108864             67108864             bytes     \n";
        assert_eq!(evaluate_memlock(low, "fix").status, Status::Fail);
    }

    #[test]
    fn evaluate_addresses_detects_missing_iface_and_cert_mismatch() {
        let dir = Path::new("/var/lib/kerosene");
        let addr: SocketAddr = "192.168.1.20:8443".parse().unwrap();
        let mut live = HashSet::new();
        live.insert("192.168.1.20".parse().unwrap());
        let cert = vec!["127.0.0.1".into(), "192.168.1.20".into()];

        let ok = evaluate_addresses(dir, &[addr], &live, &cert, false);
        assert_eq!(ok.status, Status::Ok);

        // IP disappeared from interface (DHCP lease changed).
        let empty_live = HashSet::new();
        let moved = evaluate_addresses(dir, &[addr], &empty_live, &cert, false);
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

        // IP on interface, not in certificate.
        let cert_old = vec!["127.0.0.1".into(), "192.168.1.10".into()];
        let not_in_cert = evaluate_addresses(dir, &[addr], &live, &cert_old, false);
        assert_eq!(not_in_cert.status, Status::Fail);
        assert!(not_in_cert.message.contains("not covered by the TLS certificate"));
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
    fn check_unit_file_compares_against_shipped() {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("kerosene-doctor-unit-{hex}.service"));

        assert_eq!(check_unit_file(&path, SHIPPED_UNIT).status, Status::Fail);
        fs::write(&path, SHIPPED_UNIT).unwrap();
        assert_eq!(check_unit_file(&path, SHIPPED_UNIT).status, Status::Ok);
        fs::write(&path, "# modified\n").unwrap();
        assert_eq!(check_unit_file(&path, SHIPPED_UNIT).status, Status::Warn);
        fs::remove_file(&path).unwrap();
    }
}
