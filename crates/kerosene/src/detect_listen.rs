//! Automatic private LAN address detection for `kerosene detect-listen` and
//! `kerosene-listen-check.timer`.
//!
//! Queries the kernel routing and address tables via `ip` (local netlink
//! lookup only; sends no packets). Keeps virtual, container, bridge and VPN
//! interfaces out of the listen set and never selects public, link-local,
//! loopback or unspecified addresses as LAN candidates.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, ExitCode};

use crate::secrets::anyhow_lite::Result;

/// Default path for the systemd `EnvironmentFile=` written by `detect-listen`.
pub const DEFAULT_LISTEN_ENV_PATH: &str = "/run/kerosene/listen.env";

/// Hard size cap when reading `listen.env` (contains only local IP:port pairs).
const MAX_LISTEN_ENV_BYTES: usize = 4096;

const SKIPPED_IFACE_PREFIXES: &[&str] = &[
    "docker",
    "br-",
    "virbr",
    "veth",
    "podman",
    "cni",
    "flannel",
    "cali",
    "kube",
    "lxcbr",
    "lxdbr",
    "incusbr",
    "mpqemubr",
    "vboxnet",
    "vmnet",
    "tailscale",
    "wg",
    "tun",
    "tap",
    "zt",
    "dummy",
];

/// Parsed contents of `/run/kerosene/listen.env`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ListenEnv {
    pub listen: Vec<SocketAddr>,
    pub port: Option<u16>,
    pub iface: Option<String>,
    pub extra: Vec<SocketAddr>,
}

/// Raw `ip` command outputs used by [`detect_from_fixture`].
#[derive(Debug, Default, Clone)]
pub struct IpFixture {
    pub route_get_v4: String,
    pub route_get_v6: String,
    pub route_default_v4: String,
    pub route_default_v6: String,
    pub addr_v4: String,
    pub addr_v6: String,
}

/// Result of private LAN detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectOutcome {
    /// Unambiguous private LAN interface and address(es) on the requested port.
    Detected { iface: String, addrs: Vec<SocketAddr> },
    /// Multiple private interfaces or multiple addresses on one interface with
    /// no single route-source tie-breaker.
    Ambiguous { candidates: Vec<String> },
    /// No private LAN address found on any non-virtual interface.
    None,
}

/// RFC 1918 IPv4 only (`10/8`, `172.16/12`, `192.168/16`).
/// Excludes loopback, link-local, CGNAT, unspecified, multicast and public.
pub fn is_private_lan_v4(ip: Ipv4Addr) -> bool {
    ip.is_private()
}

/// IPv6 Unique Local Address only (`fc00::/7`).
/// Excludes loopback, link-local (`fe80::/10`), unspecified, multicast and global.
pub fn is_private_lan_v6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

/// True if `dev` is a loopback, bridge, container, VM or VPN interface that
/// must never be auto-selected for LAN listening.
pub fn is_skipped_iface(dev: &str, sys_net_root: Option<&Path>) -> bool {
    if dev.is_empty() || dev == "lo" {
        return true;
    }
    if SKIPPED_IFACE_PREFIXES.iter().any(|p| dev.starts_with(p)) {
        return true;
    }
    if let Some(root) = sys_net_root {
        let entry = root.join(dev);
        if entry.exists() {
            if entry.join("bridge").is_dir() {
                return true;
            }
            if let Ok(target) = fs::canonicalize(&entry)
                && target.starts_with("/sys/devices/virtual/")
            {
                return true;
            }
        }
    }
    false
}

/// Parses a comma- or whitespace-separated list of `SocketAddr`s, preserving
/// order and removing duplicates.
pub fn parse_listen_list(raw: &str) -> Result<Vec<SocketAddr>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for token in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let tok = token.trim();
        if tok.is_empty() {
            continue;
        }
        let addr: SocketAddr = tok
            .parse()
            .map_err(|_| format!("invalid listen address '{tok}'"))?;
        if seen.insert(addr) {
            out.push(addr);
        }
    }
    Ok(out)
}

/// Parses a `listen.env` file (`KEY=VALUE` lines).
pub fn parse_listen_env(text: &str) -> ListenEnv {
    let mut env = ListenEnv::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim().trim_matches('"').trim_matches('\'');
        match k.trim() {
            "KEROSENE_LISTEN" => {
                if let Ok(addrs) = parse_listen_list(v) {
                    env.listen = addrs;
                }
            }
            "KEROSENE_LISTEN_PORT" => {
                env.port = v.parse::<u16>().ok().filter(|&p| p > 0);
            }
            "KEROSENE_LISTEN_IFACE" => {
                if !v.is_empty() {
                    env.iface = Some(v.to_owned());
                }
            }
            "KEROSENE_LISTEN_EXTRA" => {
                if let Ok(addrs) = parse_listen_list(v) {
                    env.extra = addrs;
                }
            }
            _ => {}
        }
    }
    env
}

/// Reads and parses a `listen.env` file safely: opens with `O_NOFOLLOW`
/// (refusing symlinks), refuses non-regular files, caps reads at 4 KiB, and
/// never echoes file contents in error messages.
pub fn read_listen_env_strict(path: &Path) -> std::result::Result<ListenEnv, &'static str> {
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => "refusing symlinked listen.env",
            Some(libc::ENOENT) => "listen.env does not exist",
            _ => "cannot open listen.env",
        })?;
    let meta = f.metadata().map_err(|_| "cannot stat listen.env")?;
    if !meta.file_type().is_file() {
        return Err("listen.env is not a regular file");
    }
    let mut buf = Vec::new();
    f.take((MAX_LISTEN_ENV_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| "cannot read listen.env")?;
    if buf.len() > MAX_LISTEN_ENV_BYTES {
        return Err("listen.env exceeds 4 KiB limit");
    }
    let text = std::str::from_utf8(&buf).map_err(|_| "listen.env is not valid UTF-8")?;
    Ok(parse_listen_env(text))
}

/// Reads and parses a `listen.env` file if present, regular, non-symlink,
/// and within the 4 KiB cap.
pub fn read_listen_env(path: &Path) -> Option<ListenEnv> {
    read_listen_env_strict(path).ok()
}

/// Formats `listen.env` contents for systemd `EnvironmentFile=`.
pub fn format_listen_env(
    listen: &[SocketAddr],
    port: u16,
    iface: Option<&str>,
    extra: &[SocketAddr],
) -> String {
    let join = |addrs: &[SocketAddr]| {
        addrs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut out = String::new();
    out.push_str("# Generated by `kerosene detect-listen` — do not edit by hand.\n");
    out.push_str(&format!("KEROSENE_LISTEN={}\n", join(listen)));
    out.push_str(&format!("KEROSENE_LISTEN_PORT={port}\n"));
    if let Some(dev) = iface
        && !dev.is_empty()
    {
        out.push_str(&format!("KEROSENE_LISTEN_IFACE={dev}\n"));
    }
    if !extra.is_empty() {
        out.push_str(&format!("KEROSENE_LISTEN_EXTRA={}\n", join(extra)));
    }
    out
}

/// Atomically writes `listen.env` with mode 0644 (creating parent directory
/// with mode 0755 if missing). Uses `O_CREAT | O_EXCL | O_NOFOLLOW` and
/// `fchmod` on the open handle before rename so a swapped symlink cannot
/// redirect `chmod`. `listen.env` holds only local bind addresses, never
/// secrets.
pub fn write_listen_env(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        fs::DirBuilder::new().recursive(true).mode(0o755).create(parent)?;
    }
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| format!("getrandom failed: {e}"))?;
    let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = path.with_extension(format!("env.tmp.{}.{hex}", std::process::id()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o644)
        .open(&tmp)?;
    f.write_all(content.as_bytes())?;
    // fchmod on the open handle overrides the process umask (0077 from
    // harden_process) without any path-based race.
    f.set_permissions(fs::Permissions::from_mode(0o644))?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Builds the full ordered listen list: `127.0.0.1:<port>`, then detected LAN
/// addresses, then any explicit `--extra` addresses (deduplicated).
pub fn build_listen_addrs(port: u16, detected: &[SocketAddr], extra: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    if seen.insert(loopback) {
        out.push(loopback);
    }
    for &addr in detected.iter().chain(extra.iter()) {
        if seen.insert(addr) {
            out.push(addr);
        }
    }
    out
}

fn parse_route_field(line: &str, key: &str) -> Option<String> {
    let mut tokens = line.split_whitespace();
    while let Some(tok) = tokens.next() {
        if tok == key {
            return tokens.next().map(str::to_owned);
        }
    }
    None
}

fn default_route_info(
    fixture: &IpFixture,
    sys_net_root: Option<&Path>,
) -> Option<(String, Option<Ipv4Addr>)> {
    if let Some(line) = fixture.route_get_v4.lines().next()
        && let Some(dev) = parse_route_field(line, "dev")
        && !is_skipped_iface(&dev, sys_net_root)
    {
        let src = parse_route_field(line, "src").and_then(|s| s.parse::<Ipv4Addr>().ok());
        return Some((dev, src));
    }
    if let Some(line) = fixture.route_get_v6.lines().next()
        && let Some(dev) = parse_route_field(line, "dev")
        && !is_skipped_iface(&dev, sys_net_root)
    {
        return Some((dev, None));
    }
    for line in fixture.route_default_v4.lines() {
        if let Some(dev) = parse_route_field(line, "dev")
            && !is_skipped_iface(&dev, sys_net_root)
        {
            return Some((dev, None));
        }
    }
    for line in fixture.route_default_v6.lines() {
        if let Some(dev) = parse_route_field(line, "dev")
            && !is_skipped_iface(&dev, sys_net_root)
        {
            return Some((dev, None));
        }
    }
    None
}

#[derive(Debug, Default)]
struct IfaceAddrs {
    v4: Vec<Ipv4Addr>,
    v6: Vec<Ipv6Addr>,
}

fn parse_ip_addr_lines(text: &str, want_v6: bool, exclude_ips: &HashSet<IpAddr>) -> Vec<(String, IpAddr)> {
    let mut out = Vec::new();
    let expected_family = if want_v6 { "inet6" } else { "inet" };
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        // Format of `ip -o addr show`: `<idx>: <dev> <family> <ip>/<prefix> ...`
        if tokens.len() < 4 || tokens[2] != expected_family {
            continue;
        }
        let dev = tokens[1].split('@').next().unwrap_or("").trim_end_matches(':');
        if dev.is_empty() {
            continue;
        }
        let rest = &tokens[4..];
        // Honor scope if present (ignore link-local / host scope even if fixture includes them).
        let mut non_global_scope = false;
        let mut i = 0;
        while i < rest.len() {
            if rest[i] == "scope"
                && let Some(&scope) = rest.get(i + 1)
                && scope != "global"
            {
                non_global_scope = true;
                break;
            }
            i += 1;
        }
        if non_global_scope {
            continue;
        }
        if want_v6
            && rest
                .iter()
                .any(|&f| matches!(f, "temporary" | "tentative" | "deprecated" | "dadfailed"))
        {
            continue;
        }
        let ip_str = tokens[3].split('/').next().unwrap_or("");
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };
        if exclude_ips.contains(&ip) {
            continue;
        }
        let keep = match ip {
            IpAddr::V4(v4) => !want_v6 && is_private_lan_v4(v4),
            IpAddr::V6(v6) => want_v6 && is_private_lan_v6(v6),
        };
        if keep {
            out.push((dev.to_owned(), ip));
        }
    }
    out
}

/// Core pure detection logic operating on `ip` command outputs.
pub fn detect_from_fixture(
    fixture: &IpFixture,
    port: u16,
    exclude_ips: &HashSet<IpAddr>,
    sys_net_root: Option<&Path>,
) -> DetectOutcome {
    let mut iface_order: Vec<String> = Vec::new();
    let mut by_iface: std::collections::HashMap<String, IfaceAddrs> = std::collections::HashMap::new();

    for (dev, ip) in parse_ip_addr_lines(&fixture.addr_v4, false, exclude_ips) {
        if !by_iface.contains_key(&dev) {
            iface_order.push(dev.clone());
        }
        if let IpAddr::V4(v4) = ip {
            let entry = by_iface.entry(dev).or_default();
            if !entry.v4.contains(&v4) {
                entry.v4.push(v4);
            }
        }
    }
    for (dev, ip) in parse_ip_addr_lines(&fixture.addr_v6, true, exclude_ips) {
        if !by_iface.contains_key(&dev) {
            iface_order.push(dev.clone());
        }
        if let IpAddr::V6(v6) = ip {
            let entry = by_iface.entry(dev).or_default();
            if !entry.v6.contains(&v6) {
                entry.v6.push(v6);
            }
        }
    }

    // 1. Prefer the interface carrying the default route.
    if let Some((def_dev, def_src)) = default_route_info(fixture, sys_net_root)
        && let Some(entry) = by_iface.get(&def_dev)
    {
        let mut v4 = entry.v4.clone();
        let v6 = entry.v6.clone();
        // If the default-route interface has multiple private IPv4s, prefer its route src.
        if v4.len() > 1
            && let Some(src) = def_src
            && v4.contains(&src)
        {
            v4 = vec![src];
        }
        if v4.len() <= 1 && v6.len() <= 1 && (v4.len() + v6.len()) >= 1 {
            let mut addrs = Vec::with_capacity(v4.len() + v6.len());
            for ip in v4 {
                addrs.push(SocketAddr::new(IpAddr::V4(ip), port));
            }
            for ip in v6 {
                addrs.push(SocketAddr::new(IpAddr::V6(ip), port));
            }
            return DetectOutcome::Detected {
                iface: def_dev,
                addrs,
            };
        } else if v4.len() + v6.len() > 1 {
            let mut candidates = Vec::new();
            for ip in v4 {
                candidates.push(format!("{} ({def_dev})", SocketAddr::new(IpAddr::V4(ip), port)));
            }
            for ip in v6 {
                candidates.push(format!("{} ({def_dev})", SocketAddr::new(IpAddr::V6(ip), port)));
            }
            return DetectOutcome::Ambiguous { candidates };
        }
    }

    // 2. Fallback (e.g. no default route, or default route is on a VPN/public NIC):
    // inspect UP non-virtual interfaces and succeed only if exactly one has private addresses.
    let mut candidate_devs: Vec<String> = Vec::new();
    let mut all_candidates: Vec<String> = Vec::new();
    for dev in &iface_order {
        if is_skipped_iface(dev, sys_net_root) {
            continue;
        }
        let Some(entry) = by_iface.get(dev) else {
            continue;
        };
        if entry.v4.is_empty() && entry.v6.is_empty() {
            continue;
        }
        candidate_devs.push(dev.clone());
        for &ip in &entry.v4 {
            all_candidates.push(format!("{} ({dev})", SocketAddr::new(IpAddr::V4(ip), port)));
        }
        for &ip in &entry.v6 {
            all_candidates.push(format!("{} ({dev})", SocketAddr::new(IpAddr::V6(ip), port)));
        }
    }

    if candidate_devs.len() == 1 {
        let dev = &candidate_devs[0];
        let entry = &by_iface[dev];
        if entry.v4.len() <= 1 && entry.v6.len() <= 1 {
            let mut addrs = Vec::with_capacity(entry.v4.len() + entry.v6.len());
            for &ip in &entry.v4 {
                addrs.push(SocketAddr::new(IpAddr::V4(ip), port));
            }
            for &ip in &entry.v6 {
                addrs.push(SocketAddr::new(IpAddr::V6(ip), port));
            }
            return DetectOutcome::Detected {
                iface: dev.clone(),
                addrs,
            };
        }
    }

    if all_candidates.is_empty() {
        DetectOutcome::None
    } else {
        DetectOutcome::Ambiguous {
            candidates: all_candidates,
        }
    }
}

fn run_ip(args: &[&str]) -> std::result::Result<String, String> {
    let out = Command::new("ip")
        .args(args)
        .output()
        .map_err(|e| format!("`ip` (iproute2) not available: {e}"))?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Captures the live host routing and interface state via `ip` (no packets sent).
pub fn collect_live_fixture() -> std::result::Result<IpFixture, String> {
    // Verify `ip` exists on the first call; subsequent calls may return non-zero
    // (e.g. no IPv6 route) which is normal and yields empty stdout.
    let addr_v4 = run_ip(&["-o", "-4", "addr", "show", "scope", "global", "up"])?;
    let addr_v6 = run_ip(&[
        "-o",
        "-6",
        "addr",
        "show",
        "scope",
        "global",
        "up",
        "-tentative",
        "-deprecated",
        "-dadfailed",
    ])?;
    let route_get_v4 = run_ip(&["-4", "route", "get", "1.1.1.1"]).unwrap_or_default();
    let route_get_v6 = run_ip(&["-6", "route", "get", "2606:4700:4700::1111"]).unwrap_or_default();
    let route_default_v4 = run_ip(&["-4", "route", "show", "default"]).unwrap_or_default();
    let route_default_v6 = run_ip(&["-6", "route", "show", "default"]).unwrap_or_default();
    Ok(IpFixture {
        route_get_v4,
        route_get_v6,
        route_default_v4,
        route_default_v6,
        addr_v4,
        addr_v6,
    })
}

/// On `DetectOutcome::Ambiguous`, retains previously bound non-loopback LAN
/// addresses (excluding `extra`) whose IP is still present on a non-virtual
/// interface in `fixture`. Returns empty when none remain.
pub fn retain_live_previous_lan(
    prev_listen: &[SocketAddr],
    fixture: &IpFixture,
    port: u16,
    extra: &[SocketAddr],
    sys_net_root: Option<&Path>,
) -> Vec<SocketAddr> {
    let extra_ips: HashSet<IpAddr> = extra.iter().map(SocketAddr::ip).collect();
    let mut live_ips: HashSet<IpAddr> = HashSet::new();
    for (dev, ip) in parse_ip_addr_lines(&fixture.addr_v4, false, &extra_ips)
        .into_iter()
        .chain(parse_ip_addr_lines(&fixture.addr_v6, true, &extra_ips))
    {
        if !is_skipped_iface(&dev, sys_net_root) {
            live_ips.insert(ip);
        }
    }
    let mut kept = Vec::new();
    let mut seen = HashSet::new();
    for addr in prev_listen {
        let ip = addr.ip();
        if ip.is_loopback() || extra_ips.contains(&ip) {
            continue;
        }
        if live_ips.contains(&ip) {
            let sa = SocketAddr::new(ip, port);
            if seen.insert(sa) {
                kept.push(sa);
            }
        }
    }
    kept
}

/// Decides whether `kerosene-listen-check` should restart `kerosene.service`.
/// Never restarts when sets are equal, and never restarts when detection finds
/// nothing (or is ambiguous).
pub fn should_restart_for_change(
    bound: &[SocketAddr],
    outcome: &DetectOutcome,
    port: u16,
    extra: &[SocketAddr],
) -> Option<Vec<SocketAddr>> {
    if bound.is_empty() {
        return None;
    }
    let DetectOutcome::Detected { addrs, .. } = outcome else {
        return None;
    };
    if addrs.is_empty() {
        return None;
    }
    let desired = build_listen_addrs(port, addrs, extra);
    let bound_set: BTreeSet<SocketAddr> = bound.iter().copied().collect();
    let desired_set: BTreeSet<SocketAddr> = desired.iter().copied().collect();
    if bound_set == desired_set {
        None
    } else {
        Some(desired)
    }
}

/// Runs `kerosene detect-listen`.
pub fn run(
    port: u16,
    out_path: &Path,
    extra: &[SocketAddr],
    print_only: bool,
    check_mode: bool,
) -> Result<ExitCode> {
    if port == 0 {
        return Err("--port must be non-zero".into());
    }
    for addr in extra {
        if addr.ip().is_unspecified() {
            return Err("refusing to listen on all interfaces; give a specific address in --extra".into());
        }
    }

    if check_mode {
        return run_check(port, out_path, extra);
    }

    let fixture = match collect_live_fixture() {
        Ok(f) => f,
        Err(msg) => {
            eprintln!("error: {msg}");
            return Ok(ExitCode::from(2));
        }
    };
    let exclude_ips: HashSet<IpAddr> = extra.iter().map(SocketAddr::ip).collect();
    let outcome = detect_from_fixture(&fixture, port, &exclude_ips, Some(Path::new("/sys/class/net")));

    if print_only {
        return match outcome {
            DetectOutcome::Detected { iface, addrs } => {
                println!("iface={iface}");
                for addr in addrs {
                    println!("listen={addr}");
                }
                Ok(ExitCode::SUCCESS)
            }
            DetectOutcome::Ambiguous { candidates } => {
                for c in candidates {
                    println!("candidate={c}");
                }
                Ok(ExitCode::from(1))
            }
            DetectOutcome::None => Ok(ExitCode::from(1)),
        };
    }

    let (iface, detected): (Option<&str>, Vec<SocketAddr>) = match &outcome {
        DetectOutcome::Detected { iface, addrs } => (Some(iface.as_str()), addrs.clone()),
        DetectOutcome::Ambiguous { candidates } => {
            let prev = read_listen_env(out_path).map(|e| e.listen).unwrap_or_default();
            let kept =
                retain_live_previous_lan(&prev, &fixture, port, extra, Some(Path::new("/sys/class/net")));
            if !kept.is_empty() {
                let kept_list: Vec<String> = kept.iter().map(ToString::to_string).collect();
                eprintln!(
                    "detect-listen: ambiguous LAN detection ({}); keeping previously bound LAN address(es): {}",
                    candidates.join(", "),
                    kept_list.join(", ")
                );
                (None, kept)
            } else {
                eprintln!(
                    "detect-listen: ambiguous LAN detection ({}); no previously bound LAN address is still present, falling back to 127.0.0.1:{port}",
                    candidates.join(", ")
                );
                (None, Vec::new())
            }
        }
        DetectOutcome::None => {
            eprintln!("detect-listen: no private LAN address found; binding 127.0.0.1:{port} only");
            (None, Vec::new())
        }
    };
    let listen = build_listen_addrs(port, &detected, extra);
    let content = format_listen_env(&listen, port, iface, extra);
    write_listen_env(out_path, &content)?;
    Ok(ExitCode::SUCCESS)
}

fn run_check(default_port: u16, env_path: &Path, cli_extra: &[SocketAddr]) -> Result<ExitCode> {
    // Only act while kerosene.service is actually running.
    let active = Command::new("systemctl")
        .args(["is-active", "--quiet", "kerosene.service"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !active {
        return Ok(ExitCode::SUCCESS);
    }

    // If the admin pinned explicit `--listen` addresses on kerosene.service, leave them alone.
    if let Ok(exec_out) = Command::new("systemctl")
        .args(["show", "-p", "ExecStart", "--value", "kerosene.service"])
        .output()
    {
        let exec_text = String::from_utf8_lossy(&exec_out.stdout);
        if exec_text.contains("--listen") {
            return Ok(ExitCode::SUCCESS);
        }
    }

    let current = match read_listen_env_strict(env_path) {
        Ok(env) => env,
        Err("listen.env does not exist") => return Ok(ExitCode::SUCCESS),
        Err(reason) => return Err(reason.into()),
    };
    if current.listen.is_empty() {
        return Ok(ExitCode::SUCCESS);
    }

    let port = current.port.unwrap_or(default_port);
    let extra: Vec<SocketAddr> = if !cli_extra.is_empty() {
        cli_extra.to_vec()
    } else {
        current.extra.clone()
    };

    let Ok(fixture) = collect_live_fixture() else {
        return Ok(ExitCode::SUCCESS);
    };
    let exclude_ips: HashSet<IpAddr> = extra.iter().map(SocketAddr::ip).collect();
    let outcome = detect_from_fixture(&fixture, port, &exclude_ips, Some(Path::new("/sys/class/net")));

    let Some(new_addrs) = should_restart_for_change(&current.listen, &outcome, port, &extra) else {
        return Ok(ExitCode::SUCCESS);
    };

    let old_list: Vec<String> = current.listen.iter().map(ToString::to_string).collect();
    let new_list: Vec<String> = new_addrs.iter().map(ToString::to_string).collect();
    eprintln!(
        "detect-listen: address change detected ({} -> {}); restarting kerosene.service",
        old_list.join(", "),
        new_list.join(", ")
    );
    let status = Command::new("systemctl")
        .args(["restart", "kerosene.service"])
        .status()?;
    if status.success() {
        Ok(ExitCode::SUCCESS)
    } else {
        Err(format!("systemctl restart kerosene.service failed ({status})").into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_exclude() -> HashSet<IpAddr> {
        HashSet::new()
    }

    #[test]
    fn private_lan_classification_matches_spec() {
        for ok in [
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.20.5.6",
            "172.31.255.254",
            "192.168.0.1",
            "192.168.1.20",
        ] {
            assert!(is_private_lan_v4(ok.parse().unwrap()), "{ok}");
        }
        for no in [
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "100.100.100.100",
            "172.15.255.255",
            "172.32.0.1",
            "8.8.8.8",
            "1.1.1.1",
            "0.0.0.0",
            "224.0.0.251",
        ] {
            assert!(!is_private_lan_v4(no.parse().unwrap()), "{no}");
        }

        for ok in [
            "fc00::1",
            "fc12::abcd",
            "fd00::1",
            "fd7a:115c:a1e0::1",
            "fdff:ffff::1",
        ] {
            assert!(is_private_lan_v6(ok.parse().unwrap()), "{ok}");
        }
        for no in [
            "::1",
            "::",
            "fe80::1",
            "2001:db8::1",
            "fbff::1",
            "ff02::1",
            "::ffff:192.168.1.2",
        ] {
            assert!(!is_private_lan_v6(no.parse().unwrap()), "{no}");
        }
    }

    #[test]
    fn skipped_ifaces_filter_virtual_and_vpn() {
        for skip in [
            "lo",
            "docker0",
            "br-deadbeef1234",
            "virbr0",
            "veth9a8b7c",
            "podman0",
            "cni-podman0",
            "flannel.1",
            "cali1234",
            "kube-ipvs0",
            "lxcbr0",
            "lxdbr0",
            "incusbr0",
            "mpqemubr0",
            "vboxnet0",
            "vmnet8",
            "tailscale0",
            "wg0",
            "tun0",
            "tap0",
            "zt1234",
            "dummy0",
        ] {
            assert!(is_skipped_iface(skip, None), "{skip}");
        }
        for keep in ["eth0", "ens3", "enp3s0", "wlan0", "wlp2s0", "eno1"] {
            assert!(!is_skipped_iface(keep, None), "{keep}");
        }
    }

    #[test]
    fn fixture_homelab_docker_veth_tailscale_and_ula() {
        let fixture = IpFixture {
            route_get_v4: "1.1.1.1 via 192.168.1.1 dev eth0 src 192.168.1.20 uid 0\n".into(),
            addr_v4: "\
1: lo    inet 127.0.0.1/8 scope host lo\\
2: eth0    inet 192.168.1.20/24 brd 192.168.1.255 scope global dynamic eth0\\
3: docker0    inet 172.17.0.1/16 scope global docker0\\
4: veth9a8b7c@if5    inet 172.18.0.1/16 scope global veth9a8b7c\\
5: tailscale0    inet 100.64.12.34/32 scope global tailscale0\\
"
            .into(),
            addr_v6: "\
2: eth0    inet6 2001:db8::20/64 scope global dynamic \\
2: eth0    inet6 fe80::20/64 scope link \\
2: eth0    inet6 fd00:1234::20/64 scope global dynamic mngtmpaddr noprefixroute \\
2: eth0    inet6 fd00:1234::temp/64 scope global temporary dynamic \\
5: tailscale0    inet6 fd7a:115c:a1e0::1/128 scope global \\
"
            .into(),
            ..Default::default()
        };
        let out = detect_from_fixture(&fixture, 8443, &empty_exclude(), None);
        assert_eq!(
            out,
            DetectOutcome::Detected {
                iface: "eth0".into(),
                addrs: vec![
                    "192.168.1.20:8443".parse().unwrap(),
                    "[fd00:1234::20]:8443".parse().unwrap(),
                ],
            }
        );
    }

    #[test]
    fn fixture_vpn_default_route_falls_back_to_lan_nic() {
        let fixture = IpFixture {
            route_get_v4: "1.1.1.1 dev wg0 src 10.66.0.2 uid 0\n".into(),
            route_default_v4: "default dev wg0\n".into(),
            addr_v4: "\
2: eth0    inet 192.168.1.20/24 scope global eth0\\
3: docker0    inet 172.17.0.1/16 scope global docker0\\
4: virbr0    inet 192.168.122.1/24 scope global virbr0\\
5: wg0    inet 10.66.0.2/32 scope global wg0\\
6: veth0123    inet 172.20.0.1/16 scope global veth0123\\
"
            .into(),
            ..Default::default()
        };
        let out = detect_from_fixture(&fixture, 8443, &empty_exclude(), None);
        assert_eq!(
            out,
            DetectOutcome::Detected {
                iface: "eth0".into(),
                addrs: vec!["192.168.1.20:8443".parse().unwrap()],
            }
        );
    }

    #[test]
    fn fixture_link_local_only_and_public_vps_yield_none() {
        let link_local_only = IpFixture {
            route_get_v4: "1.1.1.1 via 169.254.0.1 dev eth0 src 169.254.10.20 uid 0\n".into(),
            addr_v4: "2: eth0    inet 169.254.10.20/16 scope link eth0\\\n".into(),
            addr_v6: "2: eth0    inet6 fe80::1234/64 scope link \\\n".into(),
            ..Default::default()
        };
        assert_eq!(
            detect_from_fixture(&link_local_only, 8443, &empty_exclude(), None),
            DetectOutcome::None
        );

        let public_vps = IpFixture {
            route_get_v4: "1.1.1.1 via 203.0.113.1 dev eth0 src 203.0.113.5 uid 0\n".into(),
            addr_v4: "\
2: eth0    inet 203.0.113.5/24 scope global eth0\\
3: tailscale0    inet 100.64.12.34/32 scope global tailscale0\\
4: docker0    inet 172.17.0.1/16 scope global docker0\\
"
            .into(),
            addr_v6: "\
2: eth0    inet6 2001:db8::5/64 scope global \\
3: tailscale0    inet6 fd7a:115c:a1e0::1/128 scope global \\
"
            .into(),
            ..Default::default()
        };
        assert_eq!(
            detect_from_fixture(&public_vps, 8443, &empty_exclude(), None),
            DetectOutcome::None
        );
    }

    #[test]
    fn fixture_multi_nic_with_and_without_default_route() {
        // Multi-NIC with a default route on eth0 picks eth0 unambiguously.
        let with_default = IpFixture {
            route_get_v4: "1.1.1.1 via 192.168.1.1 dev eth0 src 192.168.1.20 uid 0\n".into(),
            addr_v4: "\
2: eth0    inet 192.168.1.20/24 scope global eth0\\
3: eth1    inet 10.0.0.5/24 scope global eth1\\
"
            .into(),
            ..Default::default()
        };
        assert_eq!(
            detect_from_fixture(&with_default, 8443, &empty_exclude(), None),
            DetectOutcome::Detected {
                iface: "eth0".into(),
                addrs: vec!["192.168.1.20:8443".parse().unwrap()],
            }
        );

        // Multi-NIC airgapped (no default route) refuses to guess.
        let airgapped = IpFixture {
            addr_v4: "\
2: eth0    inet 192.168.1.20/24 scope global eth0\\
3: eth1    inet 10.0.0.5/24 scope global eth1\\
4: docker0    inet 172.17.0.1/16 scope global docker0\\
"
            .into(),
            ..Default::default()
        };
        assert_eq!(
            detect_from_fixture(&airgapped, 8443, &empty_exclude(), None),
            DetectOutcome::Ambiguous {
                candidates: vec!["192.168.1.20:8443 (eth0)".into(), "10.0.0.5:8443 (eth1)".into(),],
            }
        );

        // Multiple IPv4s on default-route NIC: route src breaks the tie.
        let multi_ip_with_src = IpFixture {
            route_get_v4: "1.1.1.1 via 192.168.1.1 dev eth0 src 192.168.1.20 uid 0\n".into(),
            addr_v4: "\
2: eth0    inet 192.168.1.20/24 scope global eth0\\
2: eth0    inet 192.168.1.21/24 scope global secondary eth0\\
"
            .into(),
            ..Default::default()
        };
        assert_eq!(
            detect_from_fixture(&multi_ip_with_src, 8443, &empty_exclude(), None),
            DetectOutcome::Detected {
                iface: "eth0".into(),
                addrs: vec!["192.168.1.20:8443".parse().unwrap()],
            }
        );
    }

    #[test]
    fn listen_env_roundtrip_and_restart_decision() {
        let a1: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let a2: SocketAddr = "192.168.1.20:8443".parse().unwrap();
        let a3: SocketAddr = "192.168.1.55:8443".parse().unwrap();
        let ts: SocketAddr = "[fd7a:115c:a1e0::1]:8443".parse().unwrap();

        let text = format_listen_env(&[a1, a2, ts], 8443, Some("eth0"), &[ts]);
        let parsed = parse_listen_env(&text);
        assert_eq!(parsed.listen, vec![a1, a2, ts]);
        assert_eq!(parsed.port, Some(8443));
        assert_eq!(parsed.iface.as_deref(), Some("eth0"));
        assert_eq!(parsed.extra, vec![ts]);

        // Equal sets (even in different order): never restart.
        let same = DetectOutcome::Detected {
            iface: "eth0".into(),
            addrs: vec![a2],
        };
        assert_eq!(should_restart_for_change(&[ts, a2, a1], &same, 8443, &[ts]), None);

        // Detection finds nothing or is ambiguous: never restart in a loop.
        assert_eq!(
            should_restart_for_change(&[a1, a2], &DetectOutcome::None, 8443, &[]),
            None
        );
        assert_eq!(
            should_restart_for_change(
                &[a1, a2],
                &DetectOutcome::Ambiguous {
                    candidates: vec!["192.168.1.20:8443 (eth0)".into()]
                },
                8443,
                &[]
            ),
            None
        );

        // DHCP changed 192.168.1.20 -> 192.168.1.55: restart!
        let moved = DetectOutcome::Detected {
            iface: "eth0".into(),
            addrs: vec![a3],
        };
        assert_eq!(
            should_restart_for_change(&[a1, a2], &moved, 8443, &[]),
            Some(vec![a1, a3])
        );

        // Booted before DHCP (bound loopback only), now got 192.168.1.55: restart!
        assert_eq!(
            should_restart_for_change(&[a1], &moved, 8443, &[]),
            Some(vec![a1, a3])
        );
    }

    #[test]
    fn symlinked_non_regular_and_oversized_listen_env_are_refused() {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("kerosene-detect-listen-io-{hex}"));
        fs::create_dir_all(&dir).unwrap();

        // 1. write_listen_env writes a regular 0644 file that round-trips cleanly.
        let env_path = dir.join("listen.env");
        let a1: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let a2: SocketAddr = "192.168.1.20:8443".parse().unwrap();
        let content = format_listen_env(&[a1, a2], 8443, Some("eth0"), &[]);
        write_listen_env(&env_path, &content).unwrap();
        let mode = fs::symlink_metadata(&env_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        let loaded = read_listen_env_strict(&env_path).unwrap();
        assert_eq!(loaded.listen, vec![a1, a2]);

        // 2. Symlinked listen.env MUST be refused via O_NOFOLLOW.
        let link_path = dir.join("symlink.env");
        std::os::unix::fs::symlink(&env_path, &link_path).unwrap();
        let err = read_listen_env_strict(&link_path).unwrap_err();
        assert!(err.contains("symlink"), "unexpected error: {err}");
        assert!(read_listen_env(&link_path).is_none());

        // 3. Non-regular file (directory) MUST be refused.
        let sub_dir = dir.join("dir.env");
        fs::create_dir(&sub_dir).unwrap();
        let dir_err = read_listen_env_strict(&sub_dir).unwrap_err();
        assert!(dir_err.contains("regular file"), "unexpected error: {dir_err}");

        // 4. Oversized (> 4 KiB) listen.env MUST be refused without echoing contents.
        let big_path = dir.join("big.env");
        let secret_marker = "DO_NOT_ECHO_MARKER";
        let big = format!(
            "KEROSENE_LISTEN=127.0.0.1:8443\n#{secret_marker}{}\n",
            "x".repeat(5000)
        );
        fs::write(&big_path, big).unwrap();
        let big_err = read_listen_env_strict(&big_path).unwrap_err();
        assert!(big_err.contains("4 KiB"), "unexpected error: {big_err}");
        assert!(!big_err.contains(secret_marker));

        // 5. Invalid UTF-8 MUST be refused without echoing contents.
        let bad_utf8 = dir.join("bad-utf8.env");
        fs::write(&bad_utf8, [0xffu8, 0xfe, 0xfd]).unwrap();
        let utf8_err = read_listen_env_strict(&bad_utf8).unwrap_err();
        assert!(utf8_err.contains("UTF-8"), "unexpected error: {utf8_err}");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ambiguous_detection_keeps_live_previous_lan_or_falls_back_to_loopback() {
        let fixture = IpFixture {
            addr_v4: "\
2: eth0    inet 192.168.1.20/24 scope global eth0\\
3: eth1    inet 10.0.0.5/24 scope global eth1\\
4: docker0    inet 172.17.0.1/16 scope global docker0\\
"
            .into(),
            ..Default::default()
        };
        let outcome = detect_from_fixture(&fixture, 8443, &empty_exclude(), None);
        assert!(matches!(outcome, DetectOutcome::Ambiguous { .. }));

        let loopb: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let prev_live: SocketAddr = "192.168.1.20:8443".parse().unwrap();
        let prev_gone: SocketAddr = "192.168.1.99:8443".parse().unwrap();
        let prev_docker: SocketAddr = "172.17.0.1:8443".parse().unwrap();

        // Previously bound LAN address still present on eth0 -> keep it (and drop gone / virtual ones).
        let kept = retain_live_previous_lan(
            &[loopb, prev_live, prev_gone, prev_docker],
            &fixture,
            8443,
            &[],
            None,
        );
        assert_eq!(kept, vec![prev_live]);
        assert_eq!(build_listen_addrs(8443, &kept, &[]), vec![loopb, prev_live]);

        // None of the previously bound LAN addresses remain -> fall back to 127.0.0.1 only.
        let none_kept = retain_live_previous_lan(&[loopb, prev_gone], &fixture, 8443, &[], None);
        assert!(none_kept.is_empty());
        assert_eq!(build_listen_addrs(8443, &none_kept, &[]), vec![loopb]);

        // Timer still never restarts on Ambiguous.
        assert_eq!(
            should_restart_for_change(&[loopb, prev_live], &outcome, 8443, &[]),
            None
        );
    }
}
