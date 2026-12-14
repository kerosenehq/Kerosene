//! Pairing QR and first-contact rollback anchor parsing (FORMAT.md 11.4, 11.7, 13).

use std::net::{IpAddr, SocketAddr};

use crate::error::{MobileError, Result};

/// Maximum number of `&fb=` IP fallback addresses accepted from a QR code or
/// passed to `pair_server`.
pub(crate) const MAX_FALLBACK_URLS: usize = 2;

/// First-contact rollback anchor carried by the trusted desktop's QR code
/// (`#fp=...&v=...&c=...&d=...&m=...&t=...`) or `kero-anchor:v1:...`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AnchorInfo {
    /// Vault ID (32 lowercase hex chars).
    pub vault_id: String,
    /// Minimum state counter (>= 1).
    pub counter: u64,
    /// Expected 32-byte XOR state digest at `counter` (64 lowercase hex chars).
    pub digest: String,
    /// Minimum device roster version (0 if none yet).
    pub roster_version: u64,
    /// Minimum Argon2id memory cost in KiB (>= 262144).
    pub m_cost_kib: u32,
    /// Minimum Argon2id time cost (>= 1).
    pub t_cost: u32,
}

/// Information extracted from a Kerosene `Add a device` QR code or setup URL.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PairingInfo {
    /// Server base URL, e.g. `https://nas.local:8443` or `https://192.168.1.20:8443`.
    pub server_url: String,
    /// Optional validated private-IP fallback base URLs (`https://<ip>:<port>`),
    /// at most 2, parsed from `#...&fb=<ip>:<port>`.
    pub fallback_urls: Vec<String>,
    /// Expected SHA-256 fingerprint of `/ca.crt` (64 lowercase hex chars).
    pub ca_fingerprint: String,
    /// Optional first-contact rollback anchor (present in client-built QR codes).
    pub anchor: Option<AnchorInfo>,
}

/// Validates a literal `IP:port` fallback address (IPv4 RFC 1918 private or
/// IPv6 ULA `fc00::/7` only; non-zero port; no hostnames, paths, userinfo,
/// query, loopback, unspecified, link-local, multicast or public addresses).
pub(crate) fn validate_fallback_addr(raw: &str) -> Option<SocketAddr> {
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        return None;
    }
    let addr: SocketAddr = raw.parse().ok()?;
    if addr.port() == 0 {
        return None;
    }
    let allowed = match addr.ip() {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    };
    allowed.then_some(addr)
}

/// Re-validates a fallback URL (`https://<ip>:<port>`) passed into `pair_server`.
/// Returns its normalized `https://<ip>:<port>` string or `None` if invalid.
pub(crate) fn validate_fallback_url(raw: &str) -> Option<String> {
    let host_port = raw.strip_prefix("https://")?;
    let addr = validate_fallback_addr(host_port)?;
    Some(format!("https://{addr}"))
}

/// Parses a scanned QR string (`https://host:port/setup#fp=...`) into a
/// [`PairingInfo`].
pub fn parse_pairing_qr(raw: &str) -> Result<PairingInfo> {
    let s = raw.trim();
    let (before_hash, frag) = s.split_once('#').ok_or_else(|| MobileError::InvalidInput {
        detail: "QR link is missing the #fp= fingerprint fragment".into(),
    })?;
    let base = before_hash
        .strip_suffix("/setup")
        .unwrap_or(before_hash)
        .trim_end_matches('/');
    if !base.starts_with("https://") || base.len() <= "https://".len() {
        return Err(MobileError::InvalidInput {
            detail: "server URL must start with https://".into(),
        });
    }
    let mut fp: Option<String> = None;
    let mut fallback_urls: Vec<String> = Vec::new();
    let mut v: Option<String> = None;
    let mut c: Option<u64> = None;
    let mut d: Option<String> = None;
    let mut rv: u64 = 0;
    let mut m: Option<u32> = None;
    let mut t: Option<u32> = None;
    for part in frag.split('&') {
        let Some((k, val)) = part.split_once('=') else {
            continue;
        };
        match k {
            "fp" => {
                let clean: String = val
                    .chars()
                    .filter(|ch| ch.is_ascii_hexdigit())
                    .map(|ch| ch.to_ascii_lowercase())
                    .collect();
                if clean.len() == 64 {
                    fp = Some(clean);
                }
            }
            "fb" => {
                if fallback_urls.len() < MAX_FALLBACK_URLS
                    && let Some(addr) = validate_fallback_addr(val)
                {
                    let url = format!("https://{addr}");
                    if url != base && !fallback_urls.contains(&url) {
                        fallback_urls.push(url);
                    }
                }
            }
            "v" => {
                let low = val.to_ascii_lowercase();
                if is_hex_len(&low, 32) {
                    v = Some(low);
                }
            }
            "c" => c = val.parse::<u64>().ok().filter(|&x| x >= 1),
            "d" => {
                let low = val.to_ascii_lowercase();
                if is_hex_len(&low, 64) {
                    d = Some(low);
                }
            }
            "rv" => {
                rv = val.parse::<u64>().map_err(|_| MobileError::InvalidInput {
                    detail: "invalid roster_version in QR".into(),
                })?;
            }
            "m" => m = val.parse::<u32>().ok().filter(|&x| x >= 262_144),
            "t" => t = val.parse::<u32>().ok().filter(|&x| x >= 1),
            _ => {}
        }
    }
    let ca_fingerprint = fp.ok_or_else(|| MobileError::InvalidInput {
        detail: "missing or malformed 64-hex CA fingerprint (#fp=)".into(),
    })?;
    let anchor = match (v, c, d, m, t) {
        (Some(vault_id), Some(counter), Some(digest), Some(m_cost_kib), Some(t_cost)) => Some(AnchorInfo {
            vault_id,
            counter,
            digest,
            roster_version: rv,
            m_cost_kib,
            t_cost,
        }),
        _ => None,
    };
    Ok(PairingInfo {
        server_url: base.to_owned(),
        fallback_urls,
        ca_fingerprint,
        anchor,
    })
}

pub(crate) fn is_hex_len(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn parse_hex16(s: &str) -> Option<[u8; 16]> {
    if !is_hex_len(s, 32) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

pub(crate) fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    if !is_hex_len(s, 64) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_fp() -> String {
        "ab".repeat(32)
    }

    #[test]
    fn parses_legacy_1_2_qr_without_fb() {
        let fp = sample_fp();
        let qr = format!("https://192.168.1.20:8443/setup#fp={fp}");
        let info = parse_pairing_qr(&qr).unwrap();
        assert_eq!(info.server_url, "https://192.168.1.20:8443");
        assert!(info.fallback_urls.is_empty());
        assert_eq!(info.ca_fingerprint, fp);
        assert!(info.anchor.is_none());
    }

    #[test]
    fn parses_one_two_and_caps_third_fb_and_ipv6_brackets() {
        let fp = sample_fp();
        let one = parse_pairing_qr(&format!(
            "https://nas.local:8443/setup#fp={fp}&fb=192.168.1.20:8443"
        ))
        .unwrap();
        assert_eq!(one.server_url, "https://nas.local:8443");
        assert_eq!(one.fallback_urls, vec!["https://192.168.1.20:8443"]);

        let two = parse_pairing_qr(&format!(
            "https://nas.local:8443/setup#fp={fp}&fb=192.168.1.20:8443&fb=[fd00:1234::20]:8443"
        ))
        .unwrap();
        assert_eq!(
            two.fallback_urls,
            vec!["https://192.168.1.20:8443", "https://[fd00:1234::20]:8443"]
        );

        // Third valid entry is ignored.
        let three = parse_pairing_qr(&format!(
            "https://nas.local:8443/setup#fp={fp}&fb=192.168.1.20:8443&fb=10.0.0.5:8443&fb=172.16.0.9:8443"
        ))
        .unwrap();
        assert_eq!(
            three.fallback_urls,
            vec!["https://192.168.1.20:8443", "https://10.0.0.5:8443"]
        );
    }

    #[test]
    fn rejects_invalid_fb_entries_without_failing_qr_parse() {
        let fp = sample_fp();
        let qr = format!(
            "https://nas.local:8443/setup#fp={fp}\
             &fb=8.8.8.8:8443\
             &fb=1.1.1.1:8443\
             &fb=100.64.0.1:8443\
             &fb=other.local:8443\
             &fb=192.168.1.20:8443/setup\
             &fb=user@192.168.1.20:8443\
             &fb=192.168.1.20:8443?x=1\
             &fb=[fe80::1]:8443\
             &fb=169.254.1.1:8443\
             &fb=127.0.0.1:8443\
             &fb=[::1]:8443\
             &fb=0.0.0.0:8443\
             &fb=[::]:8443\
             &fb=224.0.0.251:8443\
             &fb=[ff02::1]:8443\
             &fb=[2001:db8::1]:8443\
             &fb=[::ffff:192.168.1.20]:8443\
             &fb=192.168.1.20:0\
             &fb=192.168.1.20:8443"
        );
        let info = parse_pairing_qr(&qr).unwrap();
        assert_eq!(info.fallback_urls, vec!["https://192.168.1.20:8443"]);

        // Re-validation helper also enforces https:// + literal private IP:port only.
        assert_eq!(
            validate_fallback_url("https://192.168.1.20:8443"),
            Some("https://192.168.1.20:8443".into())
        );
        assert_eq!(
            validate_fallback_url("https://[fd7a:115c:a1e0::1]:8443"),
            Some("https://[fd7a:115c:a1e0::1]:8443".into())
        );
        for bad in [
            "http://192.168.1.20:8443",
            "https://127.0.0.1:8443",
            "https://8.8.8.8:8443",
            "https://nas.local:8443",
            "https://192.168.1.20:8443/setup",
            "https://user@192.168.1.20:8443",
            "https://192.168.1.20:8443?a=b",
            "https://[fe80::1]:8443",
            "192.168.1.20:8443",
        ] {
            assert_eq!(validate_fallback_url(bad), None, "{bad}");
        }
    }
}
