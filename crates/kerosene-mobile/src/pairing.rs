//! Pairing QR and first-contact rollback anchor parsing (FORMAT.md 11.4, 11.7, 13).

use crate::error::{MobileError, Result};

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
    /// Server base URL, e.g. `https://192.168.1.20:8443`.
    pub server_url: String,
    /// Expected SHA-256 fingerprint of `/ca.crt` (64 lowercase hex chars).
    pub ca_fingerprint: String,
    /// Optional first-contact rollback anchor (present in client-built QR codes).
    pub anchor: Option<AnchorInfo>,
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
