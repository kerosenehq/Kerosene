//! Adding a device: the CA certificate for download, and a QR code that
//! carries this server's setup link with the CA fingerprint.
//!
//! The setup page (`/setup`, part of the web app, reachable while locked)
//! downloads `/ca.crt`, hashes it in the browser and compares the result
//! with the fingerprint in the link's `#fp=` fragment. The fingerprint
//! reaches the phone through its camera, from a screen that already trusts
//! the server, so a machine in the middle cannot make the two match.

use std::net::{IpAddr, SocketAddr};

use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::{self, HeaderValue};
use axum::http::{Response, StatusCode};
use qrcode::QrCode;
use qrcode::render::{svg, unicode};
use serde_json::{Value, json};

use crate::api::{ApiError, ApiResult, Authed};
use crate::state::AppState;
use crate::tls;

/// Maximum number of `&fb=` IP fallback entries embedded in a setup QR code so
/// the code stays easy to scan at terminal size.
pub const MAX_FALLBACK_ADDRS: usize = 2;

/// One primary setup entry (either `<hostname>.local:port` with IP fallbacks,
/// or a bare LAN IP when no `.local` name is in the certificate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupLink {
    /// Host and port, e.g. `nas.local:8443` or `192.168.1.20:8443`.
    pub address: String,
    /// Full setup URL including `#fp=...` and up to two `&fb=...` fallbacks.
    pub url: String,
    /// LAN IP fallback addresses for the same port (empty when `address` is already an IP).
    pub fallbacks: Vec<SocketAddr>,
}

fn clean_fp(fingerprint: &str) -> String {
    fingerprint
        .chars()
        .filter(|c| *c != ':')
        .collect::<String>()
        .to_ascii_lowercase()
}

/// True when `addr` is a private LAN IPv4 (RFC 1918) or IPv6 ULA (`fc00::/7`).
/// Rejects loopback, unspecified, link-local, multicast and public addresses.
pub fn is_valid_fallback_addr(addr: &SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    match addr.ip() {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// The setup link for one listening address: the fingerprint goes in the
/// fragment, which browsers never send to the server.
pub fn setup_url(addr: &SocketAddr, fingerprint: &str) -> String {
    let fp = clean_fp(fingerprint);
    format!("https://{addr}/setup#fp={fp}")
}

/// The setup link for a host:port with optional private-IP fallback addresses
/// appended as `&fb=<ip>:<port>` (at most [`MAX_FALLBACK_ADDRS`]).
pub fn setup_url_with_fallbacks(host_port: &str, fingerprint: &str, fallbacks: &[SocketAddr]) -> String {
    let fp = clean_fp(fingerprint);
    let mut url = format!("https://{host_port}/setup#fp={fp}");
    for fb in fallbacks
        .iter()
        .filter(|a| is_valid_fallback_addr(a))
        .take(MAX_FALLBACK_ADDRS)
    {
        url.push_str(&format!("&fb={fb}"));
    }
    url
}

/// Addresses other devices can reach (not loopback).
pub fn lan_addresses(listen: &[SocketAddr]) -> Vec<SocketAddr> {
    listen.iter().filter(|a| !a.ip().is_loopback()).copied().collect()
}

/// Builds the ordered setup links to display to users.
///
/// When `local_name` (from `tls/names.txt`) is present and there is at least
/// one non-loopback listen address, leads with `https://<local_name>:<port>`
/// carrying up to two IP fallbacks in `#...&fb=...` (IPv4 preferred first) and
/// lists all LAN IP addresses on that port in `fallbacks`. Otherwise emits one
/// link per LAN IP address, matching 1.2.x.
pub fn primary_setup_links(
    listen: &[SocketAddr],
    local_name: Option<&str>,
    fingerprint: &str,
) -> Vec<SetupLink> {
    let lan = lan_addresses(listen);
    if lan.is_empty() {
        return Vec::new();
    }
    if let Some(host) = local_name.map(str::trim).filter(|s| !s.is_empty()) {
        let mut ports: Vec<u16> = Vec::new();
        for addr in &lan {
            if !ports.contains(&addr.port()) {
                ports.push(addr.port());
            }
        }
        return ports
            .into_iter()
            .map(|port| {
                // Order IPv4 before IPv6 so the LAN IPv4 is the first fallback.
                let mut fallbacks: Vec<SocketAddr> =
                    lan.iter().copied().filter(|a| a.port() == port).collect();
                fallbacks.sort_by_key(|a| a.is_ipv6());
                let address = format!("{host}:{port}");
                let url = setup_url_with_fallbacks(&address, fingerprint, &fallbacks);
                SetupLink {
                    address,
                    url,
                    fallbacks,
                }
            })
            .collect();
    }
    lan.into_iter()
        .map(|addr| SetupLink {
            address: addr.to_string(),
            url: setup_url(&addr, fingerprint),
            fallbacks: Vec::new(),
        })
        .collect()
}

/// The QR code as text for a terminal (two rows per character).
pub fn terminal_qr(text: &str) -> Option<String> {
    let code = QrCode::new(text.as_bytes()).ok()?;
    Some(
        code.render::<unicode::Dense1x2>()
            .dark_color(unicode::Dense1x2::Light)
            .light_color(unicode::Dense1x2::Dark)
            .quiet_zone(true)
            .build(),
    )
}

fn svg_qr(text: &str) -> Option<String> {
    let code = QrCode::new(text.as_bytes()).ok()?;
    Some(
        code.render::<svg::Color>()
            .min_dimensions(240, 240)
            .quiet_zone(true)
            .build(),
    )
}

/// `GET /ca.crt`: the CA certificate (public; it holds no secret). Served
/// as a CA certificate so phones offer to install it.
pub async fn ca_cert(State(state): State<AppState>) -> Response<Body> {
    let path = tls::TlsPaths::new(&state.config().data_dir).ca_cert;
    match tokio::task::spawn_blocking(move || std::fs::read(path))
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e)))
    {
        Ok(pem) => {
            let mut resp = Response::new(Body::from(pem));
            let h = resp.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-x509-ca-cert"),
            );
            h.insert(
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment; filename=\"kerosene-ca.crt\""),
            );
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            resp
        }
        Err(_) => {
            let mut resp = Response::new(Body::from("no CA certificate"));
            *resp.status_mut() = StatusCode::NOT_FOUND;
            resp
        }
    }
}

/// `GET /api/devices`: the fingerprint and, for each LAN listen port, the
/// primary setup link (`<hostname>.local` when in the certificate, with IP
/// fallbacks) and its QR code (SVG).
pub async fn setup(State(state): State<AppState>, Authed(_u): Authed) -> ApiResult<Json<Value>> {
    let data_dir = state.config().data_dir.clone();
    let (fingerprint, local_name) = tokio::task::spawn_blocking(move || {
        let fp = tls::ca_fingerprint(&data_dir)?;
        let local = tls::cert_local_name(&data_dir);
        Ok::<_, tls::TlsError>((fp, local))
    })
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))?
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "no CA certificate"))?;
    let links: Vec<Value> = primary_setup_links(&state.config().listen, local_name.as_deref(), &fingerprint)
        .into_iter()
        .map(|link| {
            let fallbacks: Vec<Value> = link
                .fallbacks
                .iter()
                .map(|fb| {
                    json!({
                        "address": fb.to_string(),
                        "url": setup_url(fb, &fingerprint),
                    })
                })
                .collect();
            let qr = svg_qr(&link.url);
            json!({
                "address": link.address,
                "url": link.url,
                "qr": qr,
                "fallbacks": fallbacks,
            })
        })
        .collect();
    Ok(Json(json!({ "fingerprint": fingerprint, "links": links })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_and_codes() {
        let addr: SocketAddr = "192.168.1.20:8443".parse().unwrap();
        let url = setup_url(&addr, "AB:CD:0F");
        assert_eq!(url, "https://192.168.1.20:8443/setup#fp=abcd0f");
        let v6: SocketAddr = "[fd00::1]:8443".parse().unwrap();
        assert_eq!(setup_url(&v6, "AA"), "https://[fd00::1]:8443/setup#fp=aa");
        let listen = ["127.0.0.1:8443".parse().unwrap(), addr];
        assert_eq!(lan_addresses(&listen), vec![addr]);
        assert!(svg_qr(&url).unwrap().starts_with("<?xml"));
        assert!(terminal_qr(&url).unwrap().lines().count() > 10);
    }

    #[test]
    fn primary_links_lead_with_local_and_cap_fallbacks_at_two() {
        let loopb: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let v4: SocketAddr = "192.168.1.20:8443".parse().unwrap();
        let v6: SocketAddr = "[fd00::20]:8443".parse().unwrap();
        let v6_ts: SocketAddr = "[fd7a:115c:a1e0::1]:8443".parse().unwrap();

        let links = primary_setup_links(&[loopb, v6, v4, v6_ts], Some("nas.local"), "AA:BB");
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].address, "nas.local:8443");
        // IPv4 ordered first; at most 2 fb entries in the QR URL.
        assert_eq!(
            links[0].url,
            "https://nas.local:8443/setup#fp=aabb&fb=192.168.1.20:8443&fb=[fd00::20]:8443"
        );
        assert_eq!(links[0].fallbacks, vec![v4, v6, v6_ts]);

        // Without a .local name, behaves like 1.2.x.
        let legacy = primary_setup_links(&[loopb, v4], None, "AA:BB");
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].address, "192.168.1.20:8443");
        assert_eq!(legacy[0].url, "https://192.168.1.20:8443/setup#fp=aabb");
        assert!(legacy[0].fallbacks.is_empty());
    }
}
