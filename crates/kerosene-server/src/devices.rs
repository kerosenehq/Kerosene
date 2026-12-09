//! Adding a device: the CA certificate for download, and a QR code that
//! carries this server's setup link with the CA fingerprint.
//!
//! The setup page (`/setup`, part of the web app, reachable while locked)
//! downloads `/ca.crt`, hashes it in the browser and compares the result
//! with the fingerprint in the link's `#fp=` fragment. The fingerprint
//! reaches the phone through its camera, from a screen that already trusts
//! the server, so a machine in the middle cannot make the two match.

use std::net::SocketAddr;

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

/// The setup link for one listening address: the fingerprint goes in the
/// fragment, which browsers never send to the server.
pub fn setup_url(addr: &SocketAddr, fingerprint: &str) -> String {
    let fp: String = fingerprint
        .chars()
        .filter(|c| *c != ':')
        .collect::<String>()
        .to_ascii_lowercase();
    format!("https://{addr}/setup#fp={fp}")
}

/// Addresses other devices can reach (not loopback).
pub fn lan_addresses(listen: &[SocketAddr]) -> Vec<SocketAddr> {
    listen.iter().filter(|a| !a.ip().is_loopback()).copied().collect()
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

/// `GET /api/devices`: the fingerprint and, for each LAN address, the setup
/// link and its QR code (SVG).
pub async fn setup(State(state): State<AppState>, Authed(_u): Authed) -> ApiResult<Json<Value>> {
    let data_dir = state.config().data_dir.clone();
    let fingerprint = tokio::task::spawn_blocking(move || tls::ca_fingerprint(&data_dir))
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))?
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "no CA certificate"))?;
    let links: Vec<Value> = lan_addresses(&state.config().listen)
        .iter()
        .map(|a| {
            let url = setup_url(a, &fingerprint);
            json!({ "address": a.to_string(), "url": url, "qr": svg_qr(&url) })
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
}
