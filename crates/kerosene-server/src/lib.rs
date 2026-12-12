//! The Kerosene HTTPS server, end to end encrypted: it holds `K_server`
//! and ciphertext, never a key that reads names or contents (FORMAT.md 11).
//! The two-step unlock, sealed records and atomic writes, raw ciphertext
//! uploads and Range downloads, change events, and the embedded web UI.
//!
//! - TLS 1.3 only, X25519MLKEM768 preferred, local CA ([`tls`]).
//! - Binds where told (default 127.0.0.1); drops connections from
//!   non-private addresses before the TLS handshake ([`net`]).
//! - Host header allow-list, CSRF header, strict CSP, `no-store` on API
//!   responses. No outbound connections.

pub mod api;
pub mod b64;
pub mod devices;
pub mod net;
#[cfg(target_os = "linux")]
pub mod sandbox;
mod server;
pub mod setup;
#[cfg(target_os = "linux")]
mod sleep;
pub mod state;
pub mod tls;

pub use server::{PID_FILE, ServeOptions, router, run};
