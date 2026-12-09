//! Kerosene's media worker.
//!
//! Untrusted photos and videos are decoded in a separate process that can
//! read its stdin, write its stdout, and do nothing else: no files, no
//! network, no new processes (see [`sandbox`]). A decoder bug that crashes or
//! hangs the worker costs one thumbnail; the server kills and restarts it.
//!
//! Plaintext reaches the worker only through a pipe (kernel memory), and
//! comes back the same way as thumbnails, which the server encrypts.

pub mod client;
#[cfg(feature = "heif")]
pub mod heif;
pub mod process;
pub mod protocol;
#[cfg(feature = "raw")]
pub mod raw;
#[cfg(target_os = "linux")]
pub mod sandbox;
#[cfg(feature = "video")]
pub mod video;
pub mod worker;

pub use client::{MediaWorker, WorkError, WorkerCommand};
pub use process::{ImageInfo, Output, ProcessError, process_image};
