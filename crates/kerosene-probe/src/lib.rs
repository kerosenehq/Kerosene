//! Media parsers for clients: what a browser needs beyond its own image
//! and video decoders to make thumbnails and media records (FORMAT.md 11.5).
//!
//! - [`exif`]: capture time, camera, position and orientation.
//! - [`raw`]: the JPEG preview every camera RAW file embeds.
//! - [`mp4`]: capture time, duration and size from MP4 and MOV boxes.
//! - [`pixels`]: TIFF decoding, resizing and ThumbHash.
//!
//! Every input is hostile. Nothing here does I/O, allocates beyond fixed
//! bounds or panics on bad bytes; each parser has a cargo-fuzz target
//! (`fuzz/`). In the browser this crate runs as WebAssembly in the media
//! worker, which holds no keys: a parser bug there can spoil a thumbnail,
//! not read the vault.

#![warn(missing_docs)]

pub mod exif;
pub mod mp4;
pub mod pixels;
pub mod raw;
pub mod time;

#[cfg(target_arch = "wasm32")]
mod wasm;

/// Largest input any parser here takes, in bytes.
pub const MAX_INPUT: usize = 512 * 1024 * 1024;
