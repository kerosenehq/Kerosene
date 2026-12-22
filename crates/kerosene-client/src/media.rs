//! Which files are photos and videos.
//!
//! The server decodes nothing: thumbnails, previews and media
//! details are made by clients and sealed in records. This module only
//! decides what counts as a photo or video, which is also what the Photos
//! root accepts.

/// Photo or video.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaType {
    /// A still image.
    Photo = 1,
    /// A video.
    Video = 2,
}

/// Photo extensions, lowercase: common formats, then camera RAW (decoded
/// by LibRaw in the worker). With [`VIDEO_EXTENSIONS`], the one list of
/// what counts as a photo or video; the API hands it to the web app.
pub const PHOTO_EXTENSIONS: &[&str] = &[
    "jpg", "jpeg", "jfif", "png", "gif", "webp", "heic", "heif", "avif", "tif", "tiff", // common
    "dng", "cr2", "cr3", "crw", "nef", "nrw", "arw", "srf", "sr2", "raf", "orf", "rw2", "rwl", "pef", "srw",
    "x3f", "3fr", "fff", "iiq", "erf", "mef", "mos", "mrw", "kdc", "dcr",
];

/// Video extensions, lowercase.
pub const VIDEO_EXTENSIONS: &[&str] = &["mp4", "mov", "m4v", "webm", "mkv", "3gp"];

/// Which files are photos or videos, by extension. This decides both what
/// is processed and what the Photos root accepts.
pub fn media_type(name: &str) -> Option<MediaType> {
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    if PHOTO_EXTENSIONS.contains(&ext.as_str()) {
        Some(MediaType::Photo)
    } else if VIDEO_EXTENSIONS.contains(&ext.as_str()) {
        Some(MediaType::Video)
    } else {
        None
    }
}

/// A derivative's role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Derivative {
    /// 320 px grid thumbnail.
    Thumb = 1,
    /// 1920 px viewer preview.
    Preview = 2,
}

/// What a client learned about a photo or video, for its record. `None`
/// leaves a field as it was.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MediaInfo {
    /// Photo or video.
    pub kind: Option<kerosene_crypto::MediaKind>,
    /// Capture time, Unix milliseconds (camera wall clock read as UTC).
    pub taken: Option<i64>,
    /// Capture time worked out from a UTC one with this client's time zone
    /// (videos store UTC), Unix milliseconds like `taken`. A guess at where
    /// the camera was, so it never replaces a time the record already has.
    pub taken_fallback: Option<i64>,
    /// Width in pixels, as displayed.
    pub width: Option<u64>,
    /// Height in pixels, as displayed.
    pub height: Option<u64>,
    /// Duration in milliseconds.
    pub duration: Option<u64>,
    /// Camera make and model.
    pub camera: Option<String>,
    /// Latitude and longitude in units of 10^-7 degree.
    pub position: Option<(i64, i64)>,
    /// ThumbHash placeholder.
    pub thumbhash: Option<Vec<u8>>,
}

/// A thumbnail or preview blob a client just sealed (padded) and uploaded.
#[derive(Debug, Clone)]
pub struct NewDerivative {
    /// [`Derivative::Thumb`] or [`Derivative::Preview`].
    pub kind: Derivative,
    /// The blob ID.
    pub blob: kerosene_crypto::BlobId,
    /// Its file key, wrapped under `K_wrap`.
    pub key: kerosene_crypto::WrappedFileKey,
    /// Exact plaintext size.
    pub size: u64,
}

/// One client's work on a file waiting for media: fields, derivatives and
/// whether it is finished (`done` clears `needs_media`). A client that
/// could read the metadata but not decode the pixels (HEIC in Chrome)
/// sends `done: false`, leaving the file for a client that can.
#[derive(Debug, Clone, Default)]
pub struct MediaUpdate {
    /// Record fields.
    pub info: MediaInfo,
    /// New derivatives; each replaces any of the same kind.
    pub derivatives: Vec<NewDerivative>,
    /// The file needs nothing more.
    pub done: bool,
}
