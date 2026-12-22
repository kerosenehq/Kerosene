//! The media worker's view of this crate. Results cross as JSON or byte
//! arrays; nothing here sees a key.

use serde_json::{Value, json};
use wasm_bindgen::prelude::*;

/// EXIF from a file's first bytes (or all of it):
/// `{taken, camera, position: [lat, lon], orientation}`, absent fields null.
#[wasm_bindgen]
pub fn exif(bytes: &[u8]) -> String {
    let e = crate::exif::read(bytes);
    json!({
        "taken": e.taken,
        "camera": e.camera,
        "position": e.position.map(|(a, b)| [a, b]),
        "orientation": e.orientation,
    })
    .to_string()
}

/// The embedded JPEG of a camera RAW file:
/// `{start, len, width, height, orientation}`, or `null`.
#[wasm_bindgen]
pub fn raw_preview(bytes: &[u8]) -> String {
    match crate::raw::preview(bytes) {
        Some(p) => json!({
            "start": p.start,
            "len": p.len,
            "width": p.size.0,
            "height": p.size.1,
            "orientation": p.orientation,
        }),
        None => Value::Null,
    }
    .to_string()
}

/// A box header from up to 16 bytes: `{kind, size, head}` (size 0 runs to
/// the end of the file), or `null`.
#[wasm_bindgen]
pub fn mp4_box(head: &[u8]) -> String {
    match crate::mp4::box_header(head) {
        Some((kind, size, h)) => json!({
            "kind": String::from_utf8_lossy(&kind),
            "size": size,
            "head": h,
        }),
        None => Value::Null,
    }
    .to_string()
}

/// A whole `moov` box: `{taken, duration, width, height}`, `taken` in UTC.
#[wasm_bindgen]
pub fn mp4_moov(moov: &[u8]) -> String {
    let v = crate::mp4::parse_moov(moov);
    json!({ "taken": v.taken, "duration": v.duration, "width": v.width, "height": v.height }).to_string()
}

/// HEVC poster keyframe metadata from a `moov` box:
/// `{width, height, irot, offset, length, hvcc}` (`hvcc` as array of bytes),
/// or `null` if the video is not HEVC or has no addressable sync sample.
#[wasm_bindgen]
pub fn mp4_hevc_poster(moov: &[u8]) -> String {
    match crate::mp4::parse_hevc_poster(moov) {
        Some(p) => json!({
            "width": p.width,
            "height": p.height,
            "irot": p.irot,
            "offset": p.offset,
            "length": p.length,
            "hvcc": p.hvcc,
        })
        .to_string(),
        None => Value::Null.to_string(),
    }
}

/// Wraps a single HEVC sync sample (in HVCC length-prefixed NALU format) and
/// its `hvcC` payload into a minimal HEIC file that `libheif` + `libde265`
/// can decode to RGBA.
#[wasm_bindgen]
pub fn hevc_to_heic(width: u32, height: u32, irot: u8, hvcc: &[u8], sample: &[u8]) -> Option<Vec<u8>> {
    crate::mp4::wrap_hevc_as_heic(width, height, irot, hvcc, sample)
}

/// An upright, shrunk TIFF.
#[wasm_bindgen]
pub struct Pixels(crate::pixels::Rgba);

#[wasm_bindgen]
impl Pixels {
    /// Width of `data`.
    #[wasm_bindgen(getter)]
    pub fn width(&self) -> u32 {
        self.0.width
    }
    /// Height of `data`.
    #[wasm_bindgen(getter)]
    pub fn height(&self) -> u32 {
        self.0.height
    }
    /// Full-size width, as displayed.
    #[wasm_bindgen(getter)]
    pub fn full_width(&self) -> u32 {
        self.0.full_width
    }
    /// Full-size height, as displayed.
    #[wasm_bindgen(getter)]
    pub fn full_height(&self) -> u32 {
        self.0.full_height
    }
    /// RGBA bytes, copied out.
    pub fn data(&self) -> js_sys::Uint8ClampedArray {
        js_sys::Uint8ClampedArray::from(&self.0.data[..])
    }
}

/// Decodes a TIFF to upright RGBA, long side at most `max_long`.
#[wasm_bindgen]
pub fn decode_tiff(bytes: &[u8], max_long: u32) -> Result<Pixels, JsError> {
    crate::pixels::decode_tiff(bytes, max_long)
        .map(Pixels)
        .map_err(|e| JsError::new(&format!("{e:?}")))
}

/// ThumbHash of an RGBA image of at most 100 x 100.
#[wasm_bindgen]
pub fn thumbhash(width: u32, height: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    crate::pixels::thumbhash(width, height, rgba)
}
