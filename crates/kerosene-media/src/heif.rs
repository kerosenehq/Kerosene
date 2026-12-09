//! HEIF family (HEIC, AVIF, ...) through libheif, inside the worker.
//!
//! libheif finds its decoders as plugins in /usr/lib64/libheif and loads
//! them with dlopen: [`init`] must run before the sandbox, which forbids
//! opening files. What can be decoded depends on the installed plugins:
//! AV1 (AVIF, AV1-in-HEIF) through dav1d or aom; HEVC (most iPhone HEIC)
//! only with an HEVC plugin (libde265, or an FFmpeg with an HEVC decoder).

use std::sync::OnceLock;

use image::RgbaImage;
use libheif_rs::{ColorSpace, HeifContext, HeifErrorCode, HeifErrorSubCode, LibHeif, RgbChroma};

use crate::process::ProcessError;

static LIB: OnceLock<LibHeif> = OnceLock::new();

/// Loads libheif and its plugins. Call before entering the sandbox.
pub fn init() {
    LIB.get_or_init(LibHeif::new);
}

/// True if the bytes look like an ISO-BMFF image of the HEIF family.
pub fn is_heif(bytes: &[u8]) -> bool {
    bytes.len() >= 12
        && &bytes[4..8] == b"ftyp"
        && matches!(
            &bytes[8..12],
            b"heic"
                | b"heix"
                | b"hevc"
                | b"hevx"
                | b"heim"
                | b"heis"
                | b"mif1"
                | b"msf1"
                | b"avif"
                | b"avis"
                | b"mif2"
        )
}

/// Decodes the primary image, with libheif's transformations (rotation,
/// mirroring, cropping) applied. Returns RGBA and the EXIF TIFF block.
pub fn decode(bytes: &[u8], max_pixels: u64) -> Result<(RgbaImage, Option<Vec<u8>>, bool), ProcessError> {
    let lib = LIB.get_or_init(LibHeif::new);
    let malformed = |e: libheif_rs::HeifError| ProcessError::Malformed(format!("heif: {}", e.message));
    let mut ctx = HeifContext::read_from_bytes(bytes).map_err(malformed)?;
    ctx.set_max_decoding_threads(1);
    let handle = ctx.primary_image_handle().map_err(malformed)?;
    let (w, h) = (handle.width(), handle.height());
    if w == 0 || h == 0 || u64::from(w) * u64::from(h) > max_pixels {
        return Err(ProcessError::TooLarge);
    }
    let alpha = handle.has_alpha_channel();
    // EXIF in HEIF: a 4-byte offset to the TIFF header, then the block.
    let exif = handle
        .all_metadata()
        .into_iter()
        .find(|m| &m.item_type.0 == b"Exif")
        .and_then(|m| {
            let raw = m.raw_data;
            let skip = 4 + u32::from_be_bytes(raw.get(..4)?.try_into().ok()?) as usize;
            raw.get(skip..).map(<[u8]>::to_vec)
        });
    // No plugin for the codec (HEVC without libde265, say) is "unsupported",
    // so the job is not retried; anything else is a bad file.
    let image = lib
        .decode(&handle, ColorSpace::Rgb(RgbChroma::Rgba), None)
        .map_err(|e| {
            let no_decoder = matches!(
                e.code,
                HeifErrorCode::PluginLoadingError | HeifErrorCode::UnsupportedFeature
            ) || matches!(e.sub_code, HeifErrorSubCode::UnsupportedCodec);
            // libheif 1.18+ reports a missing decoder as PluginLoadingError
            // (sub-code "no matching decoder installed", which these 1.17
            // bindings read as Unknown): the code check above covers it.
            if no_decoder {
                ProcessError::Unsupported
            } else {
                malformed(e)
            }
        })?;
    let planes = image.planes();
    let plane = planes
        .interleaved
        .ok_or_else(|| ProcessError::Malformed("heif: no interleaved plane".into()))?;
    let (pw, ph) = (plane.width, plane.height);
    if u64::from(pw) * u64::from(ph) > max_pixels {
        return Err(ProcessError::TooLarge);
    }
    let row = pw as usize * 4;
    let mut out = Vec::with_capacity(row * ph as usize);
    for y in 0..ph as usize {
        let start = y * plane.stride;
        out.extend_from_slice(
            plane
                .data
                .get(start..start + row)
                .ok_or_else(|| ProcessError::Malformed("heif: short plane".into()))?,
        );
    }
    let rgba = RgbaImage::from_raw(pw, ph, out)
        .ok_or_else(|| ProcessError::Malformed("heif: size mismatch".into()))?;
    Ok((rgba, exif, !alpha))
}
