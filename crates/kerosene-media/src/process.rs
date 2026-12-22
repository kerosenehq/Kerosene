//! Image processing: decode, read EXIF, orient, resize, encode WebP, hash.
//!
//! Runs inside the sandboxed worker. Every input is hostile: sizes and
//! allocations are bounded before decoding.

use std::io::Cursor;

use fast_image_resize::images::Image as FirImage;
use fast_image_resize::{FilterType, PixelType, ResizeAlg, ResizeOptions, Resizer};
use image::{DynamicImage, ImageDecoder, ImageReader, Limits, RgbaImage};

/// Largest input accepted, in bytes.
pub const MAX_INPUT: usize = 256 * 1024 * 1024;
/// Largest decoded image, in pixels (200 megapixels).
pub(crate) const MAX_PIXELS: u64 = 200_000_000;
/// Short side of the grid thumbnail.
pub const THUMB_SHORT: u32 = 320;
/// Long side of the preview.
pub const PREVIEW_LONG: u32 = 1920;
/// The thumbnail's long side never exceeds this (panoramas).
const THUMB_LONG_MAX: u32 = 1280;

/// What the worker learned about an image. Dimensions are after applying
/// the EXIF orientation.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ImageInfo {
    /// Width in pixels, as displayed.
    pub width: u32,
    /// Height in pixels, as displayed.
    pub height: u32,
    /// Capture time from EXIF: local wall-clock time of the camera, encoded
    /// as milliseconds since 1970 as if it were UTC.
    pub taken_ms: Option<i64>,
    /// Capture time of a video that stores only UTC, in milliseconds. The
    /// worker does not know the time zone; its caller converts.
    pub taken_utc_ms: Option<i64>,
    /// Camera make and model.
    pub camera: Option<String>,
    /// GPS latitude and longitude in degrees.
    pub gps: Option<(f64, f64)>,
    /// Length of a video.
    pub duration_ms: Option<i64>,
}

/// Everything produced for one image.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Output {
    /// Metadata.
    pub info: ImageInfo,
    /// ThumbHash placeholder, about 25 bytes.
    pub thumbhash: Vec<u8>,
    /// Grid thumbnail, WebP, short side 320 px (never upscaled).
    pub thumb: Vec<u8>,
    /// Viewer preview, WebP, long side 1920 px (never upscaled).
    pub preview: Vec<u8>,
}

/// Why an image could not be processed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessError {
    /// Not a format this build decodes.
    Unsupported,
    /// Too many bytes or pixels.
    TooLarge,
    /// A decoder rejected the data.
    Malformed(String),
}

impl std::fmt::Display for ProcessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProcessError::Unsupported => f.write_str("unsupported format"),
            ProcessError::TooLarge => f.write_str("image too large"),
            ProcessError::Malformed(m) => write!(f, "malformed image: {m}"),
        }
    }
}

fn malformed(e: impl std::fmt::Display) -> ProcessError {
    ProcessError::Malformed(e.to_string().chars().take(200).collect())
}

/// Processes one image held in memory.
pub fn process_image(bytes: &[u8]) -> Result<Output, ProcessError> {
    if bytes.len() > MAX_INPUT {
        return Err(ProcessError::TooLarge);
    }
    #[cfg(feature = "heif")]
    if crate::heif::is_heif(bytes) {
        let (rgba, exif, opaque) = crate::heif::decode(bytes, MAX_PIXELS)?;
        return finish(rgba, exif.as_deref(), opaque);
    }
    let mut reader = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(malformed)?;
    // Camera RAW: TIFF-based (CR2, NEF, ARW, DNG, ...) or a format of its
    // own (CR3, RAF, ORF, RW2, ...); LibRaw says which it recognises. A
    // TIFF that LibRaw does not take is an ordinary one: the image crate's
    // decoder below.
    #[cfg(feature = "raw")]
    if matches!(reader.format(), None | Some(image::ImageFormat::Tiff)) {
        let raw = match crate::raw::decode(bytes, MAX_PIXELS) {
            Err(ProcessError::Unsupported) if reader.format().is_some() => None,
            r => Some(r?),
        };
        if let Some(raw) = raw {
            let mut info = raw.exif.as_deref().map(read_exif).unwrap_or_default();
            info.camera = info.camera.or(raw.info.camera);
            info.taken_ms = info.taken_ms.or(raw.info.taken_ms);
            info.gps = info.gps.or(raw.info.gps);
            let mut out = finish_info(raw.rgba, info, true)?;
            (out.info.width, out.info.height) = raw.size;
            return Ok(out);
        }
    }
    if reader.format().is_none() {
        return Err(ProcessError::Unsupported);
    }
    let mut limits = Limits::default();
    limits.max_alloc = Some(1536 * 1024 * 1024);
    limits.max_image_width = Some(40_000);
    limits.max_image_height = Some(40_000);
    reader.limits(limits);
    let mut decoder = reader.into_decoder().map_err(|e| match e {
        image::ImageError::Unsupported(_) => ProcessError::Unsupported,
        image::ImageError::Limits(_) => ProcessError::TooLarge,
        e => malformed(e),
    })?;
    let (w, h) = decoder.dimensions();
    if u64::from(w) * u64::from(h) > MAX_PIXELS || w == 0 || h == 0 {
        return Err(ProcessError::TooLarge);
    }
    let orientation = decoder
        .orientation()
        .unwrap_or(image::metadata::Orientation::NoTransforms);
    let exif = decoder.exif_metadata().ok().flatten();
    let mut img = DynamicImage::from_decoder(decoder).map_err(|e| match e {
        image::ImageError::Limits(_) => ProcessError::TooLarge,
        e => malformed(e),
    })?;
    img.apply_orientation(orientation);

    let opaque = !img.color().has_alpha();
    finish(img.into_rgba8(), exif.as_deref(), opaque)
}

/// Shared by every decoder: metadata, resizes, WebP, ThumbHash. The image
/// is already upright.
pub(crate) fn finish(rgba: RgbaImage, exif: Option<&[u8]>, opaque: bool) -> Result<Output, ProcessError> {
    finish_info(rgba, exif.map(read_exif).unwrap_or_default(), opaque)
}

fn finish_info(rgba: RgbaImage, mut info: ImageInfo, opaque: bool) -> Result<Output, ProcessError> {
    info.width = rgba.width();
    info.height = rgba.height();

    let thumb_img = fit(&rgba, short_side_target(&rgba, THUMB_SHORT))?;
    // A panorama keeps a huge long side after the short-side resize; WebP
    // cannot exceed 16383 pixels per side.
    let thumb_img = fit(&thumb_img, long_side_target(&thumb_img, THUMB_LONG_MAX))?;
    let preview_img = fit(&rgba, long_side_target(&rgba, PREVIEW_LONG))?;
    let hash_img = fit(&thumb_img, long_side_target(&thumb_img, 100))?;
    Ok(Output {
        info,
        thumbhash: thumbhash::rgba_to_thumb_hash(
            hash_img.width() as usize,
            hash_img.height() as usize,
            hash_img.as_raw(),
        ),
        thumb: encode_webp(&thumb_img, opaque, 72.0)?,
        preview: encode_webp(&preview_img, opaque, 80.0)?,
    })
}

/// Target size with the short side at most `short` (never upscales).
fn short_side_target(img: &RgbaImage, short: u32) -> (u32, u32) {
    let (w, h) = img.dimensions();
    let s = w.min(h);
    if s <= short {
        return (w, h);
    }
    let scale = f64::from(short) / f64::from(s);
    (
        (f64::from(w) * scale).round().max(1.0) as u32,
        (f64::from(h) * scale).round().max(1.0) as u32,
    )
}

/// Target size with the long side at most `long` (never upscales).
fn long_side_target(img: &RgbaImage, long: u32) -> (u32, u32) {
    let (w, h) = img.dimensions();
    let l = w.max(h);
    if l <= long {
        return (w, h);
    }
    let scale = f64::from(long) / f64::from(l);
    (
        (f64::from(w) * scale).round().max(1.0) as u32,
        (f64::from(h) * scale).round().max(1.0) as u32,
    )
}

fn fit(img: &RgbaImage, (tw, th): (u32, u32)) -> Result<RgbaImage, ProcessError> {
    if (tw, th) == img.dimensions() {
        return Ok(img.clone());
    }
    let src = FirImage::from_vec_u8(img.width(), img.height(), img.as_raw().clone(), PixelType::U8x4)
        .map_err(malformed)?;
    let mut dst = FirImage::new(tw, th, PixelType::U8x4);
    let opts = ResizeOptions::new().resize_alg(ResizeAlg::Convolution(FilterType::Lanczos3));
    Resizer::new().resize(&src, &mut dst, &opts).map_err(malformed)?;
    RgbaImage::from_raw(tw, th, dst.into_vec()).ok_or_else(|| malformed("resize size mismatch"))
}

fn encode_webp(img: &RgbaImage, opaque: bool, quality: f32) -> Result<Vec<u8>, ProcessError> {
    // encode_simple returns the libwebp error; encode() would panic on it.
    let encoded = if opaque {
        let rgb: Vec<u8> = img
            .as_raw()
            .as_chunks::<4>()
            .0
            .iter()
            .flat_map(|p| [p[0], p[1], p[2]])
            .collect();
        webp::Encoder::from_rgb(&rgb, img.width(), img.height())
            .encode_simple(false, quality)
            .map(|m| m.to_vec())
    } else {
        webp::Encoder::from_rgba(img.as_raw(), img.width(), img.height())
            .encode_simple(false, quality)
            .map(|m| m.to_vec())
    };
    encoded.map_err(|e| ProcessError::Malformed(format!("webp encoder: {e:?}")))
}

fn read_exif(raw: &[u8]) -> ImageInfo {
    let mut info = ImageInfo::default();
    let Ok(exif) = exif::Reader::new().read_raw(raw.to_vec()) else {
        return info;
    };
    let text = |tag| {
        exif.get_field(tag, exif::In::PRIMARY)
            .map(|f| f.display_value().to_string().trim_matches('"').trim().to_owned())
    };
    let date = exif
        .get_field(exif::Tag::DateTimeOriginal, exif::In::PRIMARY)
        .or_else(|| exif.get_field(exif::Tag::DateTime, exif::In::PRIMARY));
    if let Some(f) = date
        && let exif::Value::Ascii(ref v) = f.value
        && let Some(bytes) = v.first()
        && let Ok(dt) = exif::DateTime::from_ascii(bytes)
    {
        info.taken_ms = civil_to_ms(
            dt.year.into(),
            dt.month.into(),
            dt.day.into(),
            dt.hour.into(),
            dt.minute.into(),
            dt.second.into(),
        );
    }
    let make = text(exif::Tag::Make).unwrap_or_default();
    let model = text(exif::Tag::Model).unwrap_or_default();
    let camera = if model.starts_with(&make) {
        model
    } else {
        format!("{make} {model}")
    };
    let camera = camera.trim().to_owned();
    if !camera.is_empty() {
        info.camera = Some(camera.chars().take(80).collect());
    }
    let coord = |val: exif::Tag, refr: exif::Tag, neg: &str| -> Option<f64> {
        let f = exif.get_field(val, exif::In::PRIMARY)?;
        let exif::Value::Rational(ref r) = f.value else {
            return None;
        };
        if r.len() < 3 {
            return None;
        }
        let deg = r[0].to_f64() + r[1].to_f64() / 60.0 + r[2].to_f64() / 3600.0;
        let sign = if text(refr).is_some_and(|s| s.starts_with(neg)) {
            -1.0
        } else {
            1.0
        };
        deg.is_finite().then_some(deg * sign)
    };
    if let (Some(lat), Some(lon)) = (
        coord(exif::Tag::GPSLatitude, exif::Tag::GPSLatitudeRef, "S"),
        coord(exif::Tag::GPSLongitude, exif::Tag::GPSLongitudeRef, "W"),
    ) && (-90.0..=90.0).contains(&lat)
        && (-180.0..=180.0).contains(&lon)
    {
        info.gps = Some((lat, lon));
    }
    info
}

/// Civil date and time to milliseconds since 1970 (proleptic Gregorian).
pub(crate) fn civil_to_ms(y: i64, m: i64, d: i64, hh: i64, mm: i64, ss: i64) -> Option<i64> {
    if !(1800..=9999).contains(&y)
        || !(1..=12).contains(&m)
        || !(1..=31).contains(&d)
        || hh > 23
        || mm > 59
        || ss > 60
    {
        return None;
    }
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(((days * 24 + hh) * 60 + mm) * 60_000 + ss * 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jpeg(w: u32, h: u32) -> Vec<u8> {
        let img = RgbaImage::from_fn(w, h, |x, y| {
            image::Rgba([(x % 256) as u8, (y % 256) as u8, 90, 255])
        });
        let mut out = Vec::new();
        DynamicImage::ImageRgba8(img)
            .to_rgb8()
            .write_to(&mut Cursor::new(&mut out), image::ImageFormat::Jpeg)
            .unwrap();
        out
    }

    #[test]
    fn sizes_and_formats() {
        let out = process_image(&jpeg(4000, 3000)).unwrap();
        assert_eq!((out.info.width, out.info.height), (4000, 3000));
        let thumb = image::load_from_memory(&out.thumb).unwrap();
        assert_eq!((thumb.width(), thumb.height()), (427, 320));
        let preview = image::load_from_memory(&out.preview).unwrap();
        assert_eq!((preview.width(), preview.height()), (1920, 1440));
        assert!(out.thumbhash.len() < 40);
        assert!(out.thumb.len() < 40_000, "lossy WebP: {} bytes", out.thumb.len());
        // Small images are not upscaled.
        let small = process_image(&jpeg(200, 100)).unwrap();
        let t = image::load_from_memory(&small.thumb).unwrap();
        assert_eq!((t.width(), t.height()), (200, 100));
    }

    #[test]
    fn rejects_junk_and_huge() {
        assert_eq!(
            process_image(b"not an image at all"),
            Err(ProcessError::Unsupported)
        );
        let mut truncated = jpeg(64, 64);
        truncated.truncate(200);
        assert!(matches!(
            process_image(&truncated),
            Err(ProcessError::Malformed(_))
        ));
        // A PNG header claiming 100000 x 100000 pixels.
        let mut png = Vec::new();
        image::RgbImage::new(1, 1)
            .write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        png[16..20].copy_from_slice(&100_000u32.to_be_bytes());
        png[20..24].copy_from_slice(&100_000u32.to_be_bytes());
        assert!(matches!(
            process_image(&png),
            Err(ProcessError::TooLarge | ProcessError::Malformed(_))
        ));
    }

    /// Found by the mutation fuzzer: a 64 x 26416 JPEG made the WebP encoder
    /// fail (16383-pixel limit) and the webp crate panicked on the error.
    #[test]
    fn extreme_panorama() {
        let out = process_image(&jpeg(64, 26_416)).unwrap();
        let t = image::load_from_memory(&out.thumb).unwrap();
        assert_eq!((t.width(), t.height()), (3, 1280));
        let p = image::load_from_memory(&out.preview).unwrap();
        assert_eq!(p.height(), 1920);
    }

    #[test]
    fn civil_dates() {
        assert_eq!(civil_to_ms(1970, 1, 1, 0, 0, 0), Some(0));
        assert_eq!(civil_to_ms(2009, 2, 13, 23, 31, 30), Some(1_234_567_890_000));
        assert_eq!(civil_to_ms(2024, 2, 29, 12, 0, 0), Some(1_709_208_000_000));
        assert_eq!(civil_to_ms(0, 1, 1, 0, 0, 0), None);
    }
}
