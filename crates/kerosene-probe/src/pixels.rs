//! Pixels: TIFF decoding (browsers do not decode TIFF), orientation,
//! resizing, ThumbHash.

use std::io::Cursor;

use fast_image_resize::images::Image as FirImage;
use fast_image_resize::{FilterType, PixelType, ResizeAlg, ResizeOptions, Resizer};
use image::{DynamicImage, ImageDecoder, ImageReader, Limits, RgbaImage};

/// Largest decoded TIFF, in pixels. Below the native worker's 200 MP: a
/// browser tab has less memory to spare.
pub const MAX_PIXELS: u64 = 100_000_000;
/// Most pixels a ThumbHash is computed from (100 x 100).
pub const MAX_HASH_PIXELS: usize = 100 * 100;

/// An upright RGBA image.
#[derive(Debug)]
pub struct Rgba {
    /// Width.
    pub width: u32,
    /// Height.
    pub height: u32,
    /// The full-size image's width, as displayed.
    pub full_width: u32,
    /// The full-size image's height, as displayed.
    pub full_height: u32,
    /// `width * height * 4` bytes.
    pub data: Vec<u8>,
}

/// Why pixels could not be had.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PixelError {
    /// Not a TIFF this decoder reads.
    Unsupported,
    /// Too many bytes or pixels.
    TooLarge,
    /// The decoder refused the data.
    Malformed,
}

/// Decodes a TIFF, turns it upright and shrinks it so its long side is at
/// most `max_long` (never enlarging).
pub fn decode_tiff(bytes: &[u8], max_long: u32) -> Result<Rgba, PixelError> {
    if bytes.len() > crate::MAX_INPUT {
        return Err(PixelError::TooLarge);
    }
    let mut reader = ImageReader::with_format(Cursor::new(bytes), image::ImageFormat::Tiff);
    let mut limits = Limits::default();
    limits.max_alloc = Some(1024 * 1024 * 1024);
    limits.max_image_width = Some(40_000);
    limits.max_image_height = Some(40_000);
    reader.limits(limits);
    let mut decoder = reader.into_decoder().map_err(map_err)?;
    let (w, h) = decoder.dimensions();
    if w == 0 || h == 0 || u64::from(w) * u64::from(h) > MAX_PIXELS {
        return Err(PixelError::TooLarge);
    }
    let orientation = decoder
        .orientation()
        .unwrap_or(image::metadata::Orientation::NoTransforms);
    let mut img = DynamicImage::from_decoder(decoder).map_err(map_err)?;
    img.apply_orientation(orientation);
    let rgba = img.into_rgba8();
    let (fw, fh) = rgba.dimensions();
    let small = shrink(rgba, max_long)?;
    Ok(Rgba {
        width: small.width(),
        height: small.height(),
        full_width: fw,
        full_height: fh,
        data: small.into_raw(),
    })
}

fn map_err(e: image::ImageError) -> PixelError {
    match e {
        image::ImageError::Unsupported(_) => PixelError::Unsupported,
        image::ImageError::Limits(_) => PixelError::TooLarge,
        _ => PixelError::Malformed,
    }
}

/// Shrinks so the long side is at most `long` (Lanczos3).
fn shrink(img: RgbaImage, long: u32) -> Result<RgbaImage, PixelError> {
    let (w, h) = img.dimensions();
    let l = w.max(h);
    if l <= long || long == 0 {
        return Ok(img);
    }
    let scale = f64::from(long) / f64::from(l);
    let tw = (f64::from(w) * scale).round().max(1.0) as u32;
    let th = (f64::from(h) * scale).round().max(1.0) as u32;
    let src =
        FirImage::from_vec_u8(w, h, img.into_raw(), PixelType::U8x4).map_err(|_| PixelError::Malformed)?;
    let mut dst = FirImage::new(tw, th, PixelType::U8x4);
    let opts = ResizeOptions::new().resize_alg(ResizeAlg::Convolution(FilterType::Lanczos3));
    Resizer::new()
        .resize(&src, &mut dst, &opts)
        .map_err(|_| PixelError::Malformed)?;
    RgbaImage::from_raw(tw, th, dst.into_vec()).ok_or(PixelError::Malformed)
}

/// The ThumbHash of a small RGBA image (at most 100 x 100), or `None` if
/// the sizes do not add up.
pub fn thumbhash(width: u32, height: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    let (w, h) = (width as usize, height as usize);
    if w == 0 || h == 0 || w * h > MAX_HASH_PIXELS || w > 100 || h > 100 || rgba.len() != w * h * 4 {
        return None;
    }
    Some(thumbhash::rgba_to_thumb_hash(w, h, rgba))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiff(w: u32, h: u32) -> Vec<u8> {
        let img = image::RgbImage::from_fn(w, h, |x, y| image::Rgb([x as u8, y as u8, 99]));
        let mut out = Vec::new();
        DynamicImage::ImageRgb8(img)
            .write_to(&mut Cursor::new(&mut out), image::ImageFormat::Tiff)
            .unwrap();
        out
    }

    #[test]
    fn decodes_and_shrinks() {
        let r = decode_tiff(&tiff(3000, 1000), 1920).unwrap();
        assert_eq!((r.width, r.height), (1920, 640));
        assert_eq!((r.full_width, r.full_height), (3000, 1000));
        assert_eq!(r.data.len(), 1920 * 640 * 4);
        let r = decode_tiff(&tiff(50, 40), 1920).unwrap();
        assert_eq!((r.width, r.height), (50, 40));
    }

    #[test]
    fn junk_and_huge() {
        assert!(decode_tiff(b"II*\0junk", 100).is_err());
        assert!(decode_tiff(b"", 100).is_err());
        let mut t = tiff(4, 4);
        // ImageWidth is the first IFD entry of image's writer: claim 40000.
        let ifd = u32::from_le_bytes(t[4..8].try_into().unwrap()) as usize;
        for k in 0..u16::from_le_bytes([t[ifd], t[ifd + 1]]) as usize {
            let e = ifd + 2 + 12 * k;
            if t[e..e + 2] == [0, 1] || t[e..e + 2] == [1, 1] {
                t[e + 8..e + 12].copy_from_slice(&40_000u32.to_le_bytes());
            }
        }
        assert!(decode_tiff(&t, 100).is_err());
    }

    #[test]
    fn hashes() {
        let px = vec![200u8; 32 * 24 * 4];
        let h = thumbhash(32, 24, &px).unwrap();
        assert!(!h.is_empty() && h.len() <= 64);
        assert_eq!(thumbhash(32, 24, &px[4..]), None);
        assert_eq!(thumbhash(101, 1, &vec![0; 404]), None);
    }
}
