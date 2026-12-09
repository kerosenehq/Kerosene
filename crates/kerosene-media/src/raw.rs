//! Camera RAW (CR2, CR3, NEF, ARW, DNG, RAF, ORF, RW2, ...) through LibRaw,
//! inside the worker.
//!
//! Most RAW files carry a camera-rendered JPEG preview, often full size:
//! when it is at least as large as the 1920 px preview we use it, which is
//! fast and looks like the camera's rendering. Otherwise LibRaw demosaics
//! the sensor data at half size (still more than 1920 px for any camera
//! from the last fifteen years) with the camera's white balance.
//!
//! LibRaw reads from the buffer we give it; it never opens files.

use std::io::Cursor;

use image::metadata::Orientation;
use image::{DynamicImage, ImageDecoder, ImageReader, Limits, RgbaImage};

use crate::process::{ImageInfo, PREVIEW_LONG, ProcessError, civil_to_ms};

#[allow(
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    dead_code,
    unsafe_op_in_unsafe_fn
)]
#[allow(clippy::all)]
mod ffi {
    include!(concat!(env!("OUT_DIR"), "/libraw.rs"));
}

/// LibRaw's own allocation ceiling for the unpacked sensor data. The worker
/// has 4 GiB of address space in all.
const MAX_RAW_MEMORY_MB: u32 = 1024;

/// What a RAW decode produced: an upright image, the EXIF block if the
/// container is TIFF (most RAWs), and what LibRaw itself read.
pub struct Decoded {
    pub rgba: RgbaImage,
    pub exif: Option<Vec<u8>>,
    pub info: ImageInfo,
    /// The photo's real size, upright: the decoded image may be smaller
    /// (a half-size demosaic, a reduced embedded preview).
    pub size: (u32, u32),
    /// True if the camera's embedded preview was used, false if the sensor
    /// data was demosaiced.
    pub embedded: bool,
}

/// Owns one LibRaw instance; closing frees everything it allocated.
struct Handle(*mut ffi::libraw_data_t);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the pointer came from libraw_init and is closed once.
        unsafe { ffi::libraw_close(self.0) };
    }
}

fn error(code: i32, what: &str) -> ProcessError {
    match code {
        ffi::LibRaw_errors_LIBRAW_FILE_UNSUPPORTED => ProcessError::Unsupported,
        ffi::LibRaw_errors_LIBRAW_TOO_BIG | ffi::LibRaw_errors_LIBRAW_UNSUFFICIENT_MEMORY => {
            ProcessError::TooLarge
        }
        _ => {
            // SAFETY: libraw_strerror returns a static string for any code.
            let msg = unsafe { std::ffi::CStr::from_ptr(ffi::libraw_strerror(code)) };
            ProcessError::Malformed(format!("raw {what}: {}", msg.to_string_lossy()))
        }
    }
}

fn check(code: i32, what: &str) -> Result<(), ProcessError> {
    if code == ffi::LibRaw_errors_LIBRAW_SUCCESS {
        Ok(())
    } else {
        Err(error(code, what))
    }
}

/// Decodes a RAW file. `Unsupported` if LibRaw does not recognise it.
pub fn decode(bytes: &[u8], max_pixels: u64) -> Result<Decoded, ProcessError> {
    // SAFETY: plain constructor; null on allocation failure.
    let lr = unsafe { ffi::libraw_init(ffi::LibRaw_constructor_flags_LIBRAW_OPTIONS_NO_DATAERR_CALLBACK) };
    if lr.is_null() {
        return Err(ProcessError::TooLarge);
    }
    let handle = Handle(lr);
    // SAFETY: lr is a valid instance for the life of `handle`; `bytes`
    // outlives every LibRaw call below (the handle is dropped first).
    unsafe {
        (*lr).rawparams.max_raw_memory_mb = MAX_RAW_MEMORY_MB;
        // A file LibRaw cannot even open (it reads arbitrary bytes as an
        // I/O error) is not a RAW it knows.
        match ffi::libraw_open_buffer(lr, bytes.as_ptr().cast(), bytes.len()) {
            ffi::LibRaw_errors_LIBRAW_SUCCESS => {}
            e @ (ffi::LibRaw_errors_LIBRAW_TOO_BIG | ffi::LibRaw_errors_LIBRAW_UNSUFFICIENT_MEMORY) => {
                return Err(error(e, "open"));
            }
            _ => return Err(ProcessError::Unsupported),
        }
        let sizes = &(*lr).sizes;
        let (w, h) = (u64::from(sizes.width), u64::from(sizes.height));
        if w == 0 || h == 0 || w * h > max_pixels {
            return Err(ProcessError::TooLarge);
        }
        let flip = sizes.flip;
        let info = libraw_info(lr);
        let exif = tiff_exif(bytes);
        let long = w.max(h) as u32;
        // dcraw flip bit 2: the image is transposed (a 90-degree turn).
        let size = if flip & 4 != 0 {
            (h as u32, w as u32)
        } else {
            (w as u32, h as u32)
        };

        if let Some(rgba) = embedded_preview(lr, long.min(PREVIEW_LONG), flip, max_pixels) {
            drop(handle);
            return Ok(Decoded {
                rgba,
                exif,
                info,
                size,
                embedded: true,
            });
        }

        // Half size halves each side and skips interpolation; only a
        // sensor too small for a 1920 px preview at half size gets the full
        // demosaic.
        let params = &mut (*lr).params;
        params.half_size = i32::from(long / 2 >= PREVIEW_LONG);
        params.use_camera_wb = 1;
        params.output_bps = 8;
        check(ffi::libraw_unpack(lr), "unpack")?;
        check(ffi::libraw_dcraw_process(lr), "process")?;
        let mut errc = 0;
        let img = ffi::libraw_dcraw_make_mem_image(lr, &mut errc);
        if img.is_null() {
            return Err(error(errc, "image"));
        }
        let rgba = mem_image_to_rgba(img, max_pixels);
        ffi::libraw_dcraw_clear_mem(img);
        Ok(Decoded {
            rgba: rgba?,
            exif,
            info,
            size,
            embedded: false,
        })
    }
}

/// Copies LibRaw's 8-bit RGB or grey bitmap into RGBA.
///
/// # Safety
/// `img` must be a live image from `libraw_dcraw_make_mem_image`.
unsafe fn mem_image_to_rgba(
    img: *const ffi::libraw_processed_image_t,
    max_pixels: u64,
) -> Result<RgbaImage, ProcessError> {
    // SAFETY: per the contract, `img` is valid and its data has data_size bytes.
    let (kind, w, h, colors, bits, data) = unsafe {
        let i = &*img;
        let data = std::slice::from_raw_parts(i.data.as_ptr(), i.data_size as usize);
        (
            i.type_,
            u32::from(i.width),
            u32::from(i.height),
            i.colors,
            i.bits,
            data,
        )
    };
    if kind != ffi::LibRaw_image_formats_LIBRAW_IMAGE_BITMAP || bits != 8 || !(colors == 1 || colors == 3) {
        return Err(ProcessError::Malformed("raw: unexpected output format".into()));
    }
    if w == 0 || h == 0 || u64::from(w) * u64::from(h) > max_pixels {
        return Err(ProcessError::TooLarge);
    }
    let n = w as usize * h as usize;
    let pixels = data
        .get(..n * colors as usize)
        .ok_or_else(|| ProcessError::Malformed("raw: short image".into()))?;
    let mut out = Vec::with_capacity(n * 4);
    if colors == 3 {
        for p in pixels.as_chunks::<3>().0 {
            out.extend_from_slice(&[p[0], p[1], p[2], 255]);
        }
    } else {
        for &g in pixels {
            out.extend_from_slice(&[g, g, g, 255]);
        }
    }
    RgbaImage::from_raw(w, h, out).ok_or_else(|| ProcessError::Malformed("raw: size mismatch".into()))
}

/// The camera's embedded preview, upright, if it is a JPEG or bitmap whose
/// long side reaches `min_long`. Any failure falls back to demosaicing.
///
/// # Safety
/// `lr` must be an open LibRaw instance.
unsafe fn embedded_preview(
    lr: *mut ffi::libraw_data_t,
    min_long: u32,
    flip: i32,
    max_pixels: u64,
) -> Option<RgbaImage> {
    // SAFETY: per the contract.
    let t = unsafe {
        if ffi::libraw_unpack_thumb(lr) != ffi::LibRaw_errors_LIBRAW_SUCCESS {
            return None;
        }
        &(*lr).thumbnail
    };
    if u32::from(t.twidth.max(t.theight)) < min_long || t.thumb.is_null() || t.tlength == 0 {
        return None;
    }
    // SAFETY: LibRaw allocated tlength bytes at thumb.
    let data = unsafe { std::slice::from_raw_parts(t.thumb.cast::<u8>(), t.tlength as usize) };
    let (mut img, own) = match t.tformat {
        ffi::LibRaw_thumbnail_formats::LIBRAW_THUMBNAIL_JPEG => decode_jpeg(data, max_pixels)?,
        ffi::LibRaw_thumbnail_formats::LIBRAW_THUMBNAIL_BITMAP if t.tcolors == 3 => {
            let (w, h) = (u32::from(t.twidth), u32::from(t.theight));
            let rgb = data.get(..w as usize * h as usize * 3)?.to_vec();
            (
                DynamicImage::ImageRgb8(image::RgbImage::from_raw(w, h, rgb)?),
                None,
            )
        }
        _ => return None,
    };
    // The JPEG's own EXIF orientation if it has one, else the RAW's.
    let orientation = own
        .filter(|o| *o != Orientation::NoTransforms)
        .unwrap_or_else(|| flip_orientation(flip));
    img.apply_orientation(orientation);
    Some(img.into_rgba8())
}

fn decode_jpeg(data: &[u8], max_pixels: u64) -> Option<(DynamicImage, Option<Orientation>)> {
    let mut reader = ImageReader::with_format(Cursor::new(data), image::ImageFormat::Jpeg);
    let mut limits = Limits::default();
    limits.max_alloc = Some(1024 * 1024 * 1024);
    reader.limits(limits);
    let mut decoder = reader.into_decoder().ok()?;
    let (w, h) = decoder.dimensions();
    if w == 0 || h == 0 || u64::from(w) * u64::from(h) > max_pixels {
        return None;
    }
    let orientation = decoder.orientation().ok();
    let img = DynamicImage::from_decoder(decoder).ok()?;
    Some((img, orientation))
}

/// LibRaw's dcraw-style flip code as an EXIF orientation.
fn flip_orientation(flip: i32) -> Orientation {
    match flip {
        3 => Orientation::Rotate180,
        5 => Orientation::Rotate270,
        6 => Orientation::Rotate90,
        _ => Orientation::NoTransforms,
    }
}

/// The EXIF block of a TIFF-container RAW (CR2, NEF, ARW, DNG, PEF, ...):
/// the whole file is a TIFF, and its IFD0 holds the camera's tags.
fn tiff_exif(bytes: &[u8]) -> Option<Vec<u8>> {
    let tiff = bytes.starts_with(b"II*\0") || bytes.starts_with(b"MM\0*");
    // The parser reads only the IFDs it follows; a few MiB is enough and
    // keeps a hostile file from making it copy hundreds.
    tiff.then(|| bytes[..bytes.len().min(16 << 20)].to_vec())
}

/// Camera, capture time and GPS as LibRaw parsed them (any RAW format,
/// including those that are not TIFF, such as CR3 and RAF).
///
/// # Safety
/// `lr` must be an open LibRaw instance.
unsafe fn libraw_info(lr: *mut ffi::libraw_data_t) -> ImageInfo {
    // SAFETY: per the contract.
    let (idata, other) = unsafe { (&(*lr).idata, &(*lr).other) };
    let text = |s: &[std::ffi::c_char]| {
        let bytes: Vec<u8> = s.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
        String::from_utf8_lossy(&bytes).trim().to_owned()
    };
    let (make, model) = (text(&idata.make), text(&idata.model));
    let camera = if model.starts_with(&make) {
        model
    } else {
        format!("{make} {model}")
    };
    let camera = camera.trim();
    let mut info = ImageInfo {
        camera: (!camera.is_empty()).then(|| camera.chars().take(80).collect()),
        ..ImageInfo::default()
    };
    // LibRaw turned the camera's local wall-clock time into time_t with
    // mktime; localtime_r in the same process undoes it.
    if other.timestamp > 0 {
        // SAFETY: tm is plain data; localtime_r fills it or returns null.
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        let t = other.timestamp as libc::time_t;
        if !unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
            info.taken_ms = civil_to_ms(
                i64::from(tm.tm_year) + 1900,
                i64::from(tm.tm_mon) + 1,
                tm.tm_mday.into(),
                tm.tm_hour.into(),
                tm.tm_min.into(),
                tm.tm_sec.into(),
            );
        }
    }
    let gps = &other.parsed_gps;
    if gps.gpsparsed != 0 {
        let deg = |d: &[f32; 3]| f64::from(d[0]) + f64::from(d[1]) / 60.0 + f64::from(d[2]) / 3600.0;
        let lat = deg(&gps.latitude) * if gps.latref as u8 == b'S' { -1.0 } else { 1.0 };
        let lon = deg(&gps.longitude) * if gps.longref as u8 == b'W' { -1.0 } else { 1.0 };
        if lat.is_finite()
            && lon.is_finite()
            && (-90.0..=90.0).contains(&lat)
            && (-180.0..=180.0).contains(&lon)
            && (lat, lon) != (0.0, 0.0)
        {
            info.gps = Some((lat, lon));
        }
    }
    info
}
