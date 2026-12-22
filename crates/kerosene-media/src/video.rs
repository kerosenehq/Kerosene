//! Video poster frames and metadata through FFmpeg, inside the worker.
//!
//! The video never arrives whole: FFmpeg reads through [`Remote`], which
//! asks the server for each range over the pipe, so only the container
//! index and the frames around the poster are decrypted and sent. Only the
//! MP4/QuickTime and Matroska/WebM demuxers are allowed, decoders are
//! software ones (hardware wrappers would try to open devices), one thread.

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex};

use ff::format::context::StreamIo;
use ff::media::Type;
use ff::software::scaling;
use ff::util::format::Pixel;
use ffmpeg_next as ff;
use ffmpeg_sys_next as sys;
use image::RgbaImage;

use crate::process::{MAX_PIXELS, Output, ProcessError, civil_to_ms, finish};
use crate::protocol::*;

/// The worker's pipe to the server, shared by the request loop and [`Remote`].
pub struct Pipe {
    /// Requests and data from the server.
    pub input: BufReader<File>,
    /// Answers and read requests to the server.
    pub output: BufWriter<File>,
}

/// The video file, read range by range from the server.
struct Remote {
    pipe: Arc<Mutex<Pipe>>,
    pos: u64,
    size: u64,
}

impl Read for Remote {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len().min(READ_MAX) as u64).min(self.size - self.pos) as u32;
        let mut req = [0u8; 12];
        req[..8].copy_from_slice(&self.pos.to_le_bytes());
        req[8..].copy_from_slice(&want.to_le_bytes());
        let mut pipe = self.pipe.lock().map_err(|_| io::Error::other("pipe"))?;
        write_frame(&mut pipe.output, RESP_READ, &req)?;
        match read_frame(&mut pipe.input)? {
            Some((REQ_DATA, data)) if data.len() <= want as usize => {
                buf[..data.len()].copy_from_slice(&data);
                self.pos += data.len() as u64;
                Ok(data.len())
            }
            // The server stopped serving (read budget spent) or broke protocol.
            _ => Err(io::Error::other("no data")),
        }
    }
}

impl Seek for Remote {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let pos = match to {
            SeekFrom::Start(p) => Some(p),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
            SeekFrom::End(d) => self.size.checked_add_signed(d),
        };
        self.pos = pos.ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        Ok(self.pos)
    }
}

/// Initialises FFmpeg (quietly: the worker's stderr is not a log).
pub fn init() {
    let _ = ff::init();
    // SAFETY: plain setter.
    unsafe { sys::av_log_set_level(sys::AV_LOG_QUIET) };
}

fn malformed(e: impl std::fmt::Display) -> ProcessError {
    ProcessError::Malformed(format!("video: {e}"))
}

/// Software decoders for a codec, in FFmpeg's order of preference.
fn decoders(id: ff::codec::Id) -> Vec<ff::Codec> {
    let id: sys::AVCodecID = id.into();
    let mut out = Vec::new();
    let mut it = std::ptr::null_mut();
    // SAFETY: av_codec_iterate walks FFmpeg's static codec table.
    unsafe {
        loop {
            let c = sys::av_codec_iterate(&mut it);
            if c.is_null() {
                break;
            }
            let caps = (*c).capabilities as u32;
            let name = std::ffi::CStr::from_ptr((*c).name).to_string_lossy();
            let hardware = caps & sys::AV_CODEC_CAP_HARDWARE != 0
                || [
                    "_cuvid",
                    "_qsv",
                    "_v4l2m2m",
                    "_vaapi",
                    "_vulkan",
                    "_mediacodec",
                    "_amf",
                    "_rkmpp",
                ]
                .iter()
                .any(|s| name.ends_with(s));
            if sys::av_codec_is_decoder(c) != 0
                && (*c).id == id
                && !hardware
                && caps & sys::AV_CODEC_CAP_EXPERIMENTAL == 0
            {
                out.push(ff::Codec::wrap(c));
            }
        }
    }
    out
}

/// Clockwise rotation (0, 90, 180, 270) to display the stream upright.
fn rotation(stream: &ff::format::stream::Stream) -> u32 {
    // SAFETY: reads the stream's codec parameters' side data, owned by the
    // format context that outlives this call.
    unsafe {
        let par = (*stream.as_ptr()).codecpar;
        let sd = sys::av_packet_side_data_get(
            (*par).coded_side_data,
            (*par).nb_coded_side_data,
            sys::AVPacketSideDataType::AV_PKT_DATA_DISPLAYMATRIX,
        );
        if sd.is_null() || (*sd).size < 36 {
            return 0;
        }
        let ccw = sys::av_display_rotation_get((*sd).data as *const i32);
        if !ccw.is_finite() {
            return 0;
        }
        let cw = (-(ccw.round() as i64)).rem_euclid(360);
        ((cw + 45) / 90 % 4 * 90) as u32
    }
}

/// "YYYY-MM-DDTHH:MM:SS..." to ms. The wall-clock part is taken as is
/// (Apple's creationdate is local time, like EXIF); years before 1971 are
/// the "unset" values of muxers (1904, 1970).
fn parse_date(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b' ') {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let y = n(0..4)?;
    if y < 1971 {
        return None;
    }
    civil_to_ms(y, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?)
}

/// ISO 6709 "+52.3700+004.8900+000.000/" to latitude and longitude.
fn parse_iso6709(s: &str) -> Option<(f64, f64)> {
    let s = s.trim_end_matches('/');
    let split = s.get(1..)?.find(['+', '-'])? + 1;
    let lat: f64 = s[..split].parse().ok()?;
    let rest = &s[split..];
    let end = rest[1..].find(['+', '-']).map_or(rest.len(), |i| i + 1);
    let lon: f64 = rest[..end].parse().ok()?;
    (lat.abs() <= 90.0 && lon.abs() <= 180.0).then_some((lat, lon))
}

/// Poster frame, duration and metadata of a video of `size` bytes.
pub fn process_video(pipe: Arc<Mutex<Pipe>>, size: u64) -> Result<Output, ProcessError> {
    let io = StreamIo::from_read_seek_with_capacity(Remote { pipe, pos: 0, size }, 256 * 1024)
        .map_err(malformed)?;
    let mut opts = ff::Dictionary::new();
    opts.set("format_whitelist", "mov,mp4,m4a,3gp,3g2,mj2,matroska,webm");
    opts.set("probesize", "8000000");
    // Not a container FFmpeg recognises (InvalidData), or one outside the
    // allowed list (EINVAL): unsupported.
    let mut input = ff::format::input_from_stream(io, None, Some(opts)).map_err(|e| match e {
        ff::Error::InvalidData | ff::Error::Other { errno: libc::EINVAL } => ProcessError::Unsupported,
        e => malformed(e),
    })?;

    let meta = input.metadata();
    let get = |k: &str| meta.get(k).map(str::to_owned);
    let taken_ms = get("com.apple.quicktime.creationdate")
        .as_deref()
        .and_then(parse_date);
    // FFmpeg reports every container's own creation time in UTC.
    let taken_utc_ms = get("creation_time").as_deref().and_then(parse_date);
    let camera = [
        ("com.apple.quicktime.make", "com.apple.quicktime.model"),
        ("com.android.manufacturer", "com.android.model"),
    ]
    .iter()
    .find_map(|(make, model)| {
        let s = [get(make), get(model)]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
        (!s.trim().is_empty()).then(|| s.trim().chars().take(200).collect())
    });
    let gps = get("com.apple.quicktime.location.ISO6709")
        .or_else(|| get("location"))
        .as_deref()
        .and_then(parse_iso6709);

    let stream = input
        .streams()
        .best(Type::Video)
        .ok_or(ProcessError::Unsupported)?;
    let index = stream.index();
    let params = stream.parameters();
    let tb = stream.time_base();
    let turn = rotation(&stream);
    let duration_ms = match input.duration() {
        d if d > 0 => Some(d / 1000),
        _ => {
            let d = stream.duration();
            (d > 0 && tb.denominator() != 0)
                .then(|| d * 1000 * i64::from(tb.numerator()) / i64::from(tb.denominator()))
        }
    };
    let candidates = decoders(params.id());
    if candidates.is_empty() {
        return Err(ProcessError::Unsupported);
    }
    // The poster: about a second in (first frames are often black), at
    // most a tenth of the way.
    let target_us = duration_ms.map_or(0, |d| (d * 100).min(1_000_000));

    let mut last_error = String::from("no frame decoded");
    for codec in candidates {
        let mut ctx = ff::codec::Context::from_parameters(params.clone()).map_err(malformed)?;
        ctx.set_threading(ff::codec::threading::Config {
            kind: ff::codec::threading::Type::None,
            count: 1,
        });
        let mut decoder = match ctx.decoder().open_as(codec).and_then(|d| d.video()) {
            Ok(d) => d,
            Err(e) => {
                last_error = e.to_string();
                continue;
            }
        };
        if input.seek(target_us, ..target_us + 1).is_err() {
            let _ = input.seek(0, ..);
        }
        match first_frame(&mut input, &mut decoder, index) {
            Ok(Some(frame)) => {
                let rgba = to_rgba(&frame)?;
                let rgba = match turn {
                    90 => image::imageops::rotate90(&rgba),
                    180 => image::imageops::rotate180(&rgba),
                    270 => image::imageops::rotate270(&rgba),
                    _ => rgba,
                };
                let mut out = finish(rgba, None, true)?;
                out.info.taken_ms = taken_ms;
                out.info.taken_utc_ms = taken_utc_ms;
                out.info.camera = camera;
                out.info.gps = gps;
                out.info.duration_ms = duration_ms;
                return Ok(out);
            }
            Ok(None) => {}
            Err(e) => last_error = e.to_string(),
        }
    }
    Err(malformed(last_error))
}

/// Decodes packets of `index` until a frame comes out (bounded).
fn first_frame(
    input: &mut ff::format::context::Input,
    decoder: &mut ff::decoder::Video,
    index: usize,
) -> Result<Option<ff::frame::Video>, ff::Error> {
    let mut frame = ff::frame::Video::empty();
    let mut sent = 0;
    for (stream, packet) in input.packets() {
        if stream.index() != index {
            continue;
        }
        sent += 1;
        if sent > 600 {
            return Ok(None);
        }
        if decoder.send_packet(&packet).is_err() {
            continue;
        }
        if decoder.receive_frame(&mut frame).is_ok() {
            return Ok(Some(frame));
        }
    }
    decoder.send_eof()?;
    Ok(decoder.receive_frame(&mut frame).is_ok().then_some(frame))
}

fn to_rgba(frame: &ff::frame::Video) -> Result<RgbaImage, ProcessError> {
    let (w, h) = (frame.width(), frame.height());
    if w == 0 || h == 0 || u64::from(w) * u64::from(h) > MAX_PIXELS {
        return Err(ProcessError::TooLarge);
    }
    let mut scaler = scaling::Context::get(frame.format(), w, h, Pixel::RGBA, w, h, scaling::Flags::BILINEAR)
        .map_err(malformed)?;
    let mut out = ff::frame::Video::empty();
    scaler.run(frame, &mut out).map_err(malformed)?;
    let (stride, data, row) = (out.stride(0), out.data(0), w as usize * 4);
    let mut px = Vec::with_capacity(row * h as usize);
    for y in 0..h as usize {
        px.extend_from_slice(
            data.get(y * stride..y * stride + row)
                .ok_or_else(|| malformed("short frame"))?,
        );
    }
    RgbaImage::from_raw(w, h, px).ok_or_else(|| malformed("frame size"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_and_places() {
        assert_eq!(
            parse_date("2024-07-01T12:20:30+0200"),
            civil_to_ms(2024, 7, 1, 12, 20, 30)
        );
        assert_eq!(
            parse_date("2023-05-06T07:08:09.000000Z"),
            civil_to_ms(2023, 5, 6, 7, 8, 9)
        );
        assert_eq!(parse_date("1904-01-01T00:00:00Z"), None);
        assert_eq!(parse_date("1970-01-01 00:00:00"), None);
        assert_eq!(parse_date("2024-07"), None);
        assert_eq!(parse_iso6709("+52.3700+004.8900+000.000/"), Some((52.37, 4.89)));
        assert_eq!(parse_iso6709("-33.8688+151.2093/"), Some((-33.8688, 151.2093)));
        assert_eq!(parse_iso6709("+95.0+004.0/"), None);
        assert_eq!(parse_iso6709("junk"), None);
        assert_eq!(parse_iso6709("+"), None);
        assert_eq!(parse_iso6709("é+1+2/"), None);
    }
}
