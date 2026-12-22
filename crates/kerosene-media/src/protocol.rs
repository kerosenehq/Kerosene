//! Messages between the server and the worker: a 4-byte little-endian
//! length, then the body. The first body byte is the message type.

use std::io::{self, Read, Write};

use crate::process::{ImageInfo, Output, ProcessError};

/// Largest frame either side accepts.
pub const MAX_FRAME: usize = crate::process::MAX_INPUT + 1024;

/// Request: process an image; the body is the whole file.
pub const REQ_IMAGE: u8 = 1;
/// Request: process a video; the body is its size (u64). The worker then
/// asks for the bytes it needs with [`RESP_READ`] and gets [`REQ_DATA`]
/// back, until it sends its result.
pub const REQ_VIDEO: u8 = 2;
/// Answer to [`RESP_READ`]: the bytes (fewer only at the end of the file).
pub const REQ_DATA: u8 = 3;
/// Most bytes one [`RESP_READ`] may ask for.
pub const READ_MAX: usize = 1 << 20;
/// Test hooks (only honoured by workers built with `test-hooks`).
pub const REQ_TEST_SEGFAULT: u8 = 0xF0;
/// Calls `abort()`.
pub const REQ_TEST_ABORT: u8 = 0xF1;
/// Loops forever.
pub const REQ_TEST_SPIN: u8 = 0xF2;
/// Allocates without bound.
pub const REQ_TEST_ALLOC: u8 = 0xF3;
/// Tries forbidden operations and reports what happened.
pub const REQ_TEST_PROBE: u8 = 0xF4;

/// Response: success, followed by an encoded [`Output`].
pub const RESP_OK: u8 = 0;
/// Response: unsupported format.
pub const RESP_UNSUPPORTED: u8 = 1;
/// Response: too large.
pub const RESP_TOO_LARGE: u8 = 2;
/// Response: malformed, followed by a UTF-8 message.
pub const RESP_MALFORMED: u8 = 3;
/// Response: probe report (test hooks), UTF-8.
pub const RESP_REPORT: u8 = 4;
/// Worker asks for bytes: offset (u64), length (u32, at most [`READ_MAX`]).
pub const RESP_READ: u8 = 5;

/// Writes one frame.
pub fn write_frame(w: &mut impl Write, kind: u8, body: &[u8]) -> io::Result<()> {
    let len = u32::try_from(body.len() + 1).map_err(|_| io::Error::other("frame too large"))?;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(&[kind])?;
    w.write_all(body)?;
    w.flush()
}

/// Reads one frame: its type and body. `None` at end of stream.
pub fn read_frame(r: &mut impl Read) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(io::Error::other("bad frame length"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    let kind = body.remove(0);
    Ok(Some((kind, body)))
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

/// Encodes a successful result.
pub fn encode_output(o: &Output) -> Vec<u8> {
    let mut out = Vec::with_capacity(o.thumb.len() + o.preview.len() + 128);
    out.extend_from_slice(&o.info.width.to_le_bytes());
    out.extend_from_slice(&o.info.height.to_le_bytes());
    for taken in [o.info.taken_ms, o.info.taken_utc_ms] {
        match taken {
            Some(t) => {
                out.push(1);
                out.extend_from_slice(&t.to_le_bytes());
            }
            None => out.push(0),
        }
    }
    put_bytes(&mut out, o.info.camera.as_deref().unwrap_or("").as_bytes());
    match o.info.gps {
        Some((lat, lon)) => {
            out.push(1);
            out.extend_from_slice(&lat.to_le_bytes());
            out.extend_from_slice(&lon.to_le_bytes());
        }
        None => out.push(0),
    }
    match o.info.duration_ms {
        Some(d) => {
            out.push(1);
            out.extend_from_slice(&d.to_le_bytes());
        }
        None => out.push(0),
    }
    put_bytes(&mut out, &o.thumbhash);
    put_bytes(&mut out, &o.thumb);
    put_bytes(&mut out, &o.preview);
    out
}

struct Cur<'a>(&'a [u8]);

impl Cur<'_> {
    fn take(&mut self, n: usize) -> io::Result<&[u8]> {
        if self.0.len() < n {
            return Err(io::Error::other("truncated response"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn i64(&mut self) -> io::Result<i64> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn f64(&mut self) -> io::Result<f64> {
        Ok(f64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn bytes(&mut self) -> io::Result<Vec<u8>> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }
}

/// Decodes a successful result. The worker is not trusted: every field is
/// bounds-checked.
pub fn decode_output(body: &[u8]) -> io::Result<Output> {
    let mut c = Cur(body);
    let width = c.u32()?;
    let height = c.u32()?;
    let taken_ms = if c.u8()? == 1 { Some(c.i64()?) } else { None };
    let taken_utc_ms = if c.u8()? == 1 { Some(c.i64()?) } else { None };
    let camera = String::from_utf8(c.bytes()?).map_err(|_| io::Error::other("camera not UTF-8"))?;
    let gps = if c.u8()? == 1 {
        Some((c.f64()?, c.f64()?))
    } else {
        None
    };
    let duration_ms = if c.u8()? == 1 { Some(c.i64()?) } else { None };
    let thumbhash = c.bytes()?;
    let thumb = c.bytes()?;
    let preview = c.bytes()?;
    if !c.0.is_empty() || thumbhash.len() > 64 || camera.len() > 400 {
        return Err(io::Error::other("bad response"));
    }
    let gps = gps.filter(|(a, b)| a.is_finite() && b.is_finite() && a.abs() <= 90.0 && b.abs() <= 180.0);
    Ok(Output {
        info: ImageInfo {
            width,
            height,
            taken_ms,
            taken_utc_ms,
            camera: (!camera.is_empty()).then_some(camera),
            gps,
            duration_ms: duration_ms.filter(|d| *d >= 0),
        },
        thumbhash,
        thumb,
        preview,
    })
}

/// Encodes an error result.
pub fn encode_error(e: &ProcessError) -> (u8, Vec<u8>) {
    match e {
        ProcessError::Unsupported => (RESP_UNSUPPORTED, Vec::new()),
        ProcessError::TooLarge => (RESP_TOO_LARGE, Vec::new()),
        ProcessError::Malformed(m) => (RESP_MALFORMED, m.as_bytes().to_vec()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_truncation() {
        let o = Output {
            info: ImageInfo {
                width: 4,
                height: 3,
                taken_ms: Some(-5),
                taken_utc_ms: Some(7),
                camera: Some("Pixel 9".into()),
                gps: Some((41.0, 29.0)),
                duration_ms: Some(12_345),
            },
            thumbhash: vec![1, 2, 3],
            thumb: vec![9; 100],
            preview: vec![8; 1000],
        };
        let e = encode_output(&o);
        assert_eq!(decode_output(&e).unwrap(), o);
        for cut in 0..e.len() {
            assert!(decode_output(&e[..cut]).is_err(), "cut {cut}");
        }
        let mut buf = Vec::new();
        write_frame(&mut buf, REQ_IMAGE, b"abc").unwrap();
        let mut r = std::io::Cursor::new(buf);
        assert_eq!(read_frame(&mut r).unwrap(), Some((REQ_IMAGE, b"abc".to_vec())));
        assert_eq!(read_frame(&mut r).unwrap(), None);
    }
}
