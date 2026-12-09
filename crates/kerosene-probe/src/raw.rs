//! The JPEG preview inside a camera RAW file.
//!
//! Every RAW format keeps a camera-rendered JPEG for its own screen. This
//! finds the largest baseline or progressive one, so a browser can decode
//! it like any JPEG; the sensor data itself is never touched. Formats:
//!
//! - TIFF-based (DNG, CR2, NEF, NRW, ARW, SRF, SR2, PEF, SRW, ERF, 3FR,
//!   MEF, MOS, IIQ, KDC, DCR, FFF), ORF (`IIRO`/`IIRS`/`MMOR`) and RW2
//!   (`IIU\0`): every IFD, its chain and SubIFDs, for JPEG offset/length
//!   tags, JPEG-compressed strips and Panasonic's `JpgFromRaw`.
//! - CR3: the `PRVW` box (or `THMB` if that is all there is).
//! - RAF: the JPEG the header points to.
//!
//! X3F, CRW and MRW are not handled: those wait for `kerosene media`.

/// Where the preview sits in the file, and how to turn it upright.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Preview {
    /// Offset of the JPEG's first byte.
    pub start: usize,
    /// JPEG length in bytes.
    pub len: usize,
    /// Width and height from the JPEG's frame header.
    pub size: (u16, u16),
    /// The RAW file's EXIF orientation (1 to 8), if it states one. The
    /// preview itself is stored as the sensor saw it.
    pub orientation: Option<u8>,
}

/// Most IFDs visited in one file.
const MAX_IFDS: usize = 64;
/// Most entries read from one IFD.
const MAX_ENTRIES: usize = 1024;
/// Most bytes searched for a CR3 preview box.
const CR3_SCAN: usize = 64 * 1024 * 1024;

/// Finds the best embedded JPEG, or `None`.
pub fn preview(b: &[u8]) -> Option<Preview> {
    if b.len() > crate::MAX_INPUT || b.len() < 16 {
        return None;
    }
    if b.starts_with(b"FUJIFILMCCD-RAW ") {
        return raf(b);
    }
    if &b[4..8] == b"ftyp" && &b[8..12] == b"crx " {
        return cr3(b);
    }
    tiff(b)
}

fn check(b: &[u8], start: usize, len: usize, orientation: Option<u8>) -> Option<Preview> {
    let end = start.checked_add(len)?;
    if len < 128 || end > b.len() {
        return None;
    }
    let size = jpeg_size(&b[start..end])?;
    Some(Preview {
        start,
        len,
        size,
        orientation,
    })
}

/// Width and height of a baseline, extended or progressive JPEG. `None`
/// for anything else, including the lossless JPEG some RAWs store sensor
/// data in.
pub fn jpeg_size(j: &[u8]) -> Option<(u16, u16)> {
    if !j.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return None;
    }
    let mut i = 2;
    for _ in 0..1024 {
        if *j.get(i)? != 0xFF {
            return None;
        }
        while *j.get(i + 1)? == 0xFF {
            i += 1;
        }
        let m = j[i + 1];
        i += 2;
        if m == 0x01 || (0xD0..=0xD7).contains(&m) {
            continue;
        }
        let len = u16::from_be_bytes([*j.get(i)?, *j.get(i + 1)?]) as usize;
        if len < 2 {
            return None;
        }
        match m {
            0xC0..=0xC2 => {
                let h = u16::from_be_bytes([*j.get(i + 3)?, *j.get(i + 4)?]);
                let w = u16::from_be_bytes([*j.get(i + 5)?, *j.get(i + 6)?]);
                return (w > 0 && h > 0).then_some((w, h));
            }
            // Lossless, hierarchical and arithmetic-coded frames: not for
            // a browser.
            0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => return None,
            0xD9 | 0xDA => return None,
            _ => i += len,
        }
    }
    None
}

fn pick(best: &mut Option<Preview>, p: Option<Preview>) {
    if let Some(p) = p {
        let area = |p: &Preview| u32::from(p.size.0) * u32::from(p.size.1);
        if best.is_none_or(|b| (area(&p), p.len) > (area(&b), b.len)) {
            *best = Some(p);
        }
    }
}

fn raf(b: &[u8]) -> Option<Preview> {
    let be =
        |o: usize| -> Option<usize> { Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?) as usize) };
    let (start, len) = (be(84)?, be(88)?);
    let jpeg = b.get(start..start.checked_add(len)?)?;
    let orientation = crate::exif::read(jpeg).orientation;
    check(b, start, len, orientation)
}

fn cr3(b: &[u8]) -> Option<Preview> {
    let scan = &b[..b.len().min(CR3_SCAN)];
    let mut best = None;
    for tag in [b"PRVW", b"THMB"] {
        let mut from = 0;
        while let Some(at) = find(&scan[from..], tag).map(|i| i + from) {
            from = at + 4;
            if at < 4 {
                continue;
            }
            let size = u32::from_be_bytes(scan[at - 4..at].try_into().ok()?) as usize;
            let box_start = at - 4;
            let Some(box_end) = box_start.checked_add(size).filter(|e| *e <= b.len() && size > 8) else {
                continue;
            };
            let head_end = (at + 4 + 32).min(box_end);
            if let Some(j) = find(&b[at + 4..head_end], &[0xFF, 0xD8, 0xFF]) {
                let start = at + 4 + j;
                pick(&mut best, check(b, start, box_end - start, None));
            }
        }
        if best.is_some() {
            break;
        }
    }
    best
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[derive(Clone, Copy)]
struct Tiff<'a> {
    b: &'a [u8],
    le: bool,
}

impl Tiff<'_> {
    fn u16(&self, o: usize) -> Option<u16> {
        let x: [u8; 2] = self.b.get(o..o.checked_add(2)?)?.try_into().ok()?;
        Some(if self.le {
            u16::from_le_bytes(x)
        } else {
            u16::from_be_bytes(x)
        })
    }

    fn u32(&self, o: usize) -> Option<u32> {
        let x: [u8; 4] = self.b.get(o..o.checked_add(4)?)?.try_into().ok()?;
        Some(if self.le {
            u32::from_le_bytes(x)
        } else {
            u32::from_be_bytes(x)
        })
    }

    /// The first value of an entry at `e` (SHORT or LONG), and its count.
    fn value(&self, e: usize) -> Option<(u32, u32)> {
        let typ = self.u16(e + 2)?;
        let count = self.u32(e + 4)?;
        let v = match typ {
            3 if count <= 2 => u32::from(self.u16(e + 8)?),
            3 => u32::from(self.u16(self.u32(e + 8)? as usize)?),
            4 | 13 if count <= 1 => self.u32(e + 8)?,
            4 | 13 => self.u32(self.u32(e + 8)? as usize)?,
            // UNDEFINED / BYTE blobs (RW2 JpgFromRaw): the offset.
            1 | 7 if count > 4 => self.u32(e + 8)?,
            _ => return None,
        };
        Some((v, count))
    }

    /// Every LONG or IFD value of an entry (SubIFDs), at most 16.
    fn values(&self, e: usize) -> Vec<u32> {
        let (Some(typ), Some(count)) = (self.u16(e + 2), self.u32(e + 4)) else {
            return Vec::new();
        };
        if !matches!(typ, 4 | 13) || count == 0 {
            return Vec::new();
        }
        let count = count.min(16) as usize;
        if count == 1 {
            return self.u32(e + 8).into_iter().collect();
        }
        let Some(at) = self.u32(e + 8) else {
            return Vec::new();
        };
        (0..count).filter_map(|i| self.u32(at as usize + 4 * i)).collect()
    }
}

fn tiff(b: &[u8]) -> Option<Preview> {
    let le = match &b[..4] {
        b"II*\0" | b"IIRO" | b"IIRS" | b"IIU\0" => true,
        b"MM\0*" | b"MMOR" => false,
        _ => return None,
    };
    let t = Tiff { b, le };
    let ifd0 = t.u32(4)? as usize;
    let mut queue = vec![ifd0];
    let mut seen = Vec::new();
    let mut best = None;
    let mut orientation = None;
    while let Some(ifd) = queue.pop() {
        if seen.len() >= MAX_IFDS || seen.contains(&ifd) || ifd < 8 {
            continue;
        }
        seen.push(ifd);
        let Some(n) = t.u16(ifd) else { continue };
        let n = (n as usize).min(MAX_ENTRIES);
        let (mut jpeg_at, mut jpeg_len) = (None, None);
        let (mut compression, mut strip_at, mut strip_len) = (None, None, None);
        for k in 0..n {
            let e = ifd + 2 + 12 * k;
            let Some(tag) = t.u16(e) else { break };
            match tag {
                0x0201 => jpeg_at = t.value(e).map(|v| v.0),
                0x0202 => jpeg_len = t.value(e).map(|v| v.0),
                0x0103 => compression = t.value(e).map(|v| v.0),
                0x0111 => strip_at = t.value(e).filter(|v| v.1 == 1).map(|v| v.0),
                0x0117 => strip_len = t.value(e).filter(|v| v.1 == 1).map(|v| v.0),
                0x0112 if ifd == ifd0 => {
                    orientation = t
                        .value(e)
                        .map(|v| v.0)
                        .filter(|o| (1..=8).contains(o))
                        .map(|o| o as u8)
                }
                // Panasonic RW2: the JPEG as one UNDEFINED value.
                0x002E if b[..4] == *b"IIU\0" => {
                    if let Some((at, count)) = t.value(e) {
                        pick(&mut best, check(b, at as usize, count as usize, None));
                    }
                }
                0x014A => queue.extend(t.values(e).into_iter().map(|v| v as usize)),
                _ => {}
            }
        }
        if let (Some(at), Some(len)) = (jpeg_at, jpeg_len) {
            pick(&mut best, check(b, at as usize, len as usize, None));
        }
        if let (Some(6 | 7 | 99), Some(at), Some(len)) = (compression, strip_at, strip_len) {
            pick(&mut best, check(b, at as usize, len as usize, None));
        }
        if let Some(next) = t.u32(ifd + 2 + 12 * n).filter(|x| *x != 0) {
            queue.push(next as usize);
        }
    }
    best.map(|p| Preview { orientation, ..p })
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn tiny_jpeg(w: u32, h: u32) -> Vec<u8> {
        let img = image::RgbImage::from_fn(w, h, |x, y| image::Rgb([x as u8, y as u8, 7]));
        let mut out = Vec::new();
        image::DynamicImage::ImageRgb8(img)
            .write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Jpeg)
            .unwrap();
        out
    }

    /// A little-endian TIFF-style RAW: IFD0 with a small JPEG through
    /// offset/length tags and Orientation 8, and a SubIFD with a bigger
    /// JPEG as a JPEG-compressed strip.
    fn fake_dng(small: &[u8], big: &[u8]) -> Vec<u8> {
        let mut t = b"II*\0".to_vec();
        t.extend_from_slice(&8u32.to_le_bytes());
        let ifd0 = 8usize;
        let ifd0_len = 2 + 12 * 4 + 4;
        let sub = ifd0 + ifd0_len;
        let sub_len = 2 + 12 * 3 + 4;
        let small_at = sub + sub_len;
        let big_at = small_at + small.len();
        let e = |t: &mut Vec<u8>, tag: u16, typ: u16, count: u32, val: u32| {
            t.extend_from_slice(&tag.to_le_bytes());
            t.extend_from_slice(&typ.to_le_bytes());
            t.extend_from_slice(&count.to_le_bytes());
            t.extend_from_slice(&val.to_le_bytes());
        };
        t.extend_from_slice(&4u16.to_le_bytes());
        e(&mut t, 0x0112, 3, 1, 8);
        e(&mut t, 0x014A, 4, 1, sub as u32);
        e(&mut t, 0x0201, 4, 1, small_at as u32);
        e(&mut t, 0x0202, 4, 1, small.len() as u32);
        t.extend_from_slice(&0u32.to_le_bytes());
        t.extend_from_slice(&3u16.to_le_bytes());
        e(&mut t, 0x0103, 3, 1, 7);
        e(&mut t, 0x0111, 4, 1, big_at as u32);
        e(&mut t, 0x0117, 4, 1, big.len() as u32);
        t.extend_from_slice(&0u32.to_le_bytes());
        t.extend_from_slice(small);
        t.extend_from_slice(big);
        t
    }

    #[test]
    fn tiff_based_raw_gives_the_largest_preview() {
        let (small, big) = (tiny_jpeg(160, 120), tiny_jpeg(640, 480));
        let raw = fake_dng(&small, &big);
        let p = preview(&raw).unwrap();
        assert_eq!(p.size, (640, 480));
        assert_eq!(&raw[p.start..p.start + p.len], &big[..]);
        assert_eq!(p.orientation, Some(8));
        // A lossless-JPEG strip (SOF3) is sensor data, not a preview.
        let mut lossless = big.clone();
        let sof = lossless.windows(2).position(|w| w == [0xFF, 0xC0]).unwrap();
        lossless[sof + 1] = 0xC3;
        let p = preview(&fake_dng(&small, &lossless)).unwrap();
        assert_eq!(p.size, (160, 120));
    }

    #[test]
    fn raf_and_cr3() {
        let jpeg = tiny_jpeg(300, 200);
        let mut raf = b"FUJIFILMCCD-RAW 0201FF383501".to_vec();
        raf.resize(100, 0);
        raf[84..88].copy_from_slice(&100u32.to_be_bytes());
        raf[88..92].copy_from_slice(&(jpeg.len() as u32).to_be_bytes());
        raf.extend_from_slice(&jpeg);
        assert_eq!(preview(&raf).unwrap().size, (300, 200));

        let mut cr3 = Vec::new();
        cr3.extend_from_slice(&24u32.to_be_bytes());
        cr3.extend_from_slice(b"ftypcrx \0\0\0\x01crx isom");
        let prvw_len = 8 + 16 + jpeg.len();
        let uuid_len = 8 + 16 + 8 + prvw_len;
        cr3.extend_from_slice(&(uuid_len as u32).to_be_bytes());
        cr3.extend_from_slice(b"uuid");
        cr3.extend_from_slice(&[0xea; 16]);
        cr3.extend_from_slice(&[0; 8]);
        cr3.extend_from_slice(&(prvw_len as u32).to_be_bytes());
        cr3.extend_from_slice(b"PRVW");
        cr3.extend_from_slice(&[0, 0, 0, 0, 0, 1, 1, 44, 0, 200, 0, 1, 0, 0, 0, 0]);
        cr3.extend_from_slice(&jpeg);
        let p = preview(&cr3).unwrap();
        assert_eq!(p.size, (300, 200));
        assert_eq!(&cr3[p.start..p.start + p.len], &jpeg[..]);
    }

    #[test]
    fn junk_and_loops_are_refused() {
        assert_eq!(preview(b""), None);
        assert_eq!(preview(&[0u8; 64]), None);
        // An IFD whose next pointer is itself.
        let mut t = b"II*\0\x08\0\0\0\x00\0\x08\0\0\0".to_vec();
        t.resize(64, 0);
        assert_eq!(preview(&t), None);
    }
}
