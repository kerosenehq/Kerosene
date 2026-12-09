//! Builds small DNG files for tests and the canary: a Bayer mosaic whose
//! left half is red and right half blue, so colour and orientation can be
//! checked after the demosaic, optionally with a green JPEG preview.
#![allow(dead_code)]

use std::io::Cursor;

/// A minimal little-endian TIFF writer: blobs first, IFDs after.
struct Tiff(Vec<u8>);

type Entry = (u16, u16, u32, Vec<u8>);

impl Tiff {
    fn new() -> Self {
        Tiff(b"II*\0\0\0\0\0".to_vec())
    }
    fn align(&mut self) {
        if self.0.len() % 2 == 1 {
            self.0.push(0);
        }
    }
    fn blob(&mut self, data: &[u8]) -> u32 {
        self.align();
        let at = self.0.len() as u32;
        self.0.extend_from_slice(data);
        at
    }
    fn ifd(&mut self, mut entries: Vec<Entry>) -> u32 {
        entries.sort_by_key(|e| e.0);
        let entries: Vec<Entry> = entries
            .into_iter()
            .map(|(tag, typ, count, val)| {
                let val = if val.len() > 4 {
                    self.blob(&val).to_le_bytes().to_vec()
                } else {
                    let mut v = val;
                    v.resize(4, 0);
                    v
                };
                (tag, typ, count, val)
            })
            .collect();
        self.align();
        let at = self.0.len() as u32;
        self.0.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        for (tag, typ, count, val) in entries {
            self.0.extend_from_slice(&tag.to_le_bytes());
            self.0.extend_from_slice(&typ.to_le_bytes());
            self.0.extend_from_slice(&count.to_le_bytes());
            self.0.extend_from_slice(&val);
        }
        self.0.extend_from_slice(&0u32.to_le_bytes());
        at
    }
    fn finish(mut self, ifd0: u32) -> Vec<u8> {
        self.0[4..8].copy_from_slice(&ifd0.to_le_bytes());
        self.0
    }
}

fn short(tag: u16, v: &[u16]) -> Entry {
    (
        tag,
        3,
        v.len() as u32,
        v.iter().flat_map(|x| x.to_le_bytes()).collect(),
    )
}
fn long(tag: u16, v: &[u32]) -> Entry {
    (
        tag,
        4,
        v.len() as u32,
        v.iter().flat_map(|x| x.to_le_bytes()).collect(),
    )
}
fn byte(tag: u16, v: &[u8]) -> Entry {
    (tag, 1, v.len() as u32, v.to_vec())
}
fn ascii(tag: u16, s: &str) -> Entry {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    (tag, 2, v.len() as u32, v)
}
fn srational(tag: u16, v: &[(i32, i32)]) -> Entry {
    let bytes = v
        .iter()
        .flat_map(|(n, d)| [n.to_le_bytes(), d.to_le_bytes()])
        .flatten()
        .collect();
    (tag, 10, v.len() as u32, bytes)
}
fn rational(tag: u16, v: &[(u32, u32)]) -> Entry {
    let bytes = v
        .iter()
        .flat_map(|(n, d)| [n.to_le_bytes(), d.to_le_bytes()])
        .flatten()
        .collect();
    (tag, 5, v.len() as u32, bytes)
}

/// RGGB mosaic, 12-bit values in 16-bit samples: left half red, right blue.
fn mosaic(w: u32, h: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity((w * h * 2) as usize);
    for y in 0..h {
        for x in 0..w {
            let red_side = x < w / 2;
            let v: u16 = match (y % 2, x % 2) {
                (0, 0) => {
                    if red_side {
                        3500
                    } else {
                        150
                    }
                } // R
                (1, 1) => {
                    if red_side {
                        150
                    } else {
                        3500
                    }
                } // B
                _ => 300, // G
            };
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    out
}

/// Tags of a DNG raw IFD (CFA, uncompressed).
fn raw_ifd(w: u32, h: u32, strip: u32) -> Vec<Entry> {
    vec![
        long(254, &[0]),
        long(256, &[w]),
        long(257, &[h]),
        short(258, &[16]),
        short(259, &[1]),
        short(262, &[32803]),
        long(273, &[strip]),
        short(277, &[1]),
        long(278, &[h]),
        long(279, &[w * h * 2]),
        short(33421, &[2, 2]),
        byte(33422, &[0, 1, 1, 2]),
        short(50717, &[4095]),
    ]
}

/// Camera and date of the sample files.
pub struct Meta<'a> {
    pub make: &'a str,
    pub model: &'a str,
    /// EXIF "YYYY:MM:DD HH:MM:SS".
    pub date: &'a str,
}

pub const TEST: Meta = Meta {
    make: "Kerosene",
    model: "TestCam",
    date: "2021:03:04 05:06:07",
};

/// Camera tags DNG requires in IFD0.
fn camera_tags(orientation: u16, m: &Meta) -> Vec<Entry> {
    vec![
        ascii(271, m.make),
        ascii(272, m.model),
        short(274, &[orientation]),
        ascii(306, m.date),
        byte(50706, &[1, 4, 0, 0]),
        ascii(50708, &format!("{} {}", m.make, m.model)),
        srational(
            50721,
            &[
                (1, 1),
                (0, 1),
                (0, 1),
                (0, 1),
                (1, 1),
                (0, 1),
                (0, 1),
                (0, 1),
                (1, 1),
            ],
        ),
        rational(50728, &[(1, 1), (1, 1), (1, 1)]),
        short(50778, &[21]),
    ]
}

/// A DNG holding only the sensor data, in IFD0.
pub fn dng_raw_only(w: u32, h: u32, orientation: u16, m: &Meta) -> Vec<u8> {
    let mut t = Tiff::new();
    let strip = t.blob(&mosaic(w, h));
    let mut tags = raw_ifd(w, h, strip);
    tags.extend(camera_tags(orientation, m));
    let ifd0 = t.ifd(tags);
    t.finish(ifd0)
}

/// A DNG as cameras and converters write it: IFD0 is a JPEG preview, the
/// sensor data is in a SubIFD.
pub fn dng_with_preview(w: u32, h: u32, pw: u32, ph: u32, m: &Meta) -> Vec<u8> {
    let mut jpeg = Vec::new();
    image::RgbImage::from_pixel(pw, ph, image::Rgb([40, 200, 60]))
        .write_to(&mut Cursor::new(&mut jpeg), image::ImageFormat::Jpeg)
        .unwrap();
    let mut t = Tiff::new();
    let strip = t.blob(&mosaic(w, h));
    let jpeg_at = t.blob(&jpeg);
    let sub = t.ifd(raw_ifd(w, h, strip));
    let mut tags = vec![
        long(254, &[1]),
        long(256, &[pw]),
        long(257, &[ph]),
        short(258, &[8, 8, 8]),
        short(259, &[7]),
        short(262, &[6]),
        long(273, &[jpeg_at]),
        short(277, &[3]),
        long(278, &[ph]),
        long(279, &[jpeg.len() as u32]),
        long(330, &[sub]),
    ];
    tags.extend(camera_tags(1, m));
    let ifd0 = t.ifd(tags);
    t.finish(ifd0)
}
