//! Writes a test HEIF (AV1-coded, which the open dav1d/aom plugins handle)
//! with an EXIF block whose camera make is the given text.
//!
//! `sample_heif <out.heic> <YYYY:MM:DD HH:MM:SS> <make> <width> <height>`
//! Needs the `heif` feature.

use libheif_rs::{
    Channel, ColorSpace, CompressionFormat, EncoderQuality, HeifContext, Image, LibHeif, RgbChroma,
};

fn exif(date: &str, make: &str) -> Vec<u8> {
    let make: Vec<u8> = make.bytes().chain([0]).collect();
    let date: Vec<u8> = date.bytes().chain([0]).collect();
    let exif_ifd = 8 + 2 + 2 * 12 + 4u32;
    let data = exif_ifd + 2 + 12 + 4;
    let mut t = b"II*\0".to_vec();
    t.extend_from_slice(&8u32.to_le_bytes());
    let entry = |t: &mut Vec<u8>, tag: u16, typ: u16, count: u32, value: u32| {
        for b in [
            &tag.to_le_bytes()[..],
            &typ.to_le_bytes(),
            &count.to_le_bytes(),
            &value.to_le_bytes(),
        ] {
            t.extend_from_slice(b);
        }
    };
    t.extend_from_slice(&2u16.to_le_bytes());
    entry(&mut t, 0x010F, 2, make.len() as u32, data);
    entry(&mut t, 0x8769, 4, 1, exif_ifd);
    t.extend_from_slice(&0u32.to_le_bytes());
    t.extend_from_slice(&1u16.to_le_bytes());
    entry(&mut t, 0x9003, 2, date.len() as u32, data + make.len() as u32);
    t.extend_from_slice(&0u32.to_le_bytes());
    t.extend_from_slice(&make);
    t.extend_from_slice(&date);
    t
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let [_, out, date, make, w, h] = &a[..] else {
        eprintln!("usage: sample_heif <out.heic> <YYYY:MM:DD HH:MM:SS> <make> <width> <height>");
        std::process::exit(2);
    };
    let (w, h): (u32, u32) = (w.parse().unwrap(), h.parse().unwrap());
    let lib = LibHeif::new();
    let mut image = Image::new(w, h, ColorSpace::Rgb(RgbChroma::Rgb)).unwrap();
    image.create_plane(Channel::Interleaved, w, h, 8).unwrap();
    {
        let p = image.planes_mut().interleaved.unwrap();
        for y in 0..h as usize {
            for x in 0..w as usize {
                let i = y * p.stride + x * 3;
                p.data[i..i + 3].copy_from_slice(&[
                    (x * 255 / w as usize) as u8,
                    (y * 255 / h as usize) as u8,
                    160,
                ]);
            }
        }
    }
    let mut ctx = HeifContext::new().unwrap();
    let mut encoder = lib.encoder_for_format(CompressionFormat::Av1).unwrap();
    encoder.set_quality(EncoderQuality::Lossy(60)).unwrap();
    let handle = ctx.encode_image(&image, &mut encoder, None).unwrap();
    ctx.add_exif_metadata(&handle, &exif(date, make)).unwrap();
    std::fs::write(out, ctx.write_to_bytes().unwrap()).unwrap();
}
