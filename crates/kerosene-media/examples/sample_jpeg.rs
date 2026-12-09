//! Writes a test JPEG with an EXIF block (capture time, camera, orientation).
//!
//! `sample_jpeg <out.jpg> <YYYY:MM:DD HH:MM:SS> <width> <height> [orientation] [seed]`
//! `sample_jpeg --many <dir> <count> <width> <height>`: `count` photos taken
//! one every 53 minutes from 2015 on, in subfolders of 1000.

use std::io::Cursor;

fn exif(date: &str, orientation: u16) -> Vec<u8> {
    // Little-endian TIFF: IFD0 {Make, Model, Orientation, ExifIFD}, ExifIFD {DateTimeOriginal}.
    let make = b"Kerosene\0";
    let model = b"TestCam 1\0";
    let mut date_z = date.as_bytes().to_vec();
    date_z.push(0);
    let ifd0_entries = 4u16;
    let ifd0 = 8u32;
    let ifd0_size = 2 + 12 * u32::from(ifd0_entries) + 4;
    let exif_ifd = ifd0 + ifd0_size;
    let exif_size = 2 + 12 + 4;
    let data = exif_ifd + exif_size;
    let make_off = data;
    let model_off = make_off + make.len() as u32;
    let date_off = model_off + model.len() as u32;
    let mut t = Vec::new();
    t.extend_from_slice(b"II*\0");
    t.extend_from_slice(&ifd0.to_le_bytes());
    let entry = |t: &mut Vec<u8>, tag: u16, typ: u16, count: u32, value: u32| {
        t.extend_from_slice(&tag.to_le_bytes());
        t.extend_from_slice(&typ.to_le_bytes());
        t.extend_from_slice(&count.to_le_bytes());
        t.extend_from_slice(&value.to_le_bytes());
    };
    t.extend_from_slice(&ifd0_entries.to_le_bytes());
    entry(&mut t, 0x010F, 2, make.len() as u32, make_off);
    entry(&mut t, 0x0110, 2, model.len() as u32, model_off);
    entry(&mut t, 0x0112, 3, 1, u32::from(orientation));
    entry(&mut t, 0x8769, 4, 1, exif_ifd);
    t.extend_from_slice(&0u32.to_le_bytes());
    t.extend_from_slice(&1u16.to_le_bytes());
    entry(&mut t, 0x9003, 2, date_z.len() as u32, date_off);
    t.extend_from_slice(&0u32.to_le_bytes());
    t.extend_from_slice(make);
    t.extend_from_slice(model);
    t.extend_from_slice(&date_z);
    let mut seg = b"Exif\0\0".to_vec();
    seg.extend_from_slice(&t);
    seg
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a[1] == "--many" {
        let (dir, count, w, h): (&str, u32, u32, u32) = (
            &a[2],
            a[3].parse().unwrap(),
            a[4].parse().unwrap(),
            a[5].parse().unwrap(),
        );
        for i in 0..count {
            // 2015-01-01 plus 53 minutes per photo, as a civil date.
            let secs = 1_420_070_400 + i64::from(i) * 53 * 60;
            let days = secs.div_euclid(86_400);
            let rem = secs.rem_euclid(86_400);
            let (y, m, d) = civil(days);
            let date = format!(
                "{y:04}:{m:02}:{d:02} {:02}:{:02}:{:02}",
                rem / 3600,
                rem % 3600 / 60,
                rem % 60
            );
            let sub = format!("{dir}/{:03}", i / 1000);
            std::fs::create_dir_all(&sub).unwrap();
            write(&format!("{sub}/IMG_{i:06}.jpg"), &date, w, h, 1, i);
        }
        return;
    }
    let (out, date, w, h): (&str, &str, u32, u32) =
        (&a[1], &a[2], a[3].parse().unwrap(), a[4].parse().unwrap());
    let orientation: u16 = a.get(5).map_or(1, |o| o.parse().unwrap());
    let seed: u32 = a.get(6).map_or(1, |s| s.parse().unwrap());
    write(out, date, w, h, orientation, seed);
}

/// Days since 1970-01-01 to (year, month, day).
fn civil(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn write(out: &str, date: &str, w: u32, h: u32, orientation: u16, seed: u32) {
    let img = image::RgbImage::from_fn(w, h, |x, y| {
        let r = ((x * 255 / w.max(1)) + seed * 37) % 256;
        let g = ((y * 255 / h.max(1)) + seed * 91) % 256;
        image::Rgb([r as u8, g as u8, ((seed * 53) % 256) as u8])
    });
    let mut jpeg = Vec::new();
    image::DynamicImage::ImageRgb8(img)
        .write_to(&mut Cursor::new(&mut jpeg), image::ImageFormat::Jpeg)
        .unwrap();
    // Insert APP1 right after SOI.
    let app1 = exif(date, orientation);
    let mut outb = jpeg[..2].to_vec();
    outb.extend_from_slice(&[0xFF, 0xE1]);
    outb.extend_from_slice(&((app1.len() + 2) as u16).to_be_bytes());
    outb.extend_from_slice(&app1);
    outb.extend_from_slice(&jpeg[2..]);
    std::fs::write(out, outb).unwrap();
}
