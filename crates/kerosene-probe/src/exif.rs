//! EXIF through `kamadak-exif`: capture time, camera, position and
//! orientation, from JPEG, TIFF (and TIFF-based RAW), HEIF, PNG or WebP.

use std::io::Cursor;

use crate::time::civil_to_ms;

/// What EXIF says about a photo.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExifInfo {
    /// Capture time: the camera's wall clock read as UTC, in milliseconds.
    pub taken: Option<i64>,
    /// Camera make and model, at most 80 characters.
    pub camera: Option<String>,
    /// Latitude and longitude in units of 10^-7 degree.
    pub position: Option<(i64, i64)>,
    /// EXIF orientation, 1 to 8.
    pub orientation: Option<u8>,
}

/// Reads EXIF from a whole file or its first bytes. Anything unreadable
/// gives an empty [`ExifInfo`].
pub fn read(bytes: &[u8]) -> ExifInfo {
    if bytes.len() > crate::MAX_INPUT {
        return ExifInfo::default();
    }
    let reader = exif::Reader::new();
    let parsed = reader
        .read_from_container(&mut Cursor::new(bytes))
        .or_else(|_| reader.read_raw(bytes.to_vec()));
    match parsed {
        Ok(e) => summarize(&e),
        Err(_) => ExifInfo::default(),
    }
}

fn summarize(exif: &exif::Exif) -> ExifInfo {
    let mut info = ExifInfo::default();
    let text = |tag| {
        exif.get_field(tag, exif::In::PRIMARY)
            .and_then(|f| match &f.value {
                exif::Value::Ascii(v) => v.first().map(|b| {
                    String::from_utf8_lossy(b)
                        .trim_matches(char::from(0))
                        .trim()
                        .to_owned()
                }),
                _ => None,
            })
    };
    let date = exif
        .get_field(exif::Tag::DateTimeOriginal, exif::In::PRIMARY)
        .or_else(|| exif.get_field(exif::Tag::DateTimeDigitized, exif::In::PRIMARY))
        .or_else(|| exif.get_field(exif::Tag::DateTime, exif::In::PRIMARY));
    if let Some(f) = date
        && let exif::Value::Ascii(ref v) = f.value
        && let Some(b) = v.first()
        && let Ok(dt) = exif::DateTime::from_ascii(b)
    {
        info.taken = civil_to_ms(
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
    let camera = if make.is_empty() || model.starts_with(&make) {
        model
    } else {
        format!("{make} {model}")
    };
    let camera: String = camera
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect();
    if !camera.is_empty() {
        info.camera = Some(camera);
    }
    let coord = |val: exif::Tag, refr: exif::Tag, neg: &str| -> Option<f64> {
        let f = exif.get_field(val, exif::In::PRIMARY)?;
        let exif::Value::Rational(ref r) = f.value else {
            return None;
        };
        if r.len() < 3 || r.iter().any(|x| x.denom == 0) {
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
        && (lat, lon) != (0.0, 0.0)
    {
        info.position = Some(((lat * 1e7).round() as i64, (lon * 1e7).round() as i64));
    }
    info.orientation = exif
        .get_field(exif::Tag::Orientation, exif::In::PRIMARY)
        .and_then(|f| f.value.get_uint(0))
        .filter(|o| (1..=8).contains(o))
        .map(|o| o as u8);
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal little-endian TIFF with Make, Model, Orientation and an
    /// EXIF IFD holding DateTimeOriginal.
    pub(crate) fn tiff_exif() -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(b"II*\0");
        t.extend_from_slice(&8u32.to_le_bytes());
        // IFD0: 4 entries.
        let ifd0 = 8;
        let n = 4u16;
        let ifd0_len = 2 + 12 * n as usize + 4;
        let data = ifd0 + ifd0_len; // where out-of-line values go
        let make = b"Kero\0";
        let model = b"Kero Cam 1\0";
        let exif_ifd = data + make.len() + model.len();
        t.extend_from_slice(&n.to_le_bytes());
        let mut entry = |tag: u16, typ: u16, count: u32, val: u32| {
            t.extend_from_slice(&tag.to_le_bytes());
            t.extend_from_slice(&typ.to_le_bytes());
            t.extend_from_slice(&count.to_le_bytes());
            t.extend_from_slice(&val.to_le_bytes());
        };
        entry(0x010F, 2, make.len() as u32, data as u32);
        entry(0x0110, 2, model.len() as u32, (data + make.len()) as u32);
        entry(0x0112, 3, 1, 6);
        entry(0x8769, 4, 1, exif_ifd as u32);
        t.extend_from_slice(&0u32.to_le_bytes());
        t.extend_from_slice(make);
        t.extend_from_slice(model);
        // EXIF IFD: DateTimeOriginal.
        let date = b"2023:12:25 20:00:00\0";
        t.extend_from_slice(&1u16.to_le_bytes());
        t.extend_from_slice(&0x9003u16.to_le_bytes());
        t.extend_from_slice(&2u16.to_le_bytes());
        t.extend_from_slice(&(date.len() as u32).to_le_bytes());
        t.extend_from_slice(&((exif_ifd + 18) as u32).to_le_bytes());
        t.extend_from_slice(&0u32.to_le_bytes());
        t.extend_from_slice(date);
        t
    }

    #[test]
    fn reads_a_tiff_header() {
        let info = read(&tiff_exif());
        assert_eq!(info.camera.as_deref(), Some("Kero Cam 1"));
        assert_eq!(info.orientation, Some(6));
        assert_eq!(info.taken, civil_to_ms(2023, 12, 25, 20, 0, 0));
    }

    #[test]
    fn junk_is_empty() {
        assert_eq!(read(b""), ExifInfo::default());
        assert_eq!(read(b"\xff\xd8\xff\xe1\x00\x02"), ExifInfo::default());
    }
}
