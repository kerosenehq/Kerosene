//! Host local time-zone conversion for Takeout/iCloud UTC capture times.
//!
//! FORMAT.md field 15 (`taken`) stores local wall-clock time encoded as UTC
//! Unix milliseconds (matching EXIF `DateTimeOriginal`). Google Takeout
//! `photoTakenTime.timestamp` and iCloud `originalCreationDate` are UTC
//! instants, so we convert them once at import time using the importing
//! host's local time zone (`libc::localtime_r`, honoring `TZ`).

use core::fmt;
use std::ffi::CStr;
use std::time::{SystemTime, UNIX_EPOCH};

/// Host local time zone used to convert UTC sidecar/CSV capture times into
/// local wall-clock times (FORMAT.md field 15).
///
/// Holds only the short zone abbreviation and offset, never user data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeZoneInfo {
    abbr: [u8; 16],
    abbr_len: u8,
    /// Offset east of UTC in seconds at the time of import.
    pub offset_secs: i32,
    /// True when the host time zone is UTC (zero offset year-round).
    pub is_utc: bool,
}

impl TimeZoneInfo {
    /// Short time-zone abbreviation (for example `"CET"`, `"TRT"`, `"UTC"`).
    pub fn abbr(&self) -> &str {
        std::str::from_utf8(&self.abbr[..usize::from(self.abbr_len)]).unwrap_or("UTC")
    }

    /// Signed `±HH:MM` UTC offset string.
    pub fn offset_string(&self) -> String {
        let sign = if self.offset_secs < 0 { '-' } else { '+' };
        let abs = self.offset_secs.unsigned_abs();
        let hours = abs / 3600;
        let mins = (abs % 3600) / 60;
        format!("{sign}{hours:02}:{mins:02}")
    }
}

impl fmt::Display for TimeZoneInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (UTC{})", self.abbr(), self.offset_string())
    }
}

// SAFETY: POSIX `tzset(3)` is provided by libc on Unix targets and takes no arguments.
unsafe extern "C" {
    fn tzset();
}

/// Initializes libc's time-zone tables from `TZ` / `/etc/localtime` and
/// returns a description of the host's local time zone.
///
/// Must be called on the main thread before spawning worker threads.
pub fn init_local_zone() -> TimeZoneInfo {
    // SAFETY: Called on the calling thread before spawning worker threads;
    // tzset initializes process-wide timezone state used by localtime_r.
    unsafe {
        tzset();
    }
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    describe_zone(now_secs)
}

fn localtime_at(utc_secs: i64) -> Option<libc::tm> {
    #[allow(clippy::useless_conversion)]
    let t: libc::time_t = utc_secs.try_into().ok()?;
    // SAFETY: libc::tm is a plain C struct; zero-initialization is valid
    // before passing its pointer to localtime_r.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: `t` and `tm` are valid stack locals; tzset() has already run
    // before any worker thread started.
    let res = unsafe { libc::localtime_r(&t, &mut tm) };
    if res.is_null() { None } else { Some(tm) }
}

fn zone_abbr_from_tm(tm: &libc::tm) -> ([u8; 16], u8) {
    let mut buf = [0u8; 16];
    if tm.tm_zone.is_null() {
        buf[..3].copy_from_slice(b"UTC");
        return (buf, 3);
    }
    // SAFETY: On Linux/glibc/musl, localtime_r sets tm_zone to a static
    // NUL-terminated C string valid for the lifetime of the timezone data.
    let raw = unsafe { CStr::from_ptr(tm.tm_zone) }.to_bytes();
    let mut len = 0usize;
    for &b in raw.iter().take(buf.len()) {
        if b.is_ascii_graphic() {
            buf[len] = b;
            len += 1;
        }
    }
    if len == 0 {
        buf[..3].copy_from_slice(b"UTC");
        return (buf, 3);
    }
    (buf, len as u8)
}

fn describe_zone(now_secs: i64) -> TimeZoneInfo {
    let Some(now_tm) = localtime_at(now_secs) else {
        let mut abbr = [0u8; 16];
        abbr[..3].copy_from_slice(b"UTC");
        return TimeZoneInfo {
            abbr,
            abbr_len: 3,
            offset_secs: 0,
            is_utc: true,
        };
    };
    let (abbr, abbr_len) = zone_abbr_from_tm(&now_tm);
    let offset_secs = now_tm.tm_gmtoff as i32;
    // Check both January and July so zones like Europe/London (GMT in winter,
    // BST in summer) are not mistaken for UTC.
    let jan_off = localtime_at(1_705_276_800).map_or(offset_secs, |t| t.tm_gmtoff as i32);
    let jul_off = localtime_at(1_721_001_600).map_or(offset_secs, |t| t.tm_gmtoff as i32);
    let abbr_str = std::str::from_utf8(&abbr[..usize::from(abbr_len)]).unwrap_or("UTC");
    let is_utc =
        offset_secs == 0 && jan_off == 0 && jul_off == 0 && matches!(abbr_str, "UTC" | "UCT" | "GMT" | "Z");
    TimeZoneInfo {
        abbr,
        abbr_len,
        offset_secs,
        is_utc,
    }
}

/// Converts a UTC Unix timestamp (seconds) into local wall-clock time encoded
/// as UTC Unix milliseconds (FORMAT.md field 15), using the host's local
/// time zone rules at that instant (including historical DST).
pub fn utc_secs_to_local_wall_ms(utc_secs: i64) -> Option<i64> {
    let tm = localtime_at(utc_secs)?;
    let wall_secs = civil_to_unix_secs(
        i64::from(tm.tm_year) + 1900,
        (tm.tm_mon + 1) as u32,
        tm.tm_mday as u32,
        tm.tm_hour as u32,
        tm.tm_min as u32,
        tm.tm_sec.clamp(0, 59) as u32,
    )?;
    wall_secs.checked_mul(1000)
}

/// Years a photo can plausibly carry. An export's date outside them is
/// damaged, and far-off ones overflow here or in a client's date type.
const YEARS: std::ops::RangeInclusive<i64> = 1800..=2999;

/// Converts a Gregorian civil date/time (UTC) to Unix seconds, or `None` for
/// an invalid date or a year outside [`YEARS`].
/// Inverse of `kerosene_client::time::civil` (Howard Hinnant's `days_from_civil`).
pub(crate) fn civil_to_unix_secs(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) -> Option<i64> {
    if !YEARS.contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 59
    {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    let days = era * 146_097 + doe - 719_468;
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec))?;
    Some(secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kerosene_client::time::civil;

    #[test]
    fn civil_round_trips() {
        for &(y, mo, d, h, mi, s, want) in &[
            (1970, 1, 1, 0, 0, 0, 0i64),
            (2009, 2, 13, 23, 31, 30, 1_234_567_890),
            (1969, 12, 31, 0, 0, 0, -86_400),
            (2000, 2, 29, 0, 0, 0, 951_782_400),
            (2023, 7, 15, 14, 30, 45, 1_689_431_445),
        ] {
            let secs = civil_to_unix_secs(y, mo, d, h, mi, s).unwrap();
            assert_eq!(secs, want);
            assert_eq!(civil(secs * 1000), (y, mo, d, h, mi, s));
        }
        assert!(civil_to_unix_secs(2023, 13, 1, 0, 0, 0).is_none());
        assert!(civil_to_unix_secs(2023, 1, 1, 24, 0, 0).is_none());
        assert!(civil_to_unix_secs(i64::MIN, 1, 1, 0, 0, 0).is_none());
        assert!(civil_to_unix_secs(i64::MAX, 1, 1, 0, 0, 0).is_none());
        assert!(utc_secs_to_local_wall_ms(8_640_000_000_000).is_none());
        assert!(utc_secs_to_local_wall_ms(i64::MAX).is_none());
    }

    #[test]
    fn offset_formatting() {
        let mk = |abbr: &[u8], off: i32, is_utc: bool| {
            let mut b = [0u8; 16];
            b[..abbr.len()].copy_from_slice(abbr);
            TimeZoneInfo {
                abbr: b,
                abbr_len: abbr.len() as u8,
                offset_secs: off,
                is_utc,
            }
        };
        assert_eq!(mk(b"TRT", 10800, false).to_string(), "TRT (UTC+03:00)");
        assert_eq!(mk(b"EST", -18000, false).to_string(), "EST (UTC-05:00)");
        assert_eq!(mk(b"IST", 19800, false).to_string(), "IST (UTC+05:30)");
        assert_eq!(mk(b"UTC", 0, true).to_string(), "UTC (UTC+00:00)");
    }
}
