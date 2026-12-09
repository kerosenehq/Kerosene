//! Civil dates from Unix milliseconds (UTC), without a calendar library.

/// (year, month 1-12, day 1-31, hour, minute, second) of a Unix time in
/// milliseconds, UTC. Howard Hinnant's `civil_from_days`.
pub fn civil(ms: i64) -> (i64, u32, u32, u32, u32, u32) {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, m, s) = (rem / 3600, rem % 3600 / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month as u32, day as u32, h as u32, m as u32, s as u32)
}

/// `YYYY-MM` of a Unix time in milliseconds, UTC: a timeline month.
pub fn month(ms: i64) -> String {
    let (y, m, ..) = civil(ms);
    format!("{y:04}-{m:02}")
}

/// `YYYY-MM-DD` of a Unix time in milliseconds, UTC: a timeline day.
pub fn day(ms: i64) -> String {
    let (y, m, d, ..) = civil(ms);
    format!("{y:04}-{m:02}-{d:02}")
}

/// The name an earlier version of `name` gets when saved as a file:
/// `report (version 2026-11-29 14.03.07).pdf`, UTC.
pub fn version_name(name: &str, replaced_ms: i64) -> String {
    let (y, mo, d, h, mi, s) = civil(replaced_ms);
    let stamp = format!("version {y:04}-{mo:02}-{d:02} {h:02}.{mi:02}.{s:02}");
    match name.rfind('.') {
        Some(i) if i > 0 => format!("{} ({stamp}){}", &name[..i], &name[i..]),
        _ => format!("{name} ({stamp})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(civil(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(civil(1_234_567_890_000), (2009, 2, 13, 23, 31, 30));
        assert_eq!(civil(-86_400_000), (1969, 12, 31, 0, 0, 0));
        assert_eq!(civil(951_782_400_000), (2000, 2, 29, 0, 0, 0));
        assert_eq!(month(1_700_000_000_000), "2023-11");
        assert_eq!(day(1_700_000_000_000), "2023-11-14");
        assert_eq!(
            version_name("a.tar.gz", 1_234_567_890_000),
            "a.tar (version 2009-02-13 23.31.30).gz"
        );
        assert_eq!(version_name("README", 0), "README (version 1970-01-01 00.00.00)");
        assert_eq!(
            version_name(".bashrc", 0),
            ".bashrc (version 1970-01-01 00.00.00)"
        );
    }
}
