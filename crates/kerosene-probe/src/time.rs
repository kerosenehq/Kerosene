//! Civil dates as milliseconds.

/// Civil date and time to milliseconds since 1970 (proleptic Gregorian),
/// for years 1800 to 9999.
pub fn civil_to_ms(y: i64, m: i64, d: i64, hh: i64, mm: i64, ss: i64) -> Option<i64> {
    if !(1800..=9999).contains(&y)
        || !(1..=12).contains(&m)
        || !(1..=31).contains(&d)
        || !(0..=23).contains(&hh)
        || !(0..=59).contains(&mm)
        || !(0..=60).contains(&ss)
    {
        return None;
    }
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(((days * 24 + hh) * 60 + mm) * 60_000 + ss * 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(civil_to_ms(1970, 1, 1, 0, 0, 0), Some(0));
        assert_eq!(civil_to_ms(2009, 2, 13, 23, 31, 30), Some(1_234_567_890_000));
        assert_eq!(civil_to_ms(2024, 2, 29, 12, 0, 0), Some(1_709_208_000_000));
        assert_eq!(civil_to_ms(0, 1, 1, 0, 0, 0), None);
        assert_eq!(civil_to_ms(2024, 1, 1, -1, 0, 0), None);
    }
}
