//! Any bytes as EXIF in any container: a summary or nothing, never a panic.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let e = kerosene_probe::exif::read(data);
    assert!(e.camera.as_ref().is_none_or(|c| c.chars().count() <= 80));
    assert!(e.orientation.is_none_or(|o| (1..=8).contains(&o)));
});
