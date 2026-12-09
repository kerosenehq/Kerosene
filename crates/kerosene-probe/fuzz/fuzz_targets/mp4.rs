//! Any bytes as an MP4/MOV file and as a moov box.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let v = kerosene_probe::mp4::read(data);
    assert!(v.duration.is_none_or(|d| d < 1_000_000_000_000));
    let _ = kerosene_probe::mp4::parse_moov(data);
    let _ = kerosene_probe::mp4::box_header(data);
});
