//! Any bytes as a photo: the processor must return Ok or an error, never
//! panic, and its output must stay bounded.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(out) = kerosene_media::process_image(data) {
        assert!(out.thumbhash.len() <= 64);
        assert!(out.info.width > 0 && out.info.height > 0);
    }
});
