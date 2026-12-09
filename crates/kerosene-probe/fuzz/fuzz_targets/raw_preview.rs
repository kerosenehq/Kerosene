//! Any bytes as a camera RAW file: a preview inside the input that is a
//! baseline or progressive JPEG, or nothing.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(p) = kerosene_probe::raw::preview(data) {
        let jpeg = &data[p.start..p.start + p.len];
        assert_eq!(kerosene_probe::raw::jpeg_size(jpeg), Some(p.size));
    }
});
