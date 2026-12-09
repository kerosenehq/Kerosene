//! Any bytes as a TIFF: upright RGBA of the stated size, or an error.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(px) = kerosene_probe::pixels::decode_tiff(data, 256) {
        assert!(px.width.max(px.height) <= 256 && px.width > 0 && px.height > 0);
        assert_eq!(px.data.len(), px.width as usize * px.height as usize * 4);
        if px.width <= 100 && px.height <= 100 {
            assert!(kerosene_probe::pixels::thumbhash(px.width, px.height, &px.data).is_some());
        }
    }
});
