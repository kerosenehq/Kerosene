//! A HEIF whose codec has no installed decoder (HEVC on Fedora without
//! libde265, the usual iPhone case) is "unsupported", not "malformed", so
//! the job is recorded once and not retried. libheif loads its plugins once
//! per process, so this runs alone: an AV1 file is written while the
//! plugins are loaded, then decoded after libheif restarts with an empty
//! plugin directory.
#![cfg(feature = "heif")]

use kerosene_media::{ProcessError, process_image};
use libheif_rs::{
    Channel, ColorSpace, CompressionFormat, EncoderQuality, HeifContext, Image, LibHeif, RgbChroma,
};

#[test]
fn codec_without_a_decoder_is_unsupported() {
    let file = {
        let lib = LibHeif::new();
        let mut image = Image::new(64, 64, ColorSpace::Rgb(RgbChroma::Rgb)).unwrap();
        image.create_plane(Channel::Interleaved, 64, 64, 8).unwrap();
        let mut ctx = HeifContext::new().unwrap();
        let mut encoder = lib.encoder_for_format(CompressionFormat::Av1).unwrap();
        encoder.set_quality(EncoderQuality::Lossy(50)).unwrap();
        ctx.encode_image(&image, &mut encoder, None).unwrap();
        ctx.write_to_bytes().unwrap()
        // Dropping `lib` deinitialises libheif and unloads the plugins.
    };
    let empty = std::env::temp_dir().join(format!("kerosene-no-plugins-{}", std::process::id()));
    std::fs::create_dir_all(&empty).unwrap();
    // SAFETY: single-threaded here, and the only test in this binary.
    unsafe { std::env::set_var("LIBHEIF_PLUGIN_PATH", &empty) };
    let result = process_image(&file);
    std::fs::remove_dir(&empty).unwrap();
    assert!(
        matches!(result, Err(ProcessError::Unsupported)),
        "{:?}",
        result.err()
    );
}
