//! HEIF through libheif: decoding, EXIF, and C decoders that stay inside
//! the sandboxed worker. Uses AV1-in-HEIF, which the open dav1d/aom plugins
//! decode; HEVC (most iPhone photos) needs an HEVC plugin installed.
#![cfg(feature = "heif")]

use std::time::Duration;

use kerosene_media::{MediaWorker, WorkError, WorkerCommand, process_image};
use libheif_rs::{
    Channel, ColorSpace, CompressionFormat, EncoderQuality, HeifContext, Image, LibHeif, RgbChroma,
};

fn tiff_exif(date: &str) -> Vec<u8> {
    let make = b"Kerosene\0";
    let mut date_z = date.as_bytes().to_vec();
    date_z.push(0);
    let mut t = b"II*\0".to_vec();
    t.extend_from_slice(&8u32.to_le_bytes());
    let entry = |t: &mut Vec<u8>, tag: u16, typ: u16, count: u32, value: u32| {
        t.extend_from_slice(&tag.to_le_bytes());
        t.extend_from_slice(&typ.to_le_bytes());
        t.extend_from_slice(&count.to_le_bytes());
        t.extend_from_slice(&value.to_le_bytes());
    };
    // IFD0 at 8: Make, ExifIFD pointer. ExifIFD: DateTimeOriginal.
    let exif_ifd = 8 + 2 + 2 * 12 + 4;
    let data = exif_ifd + 2 + 12 + 4;
    t.extend_from_slice(&2u16.to_le_bytes());
    entry(&mut t, 0x010F, 2, make.len() as u32, data);
    entry(&mut t, 0x8769, 4, 1, exif_ifd);
    t.extend_from_slice(&0u32.to_le_bytes());
    t.extend_from_slice(&1u16.to_le_bytes());
    entry(&mut t, 0x9003, 2, date_z.len() as u32, data + make.len() as u32);
    t.extend_from_slice(&0u32.to_le_bytes());
    t.extend_from_slice(make);
    t.extend_from_slice(&date_z);
    t
}

fn heif_av1(w: u32, h: u32) -> Vec<u8> {
    let lib = LibHeif::new();
    let mut image = Image::new(w, h, ColorSpace::Rgb(RgbChroma::Rgb)).unwrap();
    image.create_plane(Channel::Interleaved, w, h, 8).unwrap();
    {
        let planes = image.planes_mut();
        let p = planes.interleaved.unwrap();
        for y in 0..h as usize {
            for x in 0..w as usize {
                let i = y * p.stride + x * 3;
                p.data[i] = (x * 255 / w as usize) as u8;
                p.data[i + 1] = (y * 255 / h as usize) as u8;
                p.data[i + 2] = 120;
            }
        }
    }
    let mut ctx = HeifContext::new().unwrap();
    let mut encoder = lib.encoder_for_format(CompressionFormat::Av1).unwrap();
    encoder.set_quality(EncoderQuality::Lossy(60)).unwrap();
    let handle = ctx.encode_image(&image, &mut encoder, None).unwrap();
    ctx.add_exif_metadata(&handle, &tiff_exif("2022:06:01 08:30:00"))
        .unwrap();
    ctx.write_to_bytes().unwrap()
}

fn worker() -> MediaWorker {
    MediaWorker::new(
        WorkerCommand {
            program: env!("CARGO_BIN_EXE_kerosene-media-worker").into(),
            args: vec!["--allow-unlocked-memory".into()],
        },
        Duration::from_secs(30),
    )
}

#[test]
fn av1_heif_in_process_and_in_the_sandbox() {
    let file = heif_av1(640, 480);
    assert!(kerosene_media::heif::is_heif(&file));
    let out = process_image(&file).unwrap();
    assert_eq!((out.info.width, out.info.height), (640, 480));
    assert_eq!(
        out.info.taken_ms,
        Some(1_654_072_200_000),
        "EXIF date from the HEIF Exif item"
    );
    assert_eq!(out.info.camera.as_deref(), Some("Kerosene"));

    // Through the sandbox: plugins were loaded before it, threads run in it.
    let mut w = worker();
    let sandboxed = w.process_image(&file).unwrap();
    assert_eq!((sandboxed.info.width, sandboxed.info.height), (640, 480));
    let t = image::load_from_memory(&sandboxed.thumb).unwrap();
    assert_eq!((t.width(), t.height()), (427, 320));
    assert_eq!(w.spawned, 1);
}

/// Mutated HEIF through the real worker: libheif and dav1d are C code, so
/// this is where containment matters most. FUZZ_CASES sets the count.
#[test]
fn mutated_heif_never_hurts_the_parent() {
    let cases: u64 = std::env::var("FUZZ_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300);
    let seed = heif_av1(96, 64);
    let mut w = worker();
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let (mut ok, mut rejected, mut crashed, mut timeouts) = (0, 0, 0, 0);
    for _ in 0..cases {
        let mut input = seed.clone();
        for _ in 0..1 + next() % 8 {
            let i = (next() as usize) % input.len();
            input[i] = next() as u8;
        }
        if next() % 4 == 0 {
            input.truncate((next() as usize) % input.len());
        }
        match w.process_image(&input) {
            Ok(_) => ok += 1,
            Err(WorkError::Unsupported | WorkError::Malformed(_) | WorkError::TooLarge) => rejected += 1,
            Err(WorkError::Crashed) => crashed += 1,
            Err(WorkError::Timeout) => timeouts += 1,
            Err(WorkError::Spawn(e)) => panic!("{e}"),
        }
    }
    println!(
        "{cases} mutated HEIF: {ok} decoded, {rejected} rejected, {crashed} worker crashes, {timeouts} timeouts; {} workers",
        w.spawned
    );
    assert!(w.process_image(&seed).is_ok(), "pipeline works afterwards");
}
