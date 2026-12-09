//! Camera RAW through LibRaw: demosaicing, the embedded preview, metadata,
//! orientation, and C code that stays inside the sandboxed worker.
//! The DNG files are built by `common/dng.rs`.
#![cfg(feature = "raw")]

use std::time::Duration;

use kerosene_media::{MediaWorker, ProcessError, WorkError, WorkerCommand, process_image};

mod common {
    pub mod dng;
}
use common::dng::{TEST, dng_raw_only, dng_with_preview};

fn worker() -> MediaWorker {
    MediaWorker::new(
        WorkerCommand {
            program: env!("CARGO_BIN_EXE_kerosene-media-worker").into(),
            args: vec!["--allow-unlocked-memory".into()],
        },
        Duration::from_secs(30),
    )
}

fn mean(img: &image::RgbImage, x0: u32, y0: u32, x1: u32, y1: u32) -> [u32; 3] {
    let mut sum = [0u64; 3];
    for y in y0..y1 {
        for x in x0..x1 {
            let p = img.get_pixel(x, y);
            for c in 0..3 {
                sum[c] += u64::from(p[c]);
            }
        }
    }
    let n = u64::from((x1 - x0) * (y1 - y0));
    sum.map(|s| (s / n) as u32)
}

const TAKEN: Option<i64> = Some(1_614_834_367_000); // 2021-03-04 05:06:07

#[test]
fn demosaic_colour_metadata_and_rotation() {
    // 400 x 300 sensor, Orientation 6: shown as 300 x 400, the red half on top.
    let file = dng_raw_only(400, 300, 6, &TEST);
    let decoded = kerosene_media::raw::decode(&file, 200_000_000).unwrap();
    assert!(!decoded.embedded, "no preview in this file: demosaiced");
    let out = process_image(&file).unwrap();
    assert_eq!((out.info.width, out.info.height), (300, 400));
    assert_eq!(out.info.camera.as_deref(), Some("Kerosene TestCam"));
    assert_eq!(out.info.taken_ms, TAKEN);
    let p = image::load_from_memory(&out.preview).unwrap().to_rgb8();
    assert_eq!(p.dimensions(), (300, 400));
    let top = mean(&p, 20, 20, 280, 180);
    let bottom = mean(&p, 20, 220, 280, 380);
    assert!(top[0] > top[2] + 60, "top is red: {top:?}");
    assert!(bottom[2] > bottom[0] + 60, "bottom is blue: {bottom:?}");
}

#[test]
fn large_sensor_is_demosaiced_at_half_size_and_reports_full_size() {
    let file = dng_raw_only(4000, 2400, 1, &TEST);
    let decoded = kerosene_media::raw::decode(&file, 200_000_000).unwrap();
    assert_eq!(decoded.rgba.dimensions(), (2000, 1200), "half size");
    assert_eq!(decoded.size, (4000, 2400));
    let out = process_image(&file).unwrap();
    assert_eq!((out.info.width, out.info.height), (4000, 2400));
    let p = image::load_from_memory(&out.preview).unwrap();
    assert_eq!((p.width(), p.height()), (1920, 1152));
}

#[test]
fn embedded_preview_is_used_when_large_enough() {
    let file = dng_with_preview(400, 300, 2400, 1800, &TEST);
    let decoded = kerosene_media::raw::decode(&file, 200_000_000).unwrap();
    assert!(decoded.embedded, "the 2400 px JPEG preview");
    let out = process_image(&file).unwrap();
    assert_eq!((out.info.width, out.info.height), (400, 300), "the sensor's size");
    assert_eq!(out.info.camera.as_deref(), Some("Kerosene TestCam"));
    assert_eq!(out.info.taken_ms, TAKEN);
    let p = image::load_from_memory(&out.preview).unwrap().to_rgb8();
    let m = mean(&p, 0, 0, p.width(), p.height());
    assert!(
        m[1] > 150 && m[0] < 90,
        "the green preview, not the mosaic: {m:?}"
    );

    // A preview smaller than the sensor's 1920 px target is not enough.
    let file = dng_with_preview(4000, 2400, 640, 384, &TEST);
    let decoded = kerosene_media::raw::decode(&file, 200_000_000).unwrap();
    assert!(!decoded.embedded);
}

#[test]
fn not_raw() {
    // Broken TIFF and RAF headers: LibRaw rejects them.
    assert!(process_image(b"II*\0 not a tiff at all").is_err());
    assert!(process_image(b"FUJIFILMCCD-RAW 0201").is_err());
    assert_eq!(
        process_image(b"just some text, not an image"),
        Err(ProcessError::Unsupported)
    );
}

#[test]
fn raw_in_the_sandbox() {
    let mut w = worker();
    let out = w.process_image(&dng_raw_only(4000, 2400, 6, &TEST)).unwrap();
    assert_eq!((out.info.width, out.info.height), (2400, 4000));
    let out = w
        .process_image(&dng_with_preview(400, 300, 2400, 1800, &TEST))
        .unwrap();
    assert_eq!(out.info.taken_ms, TAKEN);
    assert_eq!(w.spawned, 1, "no crash, no restart");
}

/// Mutated DNGs through the real worker: LibRaw is C++ with a long list of
/// CVEs, so this is where containment matters. FUZZ_CASES sets the count.
#[test]
fn mutated_raw_never_hurts_the_parent() {
    let cases: u64 = std::env::var("FUZZ_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300);
    let seeds = [
        dng_raw_only(96, 64, 6, &TEST),
        dng_with_preview(96, 64, 160, 120, &TEST),
    ];
    let mut w = worker();
    let mut state = 0x6a09_e667_f3bc_c908u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let (mut ok, mut rejected, mut crashed, mut timeouts) = (0, 0, 0, 0);
    for i in 0..cases {
        let mut input = seeds[i as usize % 2].clone();
        // Mutations aimed at the TIFF structure (the first bytes and the
        // IFDs at the end) as well as anywhere.
        for _ in 0..1 + next() % 8 {
            let j = match next() % 3 {
                0 => (next() as usize) % 64.min(input.len()),
                1 => input.len() - 1 - (next() as usize) % 600.min(input.len()),
                _ => (next() as usize) % input.len(),
            };
            input[j] = next() as u8;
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
        "{cases} mutated DNG: {ok} decoded, {rejected} rejected, {crashed} worker crashes, {timeouts} timeouts; {} workers",
        w.spawned
    );
    assert!(w.process_image(&seeds[0]).is_ok(), "pipeline works afterwards");
}
