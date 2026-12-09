//! Plain TIFF (scans, exports from photo editors) through the image crate's
//! decoder, in process and in the sandboxed worker. TIFF-based camera RAW
//! goes to LibRaw first; an ordinary TIFF that LibRaw does not take must
//! still decode, with its colours where they were.

use std::io::Cursor;
use std::time::Duration;

use image::{DynamicImage, ImageFormat, Rgb, Rgba};
use kerosene_media::{MediaWorker, WorkerCommand, process_image};

fn worker() -> MediaWorker {
    MediaWorker::new(
        WorkerCommand {
            program: env!("CARGO_BIN_EXE_kerosene-media-worker").into(),
            args: vec!["--allow-unlocked-memory".into()],
        },
        Duration::from_secs(30),
    )
}

fn tiff(img: DynamicImage) -> Vec<u8> {
    let mut out = Vec::new();
    img.write_to(&mut Cursor::new(&mut out), ImageFormat::Tiff)
        .unwrap();
    out
}

/// Left half red, right half blue.
fn halves(w: u32, h: u32) -> image::RgbImage {
    image::RgbImage::from_fn(w, h, |x, _| {
        if x < w / 2 {
            Rgb([220, 30, 30])
        } else {
            Rgb([30, 30, 220])
        }
    })
}

/// The preview's mean colour over a box well inside one half.
fn mean(preview: &[u8], left: bool) -> [u32; 3] {
    let img = image::load_from_memory(preview).unwrap().to_rgb8();
    let (w, h) = img.dimensions();
    let x0 = if left { w / 8 } else { w * 5 / 8 };
    let mut sum = [0u64; 3];
    let mut n = 0u64;
    for y in h / 4..h * 3 / 4 {
        for x in x0..x0 + w / 4 {
            for (c, v) in img.get_pixel(x, y).0.iter().enumerate() {
                sum[c] += u64::from(*v);
            }
            n += 1;
        }
    }
    sum.map(|s| (s / n) as u32)
}

fn red(c: [u32; 3]) -> bool {
    c[0] > 180 && c[1] < 70 && c[2] < 70
}
fn blue(c: [u32; 3]) -> bool {
    c[2] > 180 && c[0] < 70 && c[1] < 70
}

#[test]
fn rgb8_tiff_in_process_and_in_the_worker() {
    let file = tiff(DynamicImage::ImageRgb8(halves(1200, 800)));
    let local = process_image(&file).unwrap();
    let mut w = worker();
    let remote = w.process_image(&file).unwrap();
    for out in [&local, &remote] {
        assert_eq!((out.info.width, out.info.height), (1200, 800));
        assert!(red(mean(&out.preview, true)) && blue(mean(&out.preview, false)));
        let t = image::load_from_memory(&out.thumb).unwrap();
        assert_eq!(t.height(), 320);
        assert!(!out.thumbhash.is_empty());
    }
    assert_eq!(w.spawned, 1);
}

#[test]
fn sixteen_bit_alpha_and_grey_tiffs() {
    let rgb = halves(600, 400);
    let rgba16 = image::ImageBuffer::from_fn(600, 400, |x, y| {
        let p = rgb.get_pixel(x, y).0.map(|v| u16::from(v) * 257);
        Rgba([p[0], p[1], p[2], 65535])
    });
    let out = process_image(&tiff(DynamicImage::ImageRgba16(rgba16))).unwrap();
    assert_eq!((out.info.width, out.info.height), (600, 400));
    assert!(red(mean(&out.preview, true)) && blue(mean(&out.preview, false)));

    let grey = image::GrayImage::from_fn(300, 200, |x, _| image::Luma([if x < 150 { 20 } else { 235 }]));
    let out = process_image(&tiff(DynamicImage::ImageLuma8(grey))).unwrap();
    assert_eq!((out.info.width, out.info.height), (300, 200));
    let (l, r) = (mean(&out.preview, true), mean(&out.preview, false));
    assert!(l[0] < 60 && r[0] > 200, "{l:?} {r:?}");
}

#[test]
fn truncated_tiff_is_rejected_not_crashed() {
    let file = tiff(DynamicImage::ImageRgb8(halves(400, 300)));
    let mut w = worker();
    assert!(w.process_image(&file[..file.len() / 3]).is_err());
    assert!(w.process_image(&file[..12]).is_err());
    assert_eq!(w.spawned, 1, "no crash");
}

/// Mutated TIFFs through the real worker: the TIFF decoder is new to the
/// worker, so it gets the same treatment as RAW and video. FUZZ_CASES sets
/// the count. Any outcome but a hurt parent is fine; crashes cost a restart.
#[test]
fn mutated_tiffs_never_hurt_the_parent() {
    use kerosene_media::WorkError;
    let cases: u64 = std::env::var("FUZZ_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300);
    let rgba = image::RgbaImage::from_fn(48, 32, |x, y| Rgba([x as u8 * 5, y as u8 * 7, 90, 255]));
    let seeds = [
        tiff(DynamicImage::ImageRgb8(halves(64, 48))),
        tiff(DynamicImage::ImageRgba8(rgba)),
    ];
    let mut w = worker();
    let mut state = 0xbb67_ae85_84ca_a73bu64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let (mut ok, mut rejected, mut crashed, mut timeouts) = (0, 0, 0, 0);
    for i in 0..cases {
        let mut input = seeds[i as usize % 2].clone();
        // Aim at the header and the IFD (the image crate writes it at the
        // end) as well as anywhere.
        for _ in 0..1 + next() % 8 {
            let j = match next() % 3 {
                0 => (next() as usize) % 16.min(input.len()),
                1 => input.len() - 1 - (next() as usize) % 300.min(input.len()),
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
        "{cases} mutated TIFF: {ok} decoded, {rejected} rejected, {crashed} worker crashes, {timeouts} timeouts; {} workers",
        w.spawned
    );
    assert!(w.process_image(&seeds[0]).is_ok(), "pipeline works afterwards");
}
