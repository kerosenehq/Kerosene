//! The worker as a separate, sandboxed process: correct results, a sandbox
//! that holds, and crashes that stay inside the worker.

use std::io::Cursor;
use std::time::{Duration, Instant};

use kerosene_media::protocol::*;
use kerosene_media::{MediaWorker, WorkError, WorkerCommand};

fn worker(timeout: Duration) -> MediaWorker {
    MediaWorker::new(
        WorkerCommand {
            program: env!("CARGO_BIN_EXE_kerosene-media-worker").into(),
            args: vec!["--allow-unlocked-memory".into()],
        },
        timeout,
    )
}

fn encode(format: image::ImageFormat, w: u32, h: u32) -> Vec<u8> {
    let img = image::RgbImage::from_fn(w, h, |x, y| {
        image::Rgb([(x * 7 % 256) as u8, (y * 3 % 256) as u8, ((x ^ y) % 256) as u8])
    });
    let mut out = Vec::new();
    image::DynamicImage::ImageRgb8(img)
        .write_to(&mut Cursor::new(&mut out), format)
        .unwrap();
    out
}

#[test]
fn processes_images_through_the_pipe() {
    let mut w = worker(Duration::from_secs(30));
    for fmt in [
        image::ImageFormat::Jpeg,
        image::ImageFormat::Png,
        image::ImageFormat::Gif,
        image::ImageFormat::WebP,
    ] {
        let out = w.process_image(&encode(fmt, 900, 600)).unwrap();
        assert_eq!((out.info.width, out.info.height), (900, 600), "{fmt:?}");
        let t = image::load_from_memory(&out.thumb).unwrap();
        assert_eq!((t.width(), t.height()), (480, 320), "{fmt:?}");
    }
    assert_eq!(w.process_image(b"plain text"), Err(WorkError::Unsupported));
    assert_eq!(w.spawned, 1, "one worker served every request");
}

#[test]
fn sandbox_blocks_files_network_processes_and_signals() {
    let mut w = worker(Duration::from_secs(10));
    let (kind, report) = w.request(REQ_TEST_PROBE, b"").unwrap();
    assert_eq!(kind, RESP_REPORT);
    let report = String::from_utf8(report).unwrap();
    println!("sandbox probe: {report}");
    assert!(!report.contains("ALLOWED"), "{report}");
    assert!(
        report.contains("thread-open=E"),
        "threads run, and inside the sandbox: {report}"
    );
    for op in ["open", "create", "socket", "execve", "fork", "kill", "ptrace"] {
        assert!(report.contains(&format!("{op}=E")), "{op} not denied: {report}");
    }
}

#[test]
fn crashes_hangs_and_memory_bombs_stay_in_the_worker() {
    let good = encode(image::ImageFormat::Jpeg, 300, 200);
    let mut w = worker(Duration::from_secs(3));
    for (hook, expected) in [
        (REQ_TEST_SEGFAULT, &[WorkError::Crashed][..]),
        (REQ_TEST_ABORT, &[WorkError::Crashed]),
        // Touching 4 GiB may outlast the watchdog: killed either way.
        (REQ_TEST_ALLOC, &[WorkError::Crashed, WorkError::Timeout]),
        (REQ_TEST_SPIN, &[WorkError::Timeout]),
    ] {
        let start = Instant::now();
        let err = w.request(hook, b"").map(|_| ()).unwrap_err();
        assert!(expected.contains(&err), "hook {hook:#x}: {err:?}");
        assert!(start.elapsed() < Duration::from_secs(10));
        // The next request gets a fresh worker and succeeds.
        assert!(w.process_image(&good).is_ok(), "after hook {hook:#x}");
    }
    assert_eq!(w.spawned, 5);
}

/// Deterministic xorshift, so failures are reproducible.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut v = seed.to_vec();
    match rng.next() % 5 {
        0 => {
            for _ in 0..1 + rng.next() % 16 {
                let i = (rng.next() as usize) % v.len();
                v[i] = rng.next() as u8;
            }
        }
        1 => v.truncate((rng.next() as usize) % v.len()),
        2 => {
            // Interesting values over size fields.
            let i = (rng.next() as usize) % v.len().saturating_sub(4).max(1);
            let val: [u8; 4] =
                [[0xff; 4], [0; 4], [0x7f, 0xff, 0xff, 0xff], [0, 0, 1, 0]][(rng.next() % 4) as usize];
            for (k, b) in val.iter().enumerate() {
                if i + k < v.len() {
                    v[i + k] = *b;
                }
            }
        }
        3 => {
            let i = (rng.next() as usize) % v.len();
            let n = (rng.next() as usize) % 64;
            let chunk = v[i..(i + n).min(v.len())].to_vec();
            v.splice(i..i, chunk);
        }
        _ => {
            let a = (rng.next() as usize) % v.len();
            let b = (rng.next() as usize) % v.len();
            v.swap(a, b);
        }
    }
    v
}

/// Mutation fuzzing through the real, sandboxed worker. FUZZ_CASES sets the
/// number of inputs (default 400).
#[test]
fn mutated_media_never_hurts_the_parent() {
    let cases: u64 = std::env::var("FUZZ_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(400);
    let seeds: Vec<Vec<u8>> = [
        image::ImageFormat::Jpeg,
        image::ImageFormat::Png,
        image::ImageFormat::Gif,
        image::ImageFormat::WebP,
    ]
    .iter()
    .map(|f| encode(*f, 64, 48))
    .collect();
    let mut w = worker(Duration::from_secs(10));
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let (mut ok, mut rejected, mut crashed, mut timeouts) = (0, 0, 0, 0);
    for _ in 0..cases {
        let seed = &seeds[(rng.next() % seeds.len() as u64) as usize];
        let input = mutate(&mut rng, seed);
        match w.process_image(&input) {
            Ok(out) => {
                assert!(out.thumb.len() < 10_000_000);
                ok += 1;
            }
            Err(WorkError::Unsupported | WorkError::Malformed(_) | WorkError::TooLarge) => rejected += 1,
            Err(WorkError::Crashed) => {
                crashed += 1;
                // FUZZ_SAVE=<dir> keeps crashing inputs for investigation.
                if let Ok(dir) = std::env::var("FUZZ_SAVE") {
                    std::fs::write(format!("{dir}/crash-{crashed}.bin"), &input).unwrap();
                }
            }
            Err(WorkError::Timeout) => timeouts += 1,
            Err(WorkError::Spawn(e)) => panic!("spawn failed: {e}"),
        }
    }
    println!(
        "{cases} mutated inputs: {ok} decoded, {rejected} rejected, {crashed} worker crashes, {timeouts} timeouts; {} workers spawned",
        w.spawned
    );
    assert!(
        w.process_image(&seeds[0]).is_ok(),
        "the pipeline still works afterwards"
    );
}
