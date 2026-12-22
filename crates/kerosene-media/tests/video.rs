//! Video posters through the sandboxed worker, with the file served range
//! by range. Test videos are made with the `ffmpeg` command-line tool.
#![cfg(feature = "video")]

use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use kerosene_media::{MediaWorker, Output, WorkError, WorkerCommand};

fn worker() -> MediaWorker {
    MediaWorker::new(
        WorkerCommand {
            program: env!("CARGO_BIN_EXE_kerosene-media-worker").into(),
            args: vec!["--allow-unlocked-memory".into()],
        },
        Duration::from_secs(30),
    )
}

/// An H.264 encoder this ffmpeg has: Fedora's ffmpeg-free ships only
/// OpenH264, Debian and Ubuntu have x264.
fn h264() -> &'static str {
    static ENC: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    ENC.get_or_init(|| {
        let out = Command::new("ffmpeg")
            .args(["-hide_banner", "-encoders"])
            .output()
            .expect("ffmpeg (the command-line tool) is needed to make test videos");
        let list = String::from_utf8_lossy(&out.stdout);
        ["libopenh264", "libx264"]
            .into_iter()
            .find(|e| list.contains(e))
            .expect("ffmpeg has no H.264 encoder (libopenh264 or libx264)")
    })
}

/// Runs ffmpeg with a synthetic source and returns the file.
fn make(name: &str, input_opts: &[&str], output_opts: &[&str]) -> Vec<u8> {
    let dir = std::env::temp_dir().join(format!("kerosene-video-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out: PathBuf = dir.join(name);
    let status = Command::new("ffmpeg")
        .args(["-hide_banner", "-loglevel", "error", "-y"])
        .args(input_opts)
        .args(output_opts)
        .arg(&out)
        .status()
        .expect("ffmpeg (the command-line tool) is needed to make test videos");
    assert!(status.success(), "ffmpeg failed for {name}");
    let bytes = std::fs::read(&out).unwrap();
    std::fs::remove_file(&out).unwrap();
    bytes
}

fn serve(w: &mut MediaWorker, file: &[u8]) -> Result<Output, WorkError> {
    let mut scratch = vec![0u8; kerosene_media::protocol::READ_MAX];
    w.process_video(file.len() as u64, &mut scratch, &mut |off, buf| {
        let start = (off as usize).min(file.len());
        let n = buf.len().min(file.len() - start);
        buf[..n].copy_from_slice(&file[start..start + n]);
        Ok(n)
    })
}

#[test]
fn webm_vp9_poster_duration_and_date() {
    let file = make(
        "a.webm",
        &["-f", "lavfi", "-i", "testsrc2=size=640x360:rate=25:duration=3"],
        &[
            "-c:v",
            "libvpx-vp9",
            "-b:v",
            "300k",
            "-metadata",
            "creation_time=2023-05-06T07:08:09.000000Z",
        ],
    );
    let mut w = worker();
    let out = serve(&mut w, &file).unwrap();
    assert_eq!((out.info.width, out.info.height), (640, 360));
    let d = out.info.duration_ms.unwrap();
    assert!((2900..=3100).contains(&d), "duration {d}");
    assert_eq!(out.info.taken_ms, None, "WebM stores UTC only");
    assert_eq!(out.info.taken_utc_ms, Some(1_683_356_889_000));
    let t = image::load_from_memory(&out.thumb).unwrap();
    assert_eq!((t.width(), t.height()), (569, 320));
    assert!(!out.thumbhash.is_empty());
}

/// A phone-style MP4: H.264 through OpenH264, recorded rotated, with
/// Apple's local creation date, camera and location, index at the end.
/// Only part of the file is read.
#[test]
fn rotated_phone_mp4_reads_only_what_it_needs() {
    let file = make(
        "b.mp4",
        &[
            "-display_rotation",
            "90",
            "-f",
            "lavfi",
            "-i",
            "testsrc2=size=480x270:rate=30:duration=20",
        ],
        &[
            "-c:v",
            h264(),
            "-b:v",
            "4M",
            "-movflags",
            "use_metadata_tags",
            "-metadata",
            "com.apple.quicktime.creationdate=2024-07-01T12:20:30+0200",
            "-metadata",
            "com.apple.quicktime.make=Apple",
            "-metadata",
            "com.apple.quicktime.model=iPhone 15",
            "-metadata",
            "com.apple.quicktime.location.ISO6709=+52.3700+004.8900+000.000/",
        ],
    );
    let mut w = worker();
    let out = serve(&mut w, &file).unwrap();
    assert_eq!(
        (out.info.width, out.info.height),
        (270, 480),
        "upright after rotation"
    );
    assert_eq!(
        out.info.taken_ms,
        Some(1_719_836_430_000),
        "local wall-clock time, like EXIF"
    );
    assert_eq!(out.info.camera.as_deref(), Some("Apple iPhone 15"));
    assert_eq!(out.info.gps, Some((52.37, 4.89)));
    println!("read {} of {} bytes", w.last_video_read, file.len());
    assert!(
        w.last_video_read < file.len() as u64 / 3,
        "read {} of {}",
        w.last_video_read,
        file.len()
    );
}

/// Matroska (.mkv) and 3GPP (.3gp, older phones): FFmpeg reads both
/// containers already; these check they pass the whitelist end to end.
#[test]
fn mkv_and_3gp_posters() {
    for (name, extra) in [("d.mkv", &[][..]), ("e.3gp", &["-f", "3gp"][..])] {
        let mut opts = vec![
            "-c:v",
            h264(),
            "-metadata",
            "creation_time=2022-01-02T03:04:05.000000Z",
        ];
        opts.extend_from_slice(extra);
        let file = make(
            name,
            &["-f", "lavfi", "-i", "testsrc2=size=352x288:rate=15:duration=2"],
            &opts,
        );
        let mut w = worker();
        let out = serve(&mut w, &file).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!((out.info.width, out.info.height), (352, 288), "{name}");
        let d = out.info.duration_ms.unwrap();
        assert!((1900..=2100).contains(&d), "{name}: duration {d}");
        assert_eq!(out.info.taken_ms, None, "{name}: UTC only");
        assert_eq!(out.info.taken_utc_ms, Some(1_641_092_645_000), "{name}");
        assert!(!out.thumbhash.is_empty());
    }
}

#[test]
fn other_containers_are_unsupported() {
    let file = make(
        "c.avi",
        &["-f", "lavfi", "-i", "testsrc2=size=160x120:duration=1"],
        &["-c:v", "mpeg4"],
    );
    let mut w = worker();
    assert_eq!(serve(&mut w, &file).err(), Some(WorkError::Unsupported));
    assert_eq!(
        serve(&mut w, b"not a video at all").err(),
        Some(WorkError::Unsupported)
    );
    assert_eq!(serve(&mut w, b"").err(), Some(WorkError::Unsupported));
    assert_eq!(w.spawned, 1, "no crash");
}

/// Mutated MP4 and WebM through the real worker. FUZZ_CASES sets the count.
#[test]
fn mutated_videos_never_hurt_the_parent() {
    let cases: u64 = std::env::var("FUZZ_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200);
    let seeds = [
        make(
            "s.mp4",
            &["-f", "lavfi", "-i", "testsrc2=size=96x64:rate=10:duration=1"],
            &["-c:v", h264()],
        ),
        make(
            "s.webm",
            &["-f", "lavfi", "-i", "testsrc2=size=96x64:rate=10:duration=1"],
            &["-c:v", "libvpx"],
        ),
    ];
    let mut w = worker();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let (mut ok, mut rejected, mut crashed, mut timeouts) = (0, 0, 0, 0);
    for i in 0..cases {
        let mut input = seeds[i as usize % 2].clone();
        for _ in 0..1 + next() % 8 {
            let j = (next() as usize) % input.len();
            input[j] = next() as u8;
        }
        if next() % 4 == 0 {
            input.truncate((next() as usize) % input.len());
        }
        match serve(&mut w, &input) {
            Ok(_) => ok += 1,
            Err(WorkError::Unsupported | WorkError::Malformed(_) | WorkError::TooLarge) => rejected += 1,
            Err(WorkError::Crashed) => crashed += 1,
            Err(WorkError::Timeout) => timeouts += 1,
            Err(WorkError::Spawn(e)) => panic!("{e}"),
        }
    }
    println!(
        "{cases} mutated videos: {ok} decoded, {rejected} rejected, {crashed} worker crashes, {timeouts} timeouts; {} workers",
        w.spawned
    );
    assert!(serve(&mut w, &seeds[0]).is_ok(), "pipeline works afterwards");
}
