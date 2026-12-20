//! CLI tests for `kerosene import --photos` summary output, time-zone
//! reporting, UTC warning, and zero leakage of file or album names.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_kerosene");

fn scratch(name: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "cli-photos-import-{name}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_cli(data: &Path, state: &Path, tz: &str, args: &[&str]) -> (String, String) {
    let mut cmd = Command::new(BIN);
    cmd.env("TZ", tz)
        .arg("--allow-unlocked-memory")
        .arg("--data")
        .arg(data)
        .arg("--state-dir")
        .arg(state)
        .arg("--password-fd")
        .arg("0")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn kerosene");
    {
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(b"test-vault-passphrase\n").unwrap();
    }
    let out = child.wait_with_output().expect("wait kerosene");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.success(),
        "kerosene {:?} failed:\nstdout:\n{stdout}\nstderr:\n{stderr}",
        args
    );
    (stdout, stderr)
}

#[test]
fn cli_reports_counts_timezone_utc_warning_and_no_names() {
    let dir = scratch("tz-cli");
    let data = dir.join("vault");
    let state = dir.join("state");
    fs::create_dir_all(&state).unwrap();

    // Initialize a vault once.
    run_cli(&data, &state, "UTC", &["init"]);

    // 1. Plain folder import: must NOT print time-zone or UTC warning.
    let plain = dir.join("plain");
    fs::create_dir_all(&plain).unwrap();
    fs::write(
        plain.join("secret-plain-photo.jpg"),
        b"\xff\xd8\xff\xe0plain\xff\xd9",
    )
    .unwrap();
    let (out_plain, err_plain) = run_cli(
        &data,
        &state,
        "UTC",
        &["import", "--photos", plain.to_str().unwrap()],
    );
    assert!(!out_plain.contains("time zone for sidecar/CSV times"));
    assert!(!out_plain.contains("host time zone is UTC"));
    assert!(!out_plain.contains("secret-plain-photo"));
    assert!(!err_plain.contains("secret-plain-photo"));

    // 2. Takeout import under TZ=UTC: prints counts, zone line, AND UTC warning,
    //    and never leaks file or album names.
    let takeout_utc = dir.join("takeout-utc");
    let alb = takeout_utc.join("Takeout/Google Photos/SecretAlbumName");
    fs::create_dir_all(&alb).unwrap();
    fs::write(
        alb.join("metadata.json"),
        r#"{"title":"VeryPrivateAlbumTitle","access":"protected"}"#,
    )
    .unwrap();
    fs::write(
        alb.join("VeryPrivatePhotoName.jpg"),
        b"\xff\xd8\xff\xe0utc-photo\xff\xd9",
    )
    .unwrap();
    fs::write(
        alb.join("VeryPrivatePhotoName.jpg.json"),
        r#"{"title":"VeryPrivatePhotoName.jpg","description":"SuperSecretDesc","photoTakenTime":{"timestamp":"1689422400"},"favorited":true}"#,
    )
    .unwrap();

    let (out_utc, err_utc) = run_cli(
        &data,
        &state,
        "UTC",
        &["import", "--photos", takeout_utc.to_str().unwrap()],
    );
    assert!(out_utc.contains("metadata matched: 1, no metadata found: 0, duplicates merged: 0"));
    assert!(out_utc.contains("albums created: 1, album items created: 1, favorites set: 1"));
    assert!(out_utc.contains("time zone for sidecar/CSV times: UTC (UTC+00:00)"));
    assert!(out_utc.contains("TZ=Europe/Istanbul kerosene import --photos"));
    for secret in [
        "SecretAlbumName",
        "VeryPrivateAlbumTitle",
        "VeryPrivatePhotoName",
        "SuperSecretDesc",
    ] {
        assert!(!out_utc.contains(secret), "leaked {secret} to stdout");
        assert!(!err_utc.contains(secret), "leaked {secret} to stderr");
    }

    // 3. Takeout import under TZ=Europe/Berlin: prints zone line, NO UTC warning.
    let takeout_de = dir.join("takeout-berlin");
    let year = takeout_de.join("Takeout/Google Photos/Photos from 2023");
    fs::create_dir_all(&year).unwrap();
    fs::write(year.join("berlin.jpg"), b"\xff\xd8\xff\xe0berlin-photo\xff\xd9").unwrap();
    fs::write(
        year.join("berlin.jpg.json"),
        r#"{"title":"berlin.jpg","photoTakenTime":{"timestamp":"1673784000"}}"#,
    )
    .unwrap();

    let (out_de, _) = run_cli(
        &data,
        &state,
        "Europe/Berlin",
        &["import", "--photos", takeout_de.to_str().unwrap()],
    );
    assert!(out_de.contains("time zone for sidecar/CSV times:"));
    assert!(!out_de.contains("host time zone is UTC"));
}
