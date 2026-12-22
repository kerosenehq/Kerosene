//! Process-isolated time-zone conversion tests for Takeout and iCloud import.
//!
//! `TZ` is process-wide, so this test spawns fresh child processes with
//! `TZ=Europe/Berlin` (checking CET/CEST across a daylight-saving change) and
//! `TZ=UTC` set in the environment *before* any threads start.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use kerosene_client::time::civil;
use kerosene_crypto::{KdfParams, Password, testing};
use kerosene_vault::{ImportOptions, OpenOptions, Vault, import};

fn run_child(mode: &str, tz: &str) {
    let exe = std::env::current_exe().expect("current test binary");
    let output = Command::new(exe)
        .env("TZ", tz)
        .env("KEROSENE_TZ_CHILD", mode)
        .args(["--exact", "berlin_dst_and_utc_conversion", "--nocapture"])
        .output()
        .expect("spawn child test");
    assert!(
        output.status.success(),
        "child mode={mode} with TZ={tz} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn scratch(label: &str) -> PathBuf {
    let dir =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("photos-tz-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_dst_takeout(root: &Path) -> PathBuf {
    let year = root.join("Takeout/Google Photos/Photos from 2023");
    fs::create_dir_all(&year).unwrap();
    // Winter: 2023-01-15 12:00:00 UTC (1673784000)
    //   Europe/Berlin (CET, UTC+1) -> 2023-01-15 13:00:00
    //   UTC                        -> 2023-01-15 12:00:00
    fs::write(year.join("winter.jpg"), b"\xff\xd8\xff\xe0winter\xff\xd9").unwrap();
    fs::write(
        year.join("winter.jpg.json"),
        r#"{"title":"winter.jpg","photoTakenTime":{"timestamp":"1673784000"}}"#,
    )
    .unwrap();
    // Summer: 2023-07-15 12:00:00 UTC (1689422400)
    //   Europe/Berlin (CEST, UTC+2) -> 2023-07-15 14:00:00
    //   UTC                         -> 2023-07-15 12:00:00
    fs::write(year.join("summer.jpg"), b"\xff\xd8\xff\xe0summer\xff\xd9").unwrap();
    fs::write(
        year.join("summer.jpg.json"),
        r#"{"title":"summer.jpg","photoTakenTime":{"timestamp":"1689422400"}}"#,
    )
    .unwrap();
    root.to_path_buf()
}

fn run_import(label: &str) -> (Vault, kerosene_vault::ImportReport) {
    let dir = scratch(label);
    let pw = Password::new("pw").unwrap();
    let kdf: KdfParams = testing::insecure_params(256, 1, 1).unwrap();
    let opts = OpenOptions {
        seen_dir: Some(dir.join("seen")),
        enforce_kdf_floor: false,
        accept_older_state: false,
    };
    let mut v = Vault::init(&dir.join("data"), &pw, kdf, &opts).unwrap().0;
    let src = make_dst_takeout(&dir.join("src"));
    let photos_root = v.tree().photos_root();
    let r = import(&mut v, &src, photos_root, ImportOptions::default(), &mut |_| {}).unwrap();
    (v, r)
}

#[test]
fn berlin_dst_and_utc_conversion() {
    match std::env::var("KEROSENE_TZ_CHILD").as_deref() {
        Ok("berlin") => {
            let (v, r) = run_import("berlin");
            let tz = r.time_zone.expect("time_zone reported");
            assert!(!tz.is_utc, "Europe/Berlin is not UTC: {tz}");

            let root = v.tree().photos_root();
            let winter = v.tree().find_child(&root, "winter.jpg").unwrap();
            let summer = v.tree().find_child(&root, "summer.jpg").unwrap();
            let winter_taken = v.tree().get(&winter).unwrap().record.taken.unwrap();
            let summer_taken = v.tree().get(&summer).unwrap().record.taken.unwrap();

            // Winter in Europe/Berlin is CET (+01:00): 12:00 UTC -> 13:00 wall clock.
            assert_eq!(civil(winter_taken), (2023, 1, 15, 13, 0, 0));
            // Summer in Europe/Berlin is CEST (+02:00): 12:00 UTC -> 14:00 wall clock.
            assert_eq!(civil(summer_taken), (2023, 7, 15, 14, 0, 0));
        }
        Ok("utc") => {
            let (v, r) = run_import("utc");
            let tz = r.time_zone.expect("time_zone reported");
            assert!(tz.is_utc, "UTC zone expected: {tz}");
            assert_eq!(tz.offset_secs, 0);

            let root = v.tree().photos_root();
            let winter = v.tree().find_child(&root, "winter.jpg").unwrap();
            let summer = v.tree().find_child(&root, "summer.jpg").unwrap();
            assert_eq!(
                civil(v.tree().get(&winter).unwrap().record.taken.unwrap()),
                (2023, 1, 15, 12, 0, 0)
            );
            assert_eq!(
                civil(v.tree().get(&summer).unwrap().record.taken.unwrap()),
                (2023, 7, 15, 12, 0, 0)
            );
        }
        _ => {
            run_child("berlin", "Europe/Berlin");
            run_child("utc", "UTC");
        }
    }
}
