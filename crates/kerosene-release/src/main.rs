//! `kerosene-release`: release signing for the web app (FORMAT.md 12).
//!
//! ```text
//! kerosene-release keygen KEYFILE PUBLIC.json                      new keys (Ed25519 + ML-DSA-65 + ML-DSA-87)
//! kerosene-release add-mldsa87 OLD_KEYFILE NEW_KEYFILE PUBLIC.json keep Ed25519 + ML-DSA-65, add ML-DSA-87
//! kerosene-release sign [--v2] DIST KEYFILE VERSION                writes DIST/kerosene-manifest.json
//! kerosene-release verify DIST PUBLIC.json                         checks it against DIST, both signatures
//! ```

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::ExitCode;

use kerosene_release::{MANIFEST_PATH, PublicKeys, Result, SigningKeys, body};
use zeroize::Zeroizing;

fn write_keyfile(path: &str, seed: &[u8]) -> Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{path}: {e}"))?;
    f.write_all(seed).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    Ok(())
}

fn sign_cmd(dist: &str, keyfile: &str, version: &str, v2: bool) -> Result<()> {
    let seed = Zeroizing::new(fs::read(keyfile).map_err(|e| format!("{keyfile}: {e}"))?);
    let keys = SigningKeys::from_seeds(&seed)?;
    let b = body(Path::new(dist), version)?;
    let env = if v2 { keys.sign_v2(&b)? } else { keys.sign(&b)? };
    fs::write(Path::new(dist).join(MANIFEST_PATH), env).map_err(|e| e.to_string())?;
    let n = serde_json::from_slice::<serde_json::Value>(&b).map_err(|e| e.to_string())?["files"]
        .as_object()
        .map_or(0, |f| f.len());
    let kind = if v2 { "v2 (ML-DSA-87)" } else { "v1 (ML-DSA-65)" };
    println!("signed {n} files as version {version} ({kind})");
    Ok(())
}

fn run(args: &[String]) -> Result<()> {
    match args {
        [cmd, keyfile, public] if cmd == "keygen" => {
            let (keys, seed) = SigningKeys::generate()?;
            write_keyfile(keyfile, &seed)?;
            fs::write(public, keys.public_json() + "\n").map_err(|e| format!("{public}: {e}"))?;
            println!("secret key: {keyfile}\npublic keys: {public}");
            Ok(())
        }
        [cmd, old_keyfile, new_keyfile, public] if cmd == "add-mldsa87" => {
            let old_seed = Zeroizing::new(fs::read(old_keyfile).map_err(|e| format!("{old_keyfile}: {e}"))?);
            let (keys, seed) = SigningKeys::add_mldsa87(&old_seed)?;
            write_keyfile(new_keyfile, &seed)?;
            fs::write(public, keys.public_json() + "\n").map_err(|e| format!("{public}: {e}"))?;
            println!("secret key: {new_keyfile}\npublic keys: {public}");
            Ok(())
        }
        [cmd, dist, keyfile, version] if cmd == "sign" => sign_cmd(dist, keyfile, version, false),
        [cmd, flag, dist, keyfile, version] if cmd == "sign" && flag == "--v2" => {
            sign_cmd(dist, keyfile, version, true)
        }
        [cmd, dist, public] if cmd == "verify" => {
            let keys =
                PublicKeys::from_json(&fs::read_to_string(public).map_err(|e| format!("{public}: {e}"))?)?;
            let env = fs::read(Path::new(dist).join(MANIFEST_PATH)).map_err(|e| e.to_string())?;
            let signed = keys.verify(&env)?;
            let v: serde_json::Value = serde_json::from_slice(&signed).map_err(|e| e.to_string())?;
            let version = v["version"].as_str().unwrap_or("");
            if body(Path::new(dist), version)? != signed {
                return Err("the files differ from the signed manifest".into());
            }
            println!("ok: version {version}, both signatures verify, every file matches");
            Ok(())
        }
        _ => Err(
            "usage: kerosene-release keygen KEYFILE PUBLIC.json | add-mldsa87 OLD NEW PUBLIC.json | sign [--v2] DIST KEYFILE VERSION | verify DIST PUBLIC.json"
                .into(),
        ),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("kerosene-release: {e}");
            ExitCode::FAILURE
        }
    }
}
