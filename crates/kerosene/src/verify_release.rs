//! Verify a signed Kerosene release (`SHA256SUMS` + `SHA256SUMS.sig`,
//! FORMAT.md 12.1) against the release public keys compiled into this binary.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use kerosene_release::PublicKeys;
use sha2::{Digest, Sha256};

use crate::secrets::anyhow_lite::Result;

const RELEASE_PUBLIC_KEYS_JSON: &str = include_str!("../../../extension/release-public.json");

/// Parses a `SHA256SUMS` file (`<64 lowercase hex>  <filename>` per line).
/// Rejects empty files, malformed lines, duplicate filenames, and any path
/// separators or traversal names.
pub(crate) fn parse_sums(bytes: &[u8]) -> Result<BTreeMap<String, String>> {
    let text = std::str::from_utf8(bytes).map_err(|_| "SHA256SUMS is not valid UTF-8")?;
    let mut entries = BTreeMap::new();
    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let Some((digest, name)) = line.split_once("  ") else {
            return Err(format!("SHA256SUMS line {line_no}: expected '<sha256>  <filename>'").into());
        };
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(format!("SHA256SUMS line {line_no}: invalid SHA-256 hex digest").into());
        }
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name
                .bytes()
                .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
        {
            return Err(format!("SHA256SUMS line {line_no}: invalid filename").into());
        }
        if entries.insert(name.to_owned(), digest.to_owned()).is_some() {
            return Err(format!("SHA256SUMS line {line_no}: duplicate entry for {name}").into());
        }
    }
    if entries.is_empty() {
        return Err("SHA256SUMS contains no entries".into());
    }
    Ok(entries)
}

fn sha256_file(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

pub(crate) fn verify_with_keys(
    keys: &PublicKeys,
    sums_path: &Path,
    sig_path: &Path,
    files: &[PathBuf],
) -> Result<Vec<String>> {
    let sums_bytes = fs::read(sums_path).map_err(|e| format!("{}: {e}", sums_path.display()))?;
    let sig_bytes = fs::read(sig_path).map_err(|e| format!("{}: {e}", sig_path.display()))?;
    keys.verify_checksums(&sums_bytes, &sig_bytes)
        .map_err(|e| format!("release signature check failed: {e}"))?;

    let entries = parse_sums(&sums_bytes)?;
    let mut verified = Vec::new();

    if files.is_empty() {
        let base_dir = sums_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        for (name, expected) in &entries {
            let path = base_dir.join(name);
            let actual = match sha256_file(&path) {
                Ok(h) => h,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("{}: {e}", path.display()).into()),
            };
            if &actual != expected {
                return Err(format!("{name}: SHA-256 mismatch").into());
            }
            verified.push(name.clone());
        }
        if verified.is_empty() {
            return Err(
                "none of the files listed in SHA256SUMS were found; pass the file(s) to check".into(),
            );
        }
    } else {
        for file in files {
            let name = file
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| format!("{}: invalid file name", file.display()))?;
            let expected = entries
                .get(name)
                .ok_or_else(|| format!("{name}: not listed in SHA256SUMS"))?;
            let actual = sha256_file(file).map_err(|e| format!("{}: {e}", file.display()))?;
            if &actual != expected {
                return Err(format!("{}: SHA-256 mismatch", file.display()).into());
            }
            verified.push(name.to_owned());
        }
    }

    Ok(verified)
}

/// Verifies `SHA256SUMS.sig` against the compiled-in release public keys
/// (Ed25519, ML-DSA-65, and ML-DSA-87) and checks file digests.
pub fn run(sums_path: &Path, sig_path: &Path, files: &[PathBuf]) -> Result<()> {
    let keys = PublicKeys::from_json(RELEASE_PUBLIC_KEYS_JSON)
        .map_err(|e| format!("compiled-in release public keys are invalid: {e}"))?;
    let verified = verify_with_keys(&keys, sums_path, sig_path, files)?;
    println!("ok: SHA256SUMS signature valid (Ed25519, ML-DSA-65, ML-DSA-87)");
    for name in verified {
        println!("ok: {name}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kerosene_release::SigningKeys;

    fn temp_dir(label: &str) -> PathBuf {
        let mut n = [0u8; 8];
        getrandom::fill(&mut n).unwrap();
        let hex: String = n.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("kerosene-verify-release-{label}-{hex}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn compiled_in_public_keys_parse_with_all_three_algorithms() {
        let keys = PublicKeys::from_json(RELEASE_PUBLIC_KEYS_JSON).unwrap();
        assert!(keys.ml_dsa_65_spki_pem().is_ok());
        assert!(keys.ml_dsa_87_spki_pem().is_ok());
    }

    #[test]
    fn verify_release_accepts_valid_and_rejects_tampering() {
        let dir = temp_dir("main");
        let (keys, _) = SigningKeys::generate().unwrap();
        let pub_keys = PublicKeys::from_json(&keys.public_json()).unwrap();

        let tarball = dir.join("kerosene-v1.2.0-linux-x86_64.tar.gz");
        let other = dir.join("kerosene-v1.2.0-linux-arm64.tar.gz");
        fs::write(&tarball, b"release tarball payload").unwrap();
        let digest = sha256_file(&tarball).unwrap();
        let sums = format!(
            "{digest}  kerosene-v1.2.0-linux-x86_64.tar.gz\n\
             0000000000000000000000000000000000000000000000000000000000000000  kerosene-v1.2.0-linux-arm64.tar.gz\n"
        );
        let sums_path = dir.join("SHA256SUMS");
        let sig_path = dir.join("SHA256SUMS.sig");
        fs::write(&sums_path, &sums).unwrap();
        fs::write(&sig_path, keys.sign_checksums(sums.as_bytes()).unwrap()).unwrap();

        // Explicit file list succeeds even when other listed files are absent.
        let ok = verify_with_keys(&pub_keys, &sums_path, &sig_path, std::slice::from_ref(&tarball)).unwrap();
        assert_eq!(ok, vec!["kerosene-v1.2.0-linux-x86_64.tar.gz"]);

        // Empty file list checks whichever listed files exist alongside SHA256SUMS.
        let ok_auto = verify_with_keys(&pub_keys, &sums_path, &sig_path, &[]).unwrap();
        assert_eq!(ok_auto, vec!["kerosene-v1.2.0-linux-x86_64.tar.gz"]);

        // Explicitly asking for a missing file fails.
        assert!(verify_with_keys(&pub_keys, &sums_path, &sig_path, std::slice::from_ref(&other)).is_err());

        // Asking for an unlisted file fails.
        let extra = dir.join("unlisted.tar.gz");
        fs::write(&extra, b"extra").unwrap();
        assert!(verify_with_keys(&pub_keys, &sums_path, &sig_path, &[extra]).is_err());

        // Tampering with the tarball fails.
        fs::write(&tarball, b"tampered payload").unwrap();
        assert!(verify_with_keys(&pub_keys, &sums_path, &sig_path, std::slice::from_ref(&tarball)).is_err());
        fs::write(&tarball, b"release tarball payload").unwrap();

        // Tampering with SHA256SUMS fails signature check.
        fs::write(&sums_path, format!("{sums}\n")).unwrap();
        assert!(verify_with_keys(&pub_keys, &sums_path, &sig_path, std::slice::from_ref(&tarball)).is_err());
        fs::write(&sums_path, &sums).unwrap();

        // Wrong signing key fails.
        let (other_keys, _) = SigningKeys::generate().unwrap();
        let other_pub = PublicKeys::from_json(&other_keys.public_json()).unwrap();
        assert!(verify_with_keys(&other_pub, &sums_path, &sig_path, std::slice::from_ref(&tarball)).is_err());

        // No listed files present on disk fails when files argument is empty.
        fs::remove_file(&tarball).unwrap();
        assert!(verify_with_keys(&pub_keys, &sums_path, &sig_path, &[]).is_err());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn parse_sums_rejects_malformed_and_traversal_entries() {
        let valid_hash = "0".repeat(64);
        assert!(parse_sums(b"").is_err());
        assert!(parse_sums(format!("{valid_hash} single-space.tar.gz\n").as_bytes()).is_err());
        assert!(parse_sums(format!("{valid_hash}  ../evil.tar.gz\n").as_bytes()).is_err());
        assert!(parse_sums(format!("{valid_hash}  sub/file.tar.gz\n").as_bytes()).is_err());
        assert!(parse_sums(format!("{valid_hash}  a.tar.gz\n{valid_hash}  a.tar.gz\n").as_bytes()).is_err());
        assert!(parse_sums(format!("{}  upper.tar.gz\n", "A".repeat(64)).as_bytes()).is_err());
    }
}
