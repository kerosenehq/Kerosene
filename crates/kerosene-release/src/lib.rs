//! The web app's release manifest and release checksums (FORMAT.md 12):
//!
//! - **Web app manifest**: the SHA-256 of every file the server serves as the
//!   app, signed twice, with Ed25519 and with ML-DSA-65 (manifest v1) or
//!   ML-DSA-87 (manifest v2), both through AWS-LC.
//! - **Release checksums** (FORMAT.md 12.1): a detached `SHA256SUMS.sig`
//!   envelope signed with all three keys (Ed25519, ML-DSA-65, ML-DSA-87).
//!
//! ```text
//! manifest v1:
//!   signed message = "kerosene web app manifest v1" || 0x00 || body
//!   envelope       = {"body":"<base64 body>","ed25519":"<base64>","kerosene_manifest":1,"ml_dsa_65":"<base64>"}
//!
//! manifest v2:
//!   signed message = "kerosene web app manifest v2" || 0x00 || body
//!   envelope       = {"body":"<base64 body>","ed25519":"<base64>","kerosene_manifest":2,"ml_dsa_87":"<base64>"}
//!
//! release checksums v1:
//!   signed message = "kerosene release checksums v1" || 0x00 || sha256sums_bytes
//!   envelope       = {"ed25519":"<base64>","kerosene_checksums":1,"ml_dsa_65":"<base64>","ml_dsa_87":"<base64>"}
//! ```

#![warn(missing_docs)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use aws_lc_rs::signature::{
    ED25519, Ed25519KeyPair, KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING,
    PqdsaKeyPair, UnparsedPublicKey,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Domain separation prefix for manifest v1 (Ed25519 + ML-DSA-65).
pub const CONTEXT: &[u8] = b"kerosene web app manifest v1\0";
/// Domain separation prefix for manifest v2 (Ed25519 + ML-DSA-87).
pub const CONTEXT_V2: &[u8] = b"kerosene web app manifest v2\0";
/// Domain separation prefix for detached release checksums (FORMAT.md 12.1).
pub const CHECKSUMS_CONTEXT: &[u8] = b"kerosene release checksums v1\0";
/// The manifest's path in the served app.
pub const MANIFEST_PATH: &str = "kerosene-manifest.json";
/// Ed25519 public key length.
pub const ED25519_PUBLIC_LEN: usize = 32;
/// Ed25519 signature length.
pub const ED25519_SIG_LEN: usize = 64;
/// ML-DSA-65 public key length.
pub const ML_DSA_65_PUBLIC_LEN: usize = 1952;
/// ML-DSA-65 signature length.
pub const ML_DSA_65_SIG_LEN: usize = 3309;
/// ML-DSA-87 public key length.
pub const ML_DSA_87_PUBLIC_LEN: usize = 2592;
/// ML-DSA-87 signature length.
pub const ML_DSA_87_SIG_LEN: usize = 4627;

// Fixed ASN.1 DER SubjectPublicKeyInfo headers for raw public keys.
const ED25519_SPKI_PREFIX: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const ML_DSA_65_SPKI_PREFIX: &[u8] = &[
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
    0x03, 0x82, 0x07, 0xa1, 0x00,
];
const ML_DSA_87_SPKI_PREFIX: &[u8] = &[
    0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
    0x03, 0x82, 0x0a, 0x21, 0x00,
];

/// Any failure, as text.
pub type Error = String;
/// Result with [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

fn e<E: std::fmt::Display>(what: &str) -> impl FnOnce(E) -> Error + '_ {
    move |err| format!("{what}: {err}")
}

/// The body for the app in `dist`: every file except the manifest, by its
/// served path, with its SHA-256.
pub fn body(dist: &Path, version: &str) -> Result<Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut stack = vec![dist.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).map_err(e("read the app directory"))? {
            let entry = entry.map_err(e("read the app directory"))?;
            let path = entry.path();
            let kind = entry.file_type().map_err(e("stat"))?;
            if kind.is_dir() {
                stack.push(path);
                continue;
            }
            if !kind.is_file() {
                return Err(format!("{}: not a regular file", path.display()));
            }
            let rel = path
                .strip_prefix(dist)
                .map_err(e("path"))?
                .to_str()
                .ok_or("a file name is not UTF-8")?
                .replace('\\', "/");
            if rel == MANIFEST_PATH {
                continue;
            }
            let bytes = fs::read(&path).map_err(e("read a file"))?;
            files.insert(format!("/{rel}"), hex(&Sha256::digest(&bytes)));
        }
    }
    if !files.contains_key("/index.html") {
        return Err("the app has no index.html".into());
    }
    Ok(json!({ "version": version, "files": files })
        .to_string()
        .into_bytes())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn message(context: &[u8], body: &[u8]) -> Vec<u8> {
    [context, body].concat()
}

/// The release signing keys: 32-byte seeds kept together in one file:
/// - 64 bytes (v1): Ed25519 (32) || ML-DSA-65 (32)
/// - 96 bytes (v1+v2): Ed25519 (32) || ML-DSA-65 (32) || ML-DSA-87 (32)
pub struct SigningKeys {
    ed: Ed25519KeyPair,
    ml65: PqdsaKeyPair,
    ml87: Option<PqdsaKeyPair>,
}

impl SigningKeys {
    /// New random dual keys (Ed25519, ML-DSA-65, ML-DSA-87), and the 96 seed bytes to store.
    pub fn generate() -> Result<(SigningKeys, Zeroizing<Vec<u8>>)> {
        let mut seed = Zeroizing::new(vec![0u8; 96]);
        aws_lc_rs::rand::fill(&mut seed[..]).map_err(e("random"))?;
        Ok((SigningKeys::from_seeds(&seed)?, seed))
    }

    /// Extends an existing 64-byte v1 keyfile with a fresh random 32-byte
    /// ML-DSA-87 seed while keeping the existing Ed25519 and ML-DSA-65 keys
    /// unchanged. Returns the upgraded keys and the 96-byte seed file to store.
    pub fn add_mldsa87(old_seed: &[u8]) -> Result<(SigningKeys, Zeroizing<Vec<u8>>)> {
        if old_seed.len() != 64 {
            return Err("add-mldsa87 requires an existing 64-byte v1 signing key file".into());
        }
        let mut seed = Zeroizing::new(vec![0u8; 96]);
        seed[..64].copy_from_slice(old_seed);
        aws_lc_rs::rand::fill(&mut seed[64..]).map_err(e("random"))?;
        Ok((SigningKeys::from_seeds(&seed)?, seed))
    }

    /// From the 64-byte (v1) or 96-byte (v1+v2) stored seed bytes.
    pub fn from_seeds(seed: &[u8]) -> Result<SigningKeys> {
        if seed.len() != 64 && seed.len() != 96 {
            return Err("a signing key file holds 64 bytes (v1) or 96 bytes (v1+v2)".into());
        }
        let ed = Ed25519KeyPair::from_seed_unchecked(&seed[..32]).map_err(e("Ed25519 seed"))?;
        let ml65 = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed[32..64]).map_err(e("ML-DSA-65 seed"))?;
        let ml87 = if seed.len() == 96 {
            Some(PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &seed[64..96]).map_err(e("ML-DSA-87 seed"))?)
        } else {
            None
        };
        Ok(SigningKeys { ed, ml65, ml87 })
    }

    /// True if this keyfile includes an ML-DSA-87 key.
    pub fn has_mldsa87(&self) -> bool {
        self.ml87.is_some()
    }

    /// The public keys, as the extension holds them.
    pub fn public_json(&self) -> String {
        let mut map = Map::new();
        map.insert("ed25519".into(), json!(B64.encode(self.ed.public_key().as_ref())));
        map.insert(
            "ml_dsa_65".into(),
            json!(B64.encode(self.ml65.public_key().as_ref())),
        );
        if let Some(ml87) = &self.ml87 {
            map.insert("ml_dsa_87".into(), json!(B64.encode(ml87.public_key().as_ref())));
        }
        Value::Object(map).to_string()
    }

    /// Signs a v1 manifest body (Ed25519 + ML-DSA-65): the envelope to serve.
    pub fn sign(&self, body: &[u8]) -> Result<String> {
        let msg = message(CONTEXT, body);
        let ed = self.ed.sign(&msg);
        let mut ml = vec![0u8; ML_DSA_65_SIG_LEN];
        let n = self.ml65.sign(&msg, &mut ml).map_err(e("ML-DSA-65 sign"))?;
        ml.truncate(n);
        Ok(json!({
            "kerosene_manifest": 1,
            "body": B64.encode(body),
            "ed25519": B64.encode(ed.as_ref()),
            "ml_dsa_65": B64.encode(&ml),
        })
        .to_string())
    }

    /// Signs a v2 manifest body (Ed25519 + ML-DSA-87): the envelope to serve.
    pub fn sign_v2(&self, body: &[u8]) -> Result<String> {
        let ml87 = self
            .ml87
            .as_ref()
            .ok_or("this key file has no ML-DSA-87 key (run add-mldsa87 first)")?;
        let msg = message(CONTEXT_V2, body);
        let ed = self.ed.sign(&msg);
        let mut ml = vec![0u8; ML_DSA_87_SIG_LEN];
        let n = ml87.sign(&msg, &mut ml).map_err(e("ML-DSA-87 sign"))?;
        ml.truncate(n);
        Ok(json!({
            "kerosene_manifest": 2,
            "body": B64.encode(body),
            "ed25519": B64.encode(ed.as_ref()),
            "ml_dsa_87": B64.encode(&ml),
        })
        .to_string())
    }

    /// Signs a `SHA256SUMS` file with all three release keys (Ed25519,
    /// ML-DSA-65, ML-DSA-87): the detached `SHA256SUMS.sig` envelope
    /// (FORMAT.md 12.1).
    pub fn sign_checksums(&self, sums: &[u8]) -> Result<String> {
        let ml87 = self
            .ml87
            .as_ref()
            .ok_or("this key file has no ML-DSA-87 key (run add-mldsa87 first)")?;
        let msg = message(CHECKSUMS_CONTEXT, sums);
        let ed = self.ed.sign(&msg);
        let mut ml65 = vec![0u8; ML_DSA_65_SIG_LEN];
        let n65 = self.ml65.sign(&msg, &mut ml65).map_err(e("ML-DSA-65 sign"))?;
        ml65.truncate(n65);
        let mut ml87_sig = vec![0u8; ML_DSA_87_SIG_LEN];
        let n87 = ml87.sign(&msg, &mut ml87_sig).map_err(e("ML-DSA-87 sign"))?;
        ml87_sig.truncate(n87);
        let mut text = serde_json::to_string_pretty(&json!({
            "kerosene_checksums": 1,
            "ed25519": B64.encode(ed.as_ref()),
            "ml_dsa_65": B64.encode(&ml65),
            "ml_dsa_87": B64.encode(&ml87_sig),
        }))
        .map_err(e("encode checksums signature"))?;
        text.push('\n');
        Ok(text)
    }
}

fn spki_pem(prefix: &[u8], raw_key: &[u8]) -> String {
    let der = [prefix, raw_key].concat();
    let b64 = B64.encode(der);
    let mut out = String::from("-----BEGIN PUBLIC KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str("-----END PUBLIC KEY-----\n");
    out
}

/// The public keys from their JSON (`{"ed25519": ..., "ml_dsa_65"?: ..., "ml_dsa_87"?: ...}`).
pub struct PublicKeys {
    ed: Vec<u8>,
    ml65: Option<Vec<u8>>,
    ml87: Option<Vec<u8>>,
}

impl PublicKeys {
    /// Parses the public key JSON. Requires `ed25519` and at least one of
    /// `ml_dsa_65` or `ml_dsa_87`.
    pub fn from_json(text: &str) -> Result<PublicKeys> {
        let v: Value = serde_json::from_str(text).map_err(e("public keys"))?;
        let get = |k: &str, len: usize| -> Result<Vec<u8>> {
            let b = B64
                .decode(v[k].as_str().ok_or(format!("public keys: no {k}"))?)
                .map_err(e("public keys"))?;
            (b.len() == len)
                .then_some(b)
                .ok_or(format!("public keys: {k} has the wrong length"))
        };
        let get_opt = |k: &str, len: usize| -> Result<Option<Vec<u8>>> {
            if v.get(k).is_none() || v[k].is_null() {
                return Ok(None);
            }
            get(k, len).map(Some)
        };
        let ed = get("ed25519", ED25519_PUBLIC_LEN)?;
        let ml65 = get_opt("ml_dsa_65", ML_DSA_65_PUBLIC_LEN)?;
        let ml87 = get_opt("ml_dsa_87", ML_DSA_87_PUBLIC_LEN)?;
        if ml65.is_none() && ml87.is_none() {
            return Err("public keys: need at least ml_dsa_65 or ml_dsa_87".into());
        }
        Ok(PublicKeys { ed, ml65, ml87 })
    }

    /// Checks a v1 or v2 envelope: both signatures must hold. Returns the body.
    pub fn verify(&self, envelope: &[u8]) -> Result<Vec<u8>> {
        let v: Value = serde_json::from_slice(envelope).map_err(e("manifest"))?;
        let version = v["kerosene_manifest"]
            .as_u64()
            .ok_or("manifest: missing kerosene_manifest version")?;
        let field = |k: &str| -> Result<Vec<u8>> {
            B64.decode(v[k].as_str().ok_or(format!("manifest: no {k} signature"))?)
                .map_err(e("manifest"))
        };
        let body = B64
            .decode(v["body"].as_str().ok_or("manifest: no body")?)
            .map_err(e("manifest"))?;
        match version {
            1 => {
                let ml65 = self
                    .ml65
                    .as_ref()
                    .ok_or("manifest v1 refused: no ML-DSA-65 public key configured")?;
                let msg = message(CONTEXT, &body);
                UnparsedPublicKey::new(&ED25519, &self.ed)
                    .verify(&msg, &field("ed25519")?)
                    .map_err(|_| "the Ed25519 signature does not verify".to_owned())?;
                UnparsedPublicKey::new(&ML_DSA_65, ml65)
                    .verify(&msg, &field("ml_dsa_65")?)
                    .map_err(|_| "the ML-DSA-65 signature does not verify".to_owned())?;
                Ok(body)
            }
            2 => {
                let ml87 = self
                    .ml87
                    .as_ref()
                    .ok_or("manifest v2 refused: no ML-DSA-87 public key configured")?;
                let msg = message(CONTEXT_V2, &body);
                UnparsedPublicKey::new(&ED25519, &self.ed)
                    .verify(&msg, &field("ed25519")?)
                    .map_err(|_| "the Ed25519 signature does not verify".to_owned())?;
                UnparsedPublicKey::new(&ML_DSA_87, ml87)
                    .verify(&msg, &field("ml_dsa_87")?)
                    .map_err(|_| "the ML-DSA-87 signature does not verify".to_owned())?;
                Ok(body)
            }
            _ => Err(format!("unsupported manifest version {version}")),
        }
    }

    /// Checks a detached `SHA256SUMS.sig` envelope against `sums`
    /// (FORMAT.md 12.1): Ed25519, ML-DSA-65, and ML-DSA-87 must all hold.
    pub fn verify_checksums(&self, sums: &[u8], envelope: &[u8]) -> Result<()> {
        let v: Value = serde_json::from_slice(envelope).map_err(e("checksums signature"))?;
        let version = v["kerosene_checksums"]
            .as_u64()
            .ok_or("checksums signature: missing kerosene_checksums version")?;
        if version != 1 {
            return Err(format!("unsupported checksums signature version {version}"));
        }
        let ml65 = self
            .ml65
            .as_ref()
            .ok_or("checksums signature refused: no ML-DSA-65 public key configured")?;
        let ml87 = self
            .ml87
            .as_ref()
            .ok_or("checksums signature refused: no ML-DSA-87 public key configured")?;
        let sig_field = |k: &str, expected_len: usize| -> Result<Vec<u8>> {
            let sig = B64
                .decode(
                    v[k].as_str()
                        .ok_or(format!("checksums signature: no {k} signature"))?,
                )
                .map_err(e("checksums signature"))?;
            if sig.len() != expected_len {
                return Err(format!("checksums signature: {k} has the wrong length"));
            }
            Ok(sig)
        };
        let ed_sig = sig_field("ed25519", ED25519_SIG_LEN)?;
        let ml65_sig = sig_field("ml_dsa_65", ML_DSA_65_SIG_LEN)?;
        let ml87_sig = sig_field("ml_dsa_87", ML_DSA_87_SIG_LEN)?;
        let msg = message(CHECKSUMS_CONTEXT, sums);
        UnparsedPublicKey::new(&ED25519, &self.ed)
            .verify(&msg, &ed_sig)
            .map_err(|_| "the Ed25519 signature does not verify".to_owned())?;
        UnparsedPublicKey::new(&ML_DSA_65, ml65)
            .verify(&msg, &ml65_sig)
            .map_err(|_| "the ML-DSA-65 signature does not verify".to_owned())?;
        UnparsedPublicKey::new(&ML_DSA_87, ml87)
            .verify(&msg, &ml87_sig)
            .map_err(|_| "the ML-DSA-87 signature does not verify".to_owned())?;
        Ok(())
    }

    /// SubjectPublicKeyInfo PEM for the Ed25519 public key.
    pub fn ed25519_spki_pem(&self) -> String {
        spki_pem(ED25519_SPKI_PREFIX, &self.ed)
    }

    /// SubjectPublicKeyInfo PEM for the ML-DSA-65 public key, if present.
    pub fn ml_dsa_65_spki_pem(&self) -> Result<String> {
        let k = self
            .ml65
            .as_ref()
            .ok_or("public keys: no ml_dsa_65 key configured")?;
        Ok(spki_pem(ML_DSA_65_SPKI_PREFIX, k))
    }

    /// SubjectPublicKeyInfo PEM for the ML-DSA-87 public key, if present.
    pub fn ml_dsa_87_spki_pem(&self) -> Result<String> {
        let k = self
            .ml87
            .as_ref()
            .ok_or("public keys: no ml_dsa_87 key configured")?;
        Ok(spki_pem(ML_DSA_87_SPKI_PREFIX, k))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_v1_and_v2_and_refusals() {
        let (keys, seed) = SigningKeys::generate().unwrap();
        assert_eq!(seed.len(), 96);
        assert!(keys.has_mldsa87());
        let again = SigningKeys::from_seeds(&seed).unwrap();
        assert_eq!(
            keys.public_json(),
            again.public_json(),
            "seeds determine the keys"
        );
        let public = PublicKeys::from_json(&keys.public_json()).unwrap();
        let body = br#"{"files":{"/index.html":"00"},"version":"t"}"#;

        // v1 manifest
        let env1 = keys.sign(body).unwrap();
        assert_eq!(public.verify(env1.as_bytes()).unwrap(), body);
        let mut v1: Value = serde_json::from_str(&env1).unwrap();
        for k in ["ed25519", "ml_dsa_65"] {
            let mut missing = v1.clone();
            missing.as_object_mut().unwrap().remove(k);
            assert!(
                public.verify(missing.to_string().as_bytes()).is_err(),
                "{k} missing"
            );
        }
        v1["body"] = json!(B64.encode(br#"{"files":{"/index.html":"01"},"version":"t"}"#));
        assert!(public.verify(v1.to_string().as_bytes()).is_err());

        // v2 manifest
        let env2 = keys.sign_v2(body).unwrap();
        assert_eq!(public.verify(env2.as_bytes()).unwrap(), body);
        let mut v2: Value = serde_json::from_str(&env2).unwrap();
        for k in ["ed25519", "ml_dsa_87"] {
            let mut missing = v2.clone();
            missing.as_object_mut().unwrap().remove(k);
            assert!(
                public.verify(missing.to_string().as_bytes()).is_err(),
                "{k} missing"
            );
        }
        v2["body"] = json!(B64.encode(br#"{"files":{"/index.html":"01"},"version":"t"}"#));
        assert!(public.verify(v2.to_string().as_bytes()).is_err());

        // Another key's signatures refused for both v1 and v2.
        let (other, _) = SigningKeys::generate().unwrap();
        assert!(public.verify(other.sign(body).unwrap().as_bytes()).is_err());
        assert!(public.verify(other.sign_v2(body).unwrap().as_bytes()).is_err());

        // A v1-only public key set accepts v1 and refuses v2.
        let v1_only_keys = SigningKeys::from_seeds(&seed[..64]).unwrap();
        assert!(!v1_only_keys.has_mldsa87());
        assert!(v1_only_keys.sign_v2(body).is_err());
        let v1_only_pub = PublicKeys::from_json(&v1_only_keys.public_json()).unwrap();
        assert_eq!(v1_only_pub.verify(env1.as_bytes()).unwrap(), body);
        assert!(v1_only_pub.verify(env2.as_bytes()).is_err());

        // add_mldsa87 preserves the existing Ed25519 and ML-DSA-65 public keys identically.
        let (upgraded, up_seed) = SigningKeys::add_mldsa87(&seed[..64]).unwrap();
        assert_eq!(up_seed.len(), 96);
        assert_eq!(&up_seed[..64], &seed[..64]);
        let old_v: Value = serde_json::from_str(&v1_only_keys.public_json()).unwrap();
        let new_v: Value = serde_json::from_str(&upgraded.public_json()).unwrap();
        assert_eq!(old_v["ed25519"], new_v["ed25519"]);
        assert_eq!(old_v["ml_dsa_65"], new_v["ml_dsa_65"]);
        assert!(new_v["ml_dsa_87"].is_string());
        let up_pub = PublicKeys::from_json(&upgraded.public_json()).unwrap();
        assert_eq!(up_pub.verify(env1.as_bytes()).unwrap(), body);
        let up_env2 = upgraded.sign_v2(body).unwrap();
        assert_eq!(up_pub.verify(up_env2.as_bytes()).unwrap(), body);
    }

    #[test]
    fn body_lists_every_file_but_the_manifest() {
        let dir = std::env::temp_dir().join(format!("kerosene-release-{}", std::process::id()));
        fs::create_dir_all(dir.join("assets")).unwrap();
        fs::write(dir.join("index.html"), "<!doctype html>").unwrap();
        fs::write(dir.join("assets/a.js"), "x").unwrap();
        fs::write(dir.join(MANIFEST_PATH), "old").unwrap();
        let b: Value = serde_json::from_slice(&body(&dir, "9").unwrap()).unwrap();
        let files = b["files"].as_object().unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(
            files["/assets/a.js"],
            "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn checksums_sign_verify_and_refusals() {
        let (keys, seed) = SigningKeys::generate().unwrap();
        let public = PublicKeys::from_json(&keys.public_json()).unwrap();
        let sums = b"0000000000000000000000000000000000000000000000000000000000000000  test.tar.gz\n";

        let env = keys.sign_checksums(sums).unwrap();
        public.verify_checksums(sums, env.as_bytes()).unwrap();

        // Any tampered byte in SHA256SUMS fails.
        let mut bad_sums = sums.to_vec();
        bad_sums[0] ^= 1;
        assert!(public.verify_checksums(&bad_sums, env.as_bytes()).is_err());

        // Missing or wrong-version or tampered signature fields all fail.
        let v: Value = serde_json::from_str(&env).unwrap();
        for k in ["kerosene_checksums", "ed25519", "ml_dsa_65", "ml_dsa_87"] {
            let mut missing = v.clone();
            missing.as_object_mut().unwrap().remove(k);
            assert!(
                public
                    .verify_checksums(sums, missing.to_string().as_bytes())
                    .is_err(),
                "{k} missing"
            );
        }
        let mut wrong_ver = v.clone();
        wrong_ver["kerosene_checksums"] = json!(2);
        assert!(
            public
                .verify_checksums(sums, wrong_ver.to_string().as_bytes())
                .is_err()
        );
        for k in ["ed25519", "ml_dsa_65", "ml_dsa_87"] {
            let mut tampered = v.clone();
            let mut bytes = B64.decode(v[k].as_str().unwrap()).unwrap();
            bytes[0] ^= 0xff;
            tampered[k] = json!(B64.encode(&bytes));
            assert!(
                public
                    .verify_checksums(sums, tampered.to_string().as_bytes())
                    .is_err(),
                "{k} tampered"
            );
            bytes.pop();
            tampered[k] = json!(B64.encode(&bytes));
            assert!(
                public
                    .verify_checksums(sums, tampered.to_string().as_bytes())
                    .is_err(),
                "{k} truncated"
            );
        }

        // Cross-domain refusal: manifest signatures over the same bytes must not verify as checksums.
        let m1: Value = serde_json::from_str(&keys.sign(sums).unwrap()).unwrap();
        let m2: Value = serde_json::from_str(&keys.sign_v2(sums).unwrap()).unwrap();
        let cross = json!({
            "kerosene_checksums": 1,
            "ed25519": m1["ed25519"],
            "ml_dsa_65": m1["ml_dsa_65"],
            "ml_dsa_87": m2["ml_dsa_87"],
        });
        assert!(
            public
                .verify_checksums(sums, cross.to_string().as_bytes())
                .is_err()
        );

        // A 64-byte v1-only keyfile cannot sign or verify checksums (ML-DSA-87 required).
        let v1_only = SigningKeys::from_seeds(&seed[..64]).unwrap();
        assert!(v1_only.sign_checksums(sums).is_err());
        let v1_pub = PublicKeys::from_json(&v1_only.public_json()).unwrap();
        assert!(v1_pub.verify_checksums(sums, env.as_bytes()).is_err());

        // Another key's signature is refused.
        let (other, _) = SigningKeys::generate().unwrap();
        assert!(
            public
                .verify_checksums(sums, other.sign_checksums(sums).unwrap().as_bytes())
                .is_err()
        );
    }

    #[test]
    fn checksums_vector_matches_spec() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/release-checksums.json");
        let vec: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let seed_hex = vec["seeds"]["keyfile"].as_str().unwrap();
        let seed: Vec<u8> = (0..seed_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&seed_hex[i..i + 2], 16).unwrap())
            .collect();
        let keys = SigningKeys::from_seeds(&seed).unwrap();
        let derived_pub: Value = serde_json::from_str(&keys.public_json()).unwrap();
        assert_eq!(derived_pub, vec["public_keys"]);

        let public = PublicKeys::from_json(&vec["public_keys"].to_string()).unwrap();
        assert_eq!(
            hex(&Sha256::digest(public.ed25519_spki_pem().as_bytes())),
            vec["spki_pem_sha256"]["ed25519"].as_str().unwrap()
        );
        assert_eq!(
            hex(&Sha256::digest(public.ml_dsa_65_spki_pem().unwrap().as_bytes())),
            vec["spki_pem_sha256"]["ml_dsa_65"].as_str().unwrap()
        );
        assert_eq!(
            hex(&Sha256::digest(public.ml_dsa_87_spki_pem().unwrap().as_bytes())),
            vec["spki_pem_sha256"]["ml_dsa_87"].as_str().unwrap()
        );

        let sums = vec["sha256sums"].as_str().unwrap().as_bytes();
        assert_eq!(
            hex(&message(CHECKSUMS_CONTEXT, sums)),
            vec["message_hex"].as_str().unwrap()
        );
        let env = vec["envelope"].to_string();
        public.verify_checksums(sums, env.as_bytes()).unwrap();
    }

    #[test]
    fn committed_release_pem_keys_match_release_public_json() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let json_text = fs::read_to_string(root.join("extension/release-public.json")).unwrap();
        let public = PublicKeys::from_json(&json_text).unwrap();
        let keys_dir = root.join("docs/release-keys");
        assert_eq!(
            fs::read_to_string(keys_dir.join("ed25519.pem")).unwrap(),
            public.ed25519_spki_pem(),
            "docs/release-keys/ed25519.pem drifted from extension/release-public.json"
        );
        assert_eq!(
            fs::read_to_string(keys_dir.join("ml-dsa-65.pem")).unwrap(),
            public.ml_dsa_65_spki_pem().unwrap(),
            "docs/release-keys/ml-dsa-65.pem drifted from extension/release-public.json"
        );
        assert_eq!(
            fs::read_to_string(keys_dir.join("ml-dsa-87.pem")).unwrap(),
            public.ml_dsa_87_spki_pem().unwrap(),
            "docs/release-keys/ml-dsa-87.pem drifted from extension/release-public.json"
        );
    }
}
