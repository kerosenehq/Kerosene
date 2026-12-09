//! Self-test of this crate against the suite 1 test vectors. Built only
//! with the `selftest` feature, never into the shipped web app.

use kerosene_crypto::secret::SecretBuf;
use kerosene_crypto::{
    AuthTarget, BlobEncryptor, BlobId, BlobLayout, Ciphertext, NodeId, Password, PublicParams, Record,
    StateDigest, VaultHeader, decrypt_blob, decrypt_blob_exact, padme, testing,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err(format!("odd hex length: {s}"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a Value, String> {
    v.get(key).ok_or_else(|| format!("vector field missing: {key}"))
}

fn hex_field(v: &Value, key: &str) -> Result<Vec<u8>, String> {
    hex(field(v, key)?
        .as_str()
        .ok_or_else(|| format!("{key} is not a string"))?)
}

fn int_field(v: &Value, key: &str) -> Result<u64, String> {
    let f = field(v, key)?;
    f.as_u64()
        .or_else(|| f.as_str().and_then(|s| s.parse().ok()))
        .ok_or_else(|| format!("{key} is not an integer"))
}

fn arr<const N: usize>(v: Vec<u8>, what: &str) -> Result<[u8; N], String> {
    v.try_into().map_err(|_| format!("{what} must be {N} bytes"))
}

fn check(ok: bool, what: &str, n: &mut u32) -> Result<(), String> {
    if !ok {
        return Err(format!("vector mismatch: {what}"));
    }
    *n += 1;
    Ok(())
}

/// Plaintext byte i of a vector blob is i mod 251.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Checks this build against `crates/kerosene-crypto/tests/vectors/suite1.json`:
/// header parsing and unlock, the index key, file-key wrapping, every blob
/// case byte for byte, and the invalid file lengths. Returns the number of
/// checks that passed.
pub fn selftest_inner(json: &str) -> Result<u32, String> {
    let v: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let mut n = 0;

    let vault = field(&v, "vault")?;
    let header_bytes = hex_field(vault, "header")?;
    let header = VaultHeader::parse(&header_bytes).map_err(|e| e.to_string())?;
    check(
        header.to_bytes().as_bytes() == header_bytes,
        "header round trip",
        &mut n,
    )?;
    let pw = field(vault, "password")?.as_str().ok_or("password")?;
    let password = Password::new(pw).map_err(|e| e.to_string())?;
    let keys = header
        .unlock_with_password(&password)
        .map_err(|e| e.to_string())?;
    check(
        testing::index_key(&keys)[..] == hex_field(vault, "index_key")?[..],
        "index key",
        &mut n,
    )?;
    // The same password with the ğ decomposed must unlock too (NFC).
    let decomposed = Password::new("Kerosene g\u{00fc}zel g\u{0306}").map_err(|e| e.to_string())?;
    check(
        header.unlock_with_password(&decomposed).is_ok(),
        "NFC password",
        &mut n,
    )?;
    let wrong = Password::new("Kerosene guzel g").map_err(|e| e.to_string())?;
    check(
        header.unlock_with_password(&wrong).is_err(),
        "wrong password",
        &mut n,
    )?;

    let wrap = field(&v, "file_key_wrap")?;
    let blob = BlobId::from_bytes(arr(hex_field(wrap, "blob_id")?, "blob_id")?);
    let fk = testing::file_key(&arr(hex_field(wrap, "file_key")?, "file_key")?).map_err(|e| e.to_string())?;
    let wrapped = testing::wrap_file_key(&keys, &fk, &blob, arr(hex_field(wrap, "nonce")?, "nonce")?);
    check(
        wrapped.as_bytes()[..] == hex_field(wrap, "wrapped")?[..],
        "wrapped file key",
        &mut n,
    )?;
    check(keys.unwrap_file_key(&wrapped, &blob).is_ok(), "unwrap", &mut n)?;

    let blobs = field(&v, "blobs")?;
    let blob = BlobId::from_bytes(arr(hex_field(blobs, "blob_id")?, "blob_id")?);
    let fk =
        testing::file_key(&arr(hex_field(blobs, "file_key")?, "file_key")?).map_err(|e| e.to_string())?;
    for case in field(blobs, "cases")?.as_array().ok_or("cases")? {
        let len = int_field(case, "plaintext_len")? as usize;
        let plain = pattern(len);
        let mut out = Ciphertext::new();
        // Feed in uneven pieces so chunk boundaries fall inside an update.
        let mut enc = BlobEncryptor::new(&fk, &blob, &mut out).map_err(|e| e.to_string())?;
        for piece in plain.chunks(40_000) {
            enc.update(piece, &mut out).map_err(|e| e.to_string())?;
        }
        enc.finish(&mut out).map_err(|e| e.to_string())?;
        let file = out.as_bytes();
        check(
            file.len() as u64 == int_field(case, "file_len")?,
            "file length",
            &mut n,
        )?;
        check(
            Sha256::digest(file)[..] == hex_field(case, "sha256")?[..],
            &format!("blob sha256 at {len} bytes"),
            &mut n,
        )?;
        let mut back = SecretBuf::new(len.max(1)).map_err(|e| e.to_string())?;
        decrypt_blob(&fk, &blob, file, &mut back).map_err(|e| e.to_string())?;
        check(
            back.as_slice() == plain,
            &format!("blob round trip at {len} bytes"),
            &mut n,
        )?;
    }

    for bad in field(&v, "invalid_file_lengths")?
        .as_array()
        .ok_or("invalid_file_lengths")?
    {
        let len = bad.as_u64().ok_or("invalid file length")?;
        check(
            BlobLayout::from_file_len(len).is_err(),
            &format!("invalid length {len}"),
            &mut n,
        )?;
    }
    Ok(n)
}

/// Checks this build against `suite1-e2ee.json` (FORMAT.md section 11):
/// subkeys, the unlock proof and verifier header, every record byte, name
/// tags, the state record, the invalid bodies, Padmé and the padded blob.
pub fn selftest_e2ee_inner(json: &str) -> Result<u32, String> {
    let v: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let e = |x: kerosene_crypto::Error| x.to_string();
    let mut n = 0;
    let vault = field(&v, "vault")?;
    let vault_id: [u8; 16] = arr(hex_field(vault, "vault_id")?, "vault_id")?;
    let master: [u8; 32] = arr(hex_field(vault, "master_key")?, "master_key")?;
    let subkeys = field(&v, "subkeys")?;
    for (label, key) in testing::e2ee_subkeys(vault_id, &master).map_err(e)? {
        check(key[..] == hex_field(subkeys, label)?[..], label, &mut n)?;
    }

    let auth = field(&v, "auth")?;
    let header = VaultHeader::parse(&hex_field(auth, "header")?).map_err(e)?;
    let public = PublicParams::from_bytes(&hex_field(auth, "public_params")?).map_err(e)?;
    check(header.public_params() == Some(public), "public params", &mut n)?;
    let password = Password::new(field(vault, "password")?.as_str().ok_or("password")?).map_err(e)?;
    let (slot_key, pw_auth) = testing::password_keys(&public, &password).map_err(e)?;
    check(
        slot_key[..] == hex_field(auth, "password_slot_key")?[..],
        "slot key",
        &mut n,
    )?;
    check(
        pw_auth[..] == hex_field(auth, "password_auth")?[..],
        "K_auth",
        &mut n,
    )?;
    check(
        header.check_auth(AuthTarget::Password, &pw_auth),
        "password proof",
        &mut n,
    )?;
    check(
        header.check_auth(AuthTarget::Recovery, &hex_field(auth, "recovery_auth")?),
        "recovery proof",
        &mut n,
    )?;
    let keys = header
        .unlock_with_password_keys(&public.derive(&password).map_err(e)?)
        .map_err(e)?;

    let mut digest = StateDigest::new();
    for r in field(&v, "records")?.as_array().ok_or("records")? {
        let node = NodeId::from_bytes(arr(hex_field(r, "node_id")?, "node_id")?);
        let body = hex_field(r, "body")?;
        let rec = Record::decode(&body).map_err(e)?;
        check(
            rec.encode().map_err(e)?.as_slice() == &body[..],
            "body round trip",
            &mut n,
        )?;
        let nonce: [u8; 24] = arr(hex_field(r, "nonce")?, "nonce")?;
        let sealed = testing::seal_record(&keys, &node, &rec, nonce).map_err(e)?;
        let stored = hex_field(r, "record")?;
        check(sealed.as_bytes() == &stored[..], "sealed record", &mut n)?;
        check(
            keys.open_record(&node, &stored).map_err(e)? == rec,
            "opened record",
            &mut n,
        )?;
        check(
            keys.name_tag(&node, &rec).map_err(e)?[..] == hex_field(r, "name_tag")?[..],
            "name tag",
            &mut n,
        )?;
        let tag = keys.record_tag(&node, &stored);
        check(tag[..] == hex_field(r, "state_tag")?[..], "state tag", &mut n)?;
        digest.add(&tag);
    }
    let st = field(&v, "state")?;
    let state = testing::vault_state(int_field(st, "counter")?, digest);
    let sealed = testing::seal_state(&keys, &state, arr(hex_field(st, "nonce")?, "nonce")?);
    check(
        sealed.as_bytes() == &hex_field(st, "state")?[..],
        "sealed state",
        &mut n,
    )?;
    let opened = keys.open_state(sealed.as_bytes()).map_err(e)?;
    check(
        opened.check(&digest, Some(state.counter)).is_ok(),
        "rollback check",
        &mut n,
    )?;
    check(
        opened.check(&digest, Some(state.counter + 1)).is_err(),
        "older state refused",
        &mut n,
    )?;

    for bad in field(&v, "invalid_bodies")?.as_array().ok_or("invalid_bodies")? {
        check(
            Record::decode(&hex_field(bad, "body")?).is_err(),
            "invalid body rejected",
            &mut n,
        )?;
    }
    for case in field(&v, "padme")?.as_array().ok_or("padme")? {
        let pair = case.as_array().ok_or("padme case")?;
        let (l, p) = (pair[0].as_u64().ok_or("l")?, pair[1].as_u64().ok_or("p")?);
        check(padme(l) == p, "padme", &mut n)?;
    }
    let b = field(&v, "padded_blob")?;
    let len = int_field(b, "plaintext_len")? as usize;
    let blob = BlobId::from_bytes(arr(hex_field(b, "blob_id")?, "blob_id")?);
    let fk = testing::file_key(&arr(hex_field(b, "file_key")?, "file_key")?).map_err(e)?;
    let plain = pattern(len);
    let mut out = Ciphertext::new();
    let mut enc = BlobEncryptor::new_padded(&fk, &blob, len as u64, &mut out).map_err(e)?;
    enc.update(&plain, &mut out).map_err(e)?;
    enc.finish(&mut out).map_err(e)?;
    check(
        Sha256::digest(out.as_bytes())[..] == hex_field(b, "sha256")?[..],
        "padded blob",
        &mut n,
    )?;
    let mut back = SecretBuf::new(len).map_err(e)?;
    decrypt_blob_exact(&fk, &blob, out.as_bytes(), len as u64, &mut back).map_err(e)?;
    check(back.as_slice() == plain, "padded blob round trip", &mut n)?;
    Ok(n)
}
