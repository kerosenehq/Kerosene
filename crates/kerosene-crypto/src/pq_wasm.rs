//! WebAssembly (and host cross-verification test) post-quantum and Curve25519
//! primitives backed by `mlkem-native`, `mldsa-native`, `x25519-dalek`, and
//! `ed25519-dalek`.
//!
//! - ML-KEM-768 / ML-KEM-1024: vendored `mlkem-native` v2.0.0 compiled by
//!   `build.rs` with clang (portable C, volatile zeroize, no randomized API).
//! - ML-DSA-65 / ML-DSA-87: vendored `mldsa-native` v2.0.0 compiled by
//!   `build.rs` with clang (portable C, volatile zeroize, deterministic signing
//!   with `rnd = 0^32` and empty context matching FIPS 204 section 5.2).
//! - X25519 / Ed25519: `x25519-dalek` and `ed25519-dalek`.

use core::ffi::c_int;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::device::{
    ED25519_PK_LEN, ED25519_SIG_LEN, HybridSignature, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN, ML_KEM_768_CT_LEN,
    ML_KEM_768_PK_LEN, X25519_PK_LEN,
};
use crate::secret::Key32;
use crate::{Error, Result};

const ML_KEM_768_SK_LEN: usize = 2400;
const ML_DSA_65_SK_LEN: usize = 4032;

#[cfg(test)]
pub(crate) const ML_KEM_1024_PK_LEN: usize = 1568;
#[cfg(test)]
pub(crate) const ML_KEM_1024_CT_LEN: usize = 1568;
#[cfg(test)]
const ML_KEM_1024_SK_LEN: usize = 3168;

#[cfg(test)]
pub(crate) const ML_DSA_87_PK_LEN: usize = 2592;
#[cfg(test)]
pub(crate) const ML_DSA_87_SIG_LEN: usize = 4627;
#[cfg(test)]
const ML_DSA_87_SK_LEN: usize = 4896;

/// Pure ML-DSA empty-context domain prefix (`0x00 || ctxlen=0x00`, FIPS 204 Algorithm 2).
const PURE_EMPTY_CTX_PREFIX: [u8; 2] = [0x00, 0x00];
/// Deterministic signing randomness (`rnd = 0^32`, FIPS 204 section 5.2).
const DETERMINISTIC_RND: [u8; 32] = [0u8; 32];

// SAFETY: these declarations match the kerosene_pq_-namespaced mlkem-native
// and mldsa-native functions that build.rs compiles from vendor/; each call
// site passes buffers of the sizes the C side expects.
unsafe extern "C" {
    fn kerosene_pq_mlkem768_keypair_derand(pk: *mut u8, sk: *mut u8, coins: *const u8) -> c_int;
    fn kerosene_pq_mlkem768_enc_derand(ct: *mut u8, ss: *mut u8, pk: *const u8, coins: *const u8) -> c_int;
    fn kerosene_pq_mlkem768_dec(ss: *mut u8, ct: *const u8, sk: *const u8) -> c_int;

    fn kerosene_pq_mldsa65_keypair_internal(pk: *mut u8, sk: *mut u8, seed: *const u8) -> c_int;
    fn kerosene_pq_mldsa65_signature_internal(
        sig: *mut u8,
        m: *const u8,
        mlen: usize,
        pre: *const u8,
        prelen: usize,
        rnd: *const u8,
        sk: *const u8,
        externalmu: c_int,
    ) -> c_int;
    fn kerosene_pq_mldsa65_verify(
        sig: *const u8,
        m: *const u8,
        mlen: usize,
        ctx: *const u8,
        ctxlen: usize,
        pk: *const u8,
    ) -> c_int;

    #[cfg(test)]
    fn kerosene_pq_mlkem1024_keypair_derand(pk: *mut u8, sk: *mut u8, coins: *const u8) -> c_int;
    #[cfg(test)]
    fn kerosene_pq_mlkem1024_enc_derand(ct: *mut u8, ss: *mut u8, pk: *const u8, coins: *const u8) -> c_int;
    #[cfg(test)]
    fn kerosene_pq_mlkem1024_dec(ss: *mut u8, ct: *const u8, sk: *const u8) -> c_int;

    #[cfg(test)]
    fn kerosene_pq_mldsa87_keypair_internal(pk: *mut u8, sk: *mut u8, seed: *const u8) -> c_int;
    #[cfg(test)]
    fn kerosene_pq_mldsa87_signature_internal(
        sig: *mut u8,
        m: *const u8,
        mlen: usize,
        pre: *const u8,
        prelen: usize,
        rnd: *const u8,
        sk: *const u8,
        externalmu: c_int,
    ) -> c_int;
    #[cfg(test)]
    fn kerosene_pq_mldsa87_verify(
        sig: *const u8,
        m: *const u8,
        mlen: usize,
        ctx: *const u8,
        ctxlen: usize,
        pk: *const u8,
    ) -> c_int;
}

// --- X25519 (x25519-dalek) -------------------------------------------------

pub(crate) fn x25519_public_from_private(sk: &[u8; 32]) -> [u8; X25519_PK_LEN] {
    let secret = X25519StaticSecret::from(*sk);
    X25519PublicKey::from(&secret).to_bytes()
}

pub(crate) fn x25519_dh(sk: &[u8; 32], peer_pk: &[u8; X25519_PK_LEN]) -> Result<Key32> {
    let secret = X25519StaticSecret::from(*sk);
    let shared = secret.diffie_hellman(&X25519PublicKey::from(*peer_pk));
    let mut ss = Key32::zeroed()?;
    ss.copy_from_slice(shared.as_bytes());
    if bool::from(ss[..].ct_eq(&[0u8; 32])) {
        return Err(Error::Decrypt);
    }
    Ok(ss)
}

// --- ML-KEM-768 (mlkem-native) ---------------------------------------------

pub(crate) fn mlkem768_public_from_seed(seed: &[u8; 64]) -> Result<[u8; ML_KEM_768_PK_LEN]> {
    let mut pk = [0u8; ML_KEM_768_PK_LEN];
    let mut sk = Zeroizing::new([0u8; ML_KEM_768_SK_LEN]);
    // SAFETY: buffers match ML-KEM-768 sizes; `sk` is zeroized on drop.
    let rc = unsafe { kerosene_pq_mlkem768_keypair_derand(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_ptr()) };
    if rc != 0 {
        return Err(Error::Decrypt);
    }
    Ok(pk)
}

pub(crate) fn mlkem768_encaps_with_seed(
    pub_bytes: &[u8; ML_KEM_768_PK_LEN],
    seed: &[u8; 32],
) -> Result<([u8; ML_KEM_768_CT_LEN], Key32)> {
    let mut ct = [0u8; ML_KEM_768_CT_LEN];
    let mut ss = Key32::zeroed()?;
    // SAFETY: buffers match ML-KEM-768 sizes; `enc_derand` performs FIPS 203 modulus check.
    let rc = unsafe {
        kerosene_pq_mlkem768_enc_derand(
            ct.as_mut_ptr(),
            ss.as_mut_ptr(),
            pub_bytes.as_ptr(),
            seed.as_ptr(),
        )
    };
    if rc != 0 {
        return Err(Error::Malformed("invalid ML-KEM-768 public key"));
    }
    Ok((ct, ss))
}

pub(crate) fn mlkem768_decaps(seed: &[u8; 64], ct: &[u8; ML_KEM_768_CT_LEN]) -> Result<Key32> {
    let mut pk = [0u8; ML_KEM_768_PK_LEN];
    let mut sk = Zeroizing::new([0u8; ML_KEM_768_SK_LEN]);
    let mut ss = Key32::zeroed()?;
    // SAFETY: buffers match ML-KEM-768 sizes; `sk` is zeroized on drop.
    let rc_kg =
        unsafe { kerosene_pq_mlkem768_keypair_derand(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_ptr()) };
    if rc_kg != 0 {
        return Err(Error::Decrypt);
    }
    // SAFETY: `sk` was produced by `keypair_derand`; `ct` and `ss` match ML-KEM-768 sizes.
    let rc_dec = unsafe { kerosene_pq_mlkem768_dec(ss.as_mut_ptr(), ct.as_ptr(), sk.as_ptr()) };
    if rc_dec != 0 {
        return Err(Error::Decrypt);
    }
    Ok(ss)
}

// --- Ed25519 (ed25519-dalek) -----------------------------------------------

pub(crate) fn ed25519_public_from_seed(seed: &[u8; 32]) -> Result<[u8; ED25519_PK_LEN]> {
    let signing = SigningKey::from_bytes(seed);
    Ok(signing.verifying_key().to_bytes())
}

pub(crate) fn ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> Result<[u8; ED25519_SIG_LEN]> {
    let signing = SigningKey::from_bytes(seed);
    Ok(signing.sign(msg).to_bytes())
}

/// Returns true iff `pk` is a canonical RFC 8032 section 5.1.3 point encoding:
/// `y < 2^255 - 19`, and not either negative-zero (`x = 0, sign = 1`) encoding.
/// `ed25519-dalek`'s `VerifyingKey::from_bytes` follows ZIP-215 (accepting
/// non-canonical encodings), whereas AWS-LC enforces RFC 8032 section 5.1.3.
fn ed25519_pk_is_canonical(pk: &[u8; ED25519_PK_LEN]) -> bool {
    const NEG_ZERO_ONE: [u8; 32] = [
        0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80,
    ];
    const NEG_ZERO_MINUS_ONE: [u8; 32] = [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ];
    if *pk == NEG_ZERO_ONE || *pk == NEG_ZERO_MINUS_ONE {
        return false;
    }
    // p = 2^255 - 19: little-endian bytes are [0xed, 0xff, ..., 0xff, 0x7f].
    // Mask off the sign bit (bit 255) and require y < p.
    if (pk[31] & 0x7f) < 0x7f {
        return true;
    }
    if pk[1..31].iter().any(|&b| b != 0xff) {
        return true;
    }
    pk[0] < 0xed
}

pub(crate) fn ed25519_verify(pk: &[u8; ED25519_PK_LEN], msg: &[u8], sig: &[u8; ED25519_SIG_LEN]) -> bool {
    if !ed25519_pk_is_canonical(pk) {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_bytes(pk) else {
        return false;
    };
    let sig = Signature::from_bytes(sig);
    vk.verify(msg, &sig).is_ok()
}

// --- ML-DSA-65 (mldsa-native) ----------------------------------------------

pub(crate) fn mldsa65_public_from_seed(seed: &[u8; 32]) -> Result<[u8; ML_DSA_65_PK_LEN]> {
    let mut pk = [0u8; ML_DSA_65_PK_LEN];
    let mut sk = Zeroizing::new([0u8; ML_DSA_65_SK_LEN]);
    // SAFETY: buffers match ML-DSA-65 sizes; `sk` is zeroized on drop.
    let rc = unsafe { kerosene_pq_mldsa65_keypair_internal(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_ptr()) };
    if rc != 0 {
        return Err(Error::Decrypt);
    }
    Ok(pk)
}

fn mldsa65_sign(seed: &[u8; 32], msg: &[u8]) -> Result<[u8; ML_DSA_65_SIG_LEN]> {
    let mut pk = [0u8; ML_DSA_65_PK_LEN];
    let mut sk = Zeroizing::new([0u8; ML_DSA_65_SK_LEN]);
    // SAFETY: buffers match ML-DSA-65 sizes; `sk` is zeroized on drop.
    let rc_kg =
        unsafe { kerosene_pq_mldsa65_keypair_internal(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_ptr()) };
    if rc_kg != 0 {
        return Err(Error::SignatureInvalid);
    }
    let mut sig = [0u8; ML_DSA_65_SIG_LEN];
    let msg_ptr = if msg.is_empty() {
        core::ptr::null()
    } else {
        msg.as_ptr()
    };
    // SAFETY: pure ML-DSA-65 deterministic signing (empty context, rnd = 0^32).
    let rc = unsafe {
        kerosene_pq_mldsa65_signature_internal(
            sig.as_mut_ptr(),
            msg_ptr,
            msg.len(),
            PURE_EMPTY_CTX_PREFIX.as_ptr(),
            PURE_EMPTY_CTX_PREFIX.len(),
            DETERMINISTIC_RND.as_ptr(),
            sk.as_ptr(),
            0,
        )
    };
    if rc != 0 {
        return Err(Error::SignatureInvalid);
    }
    Ok(sig)
}

fn mldsa65_verify(pk: &[u8; ML_DSA_65_PK_LEN], msg: &[u8], sig: &[u8; ML_DSA_65_SIG_LEN]) -> bool {
    let msg_ptr = if msg.is_empty() {
        core::ptr::null()
    } else {
        msg.as_ptr()
    };
    // SAFETY: buffers match ML-DSA-65 sizes; empty context (NULL, 0).
    unsafe {
        kerosene_pq_mldsa65_verify(
            sig.as_ptr(),
            msg_ptr,
            msg.len(),
            core::ptr::null(),
            0,
            pk.as_ptr(),
        ) == 0
    }
}

pub(crate) fn hybrid_sign(ed_seed: &[u8; 32], mldsa_seed: &[u8; 32], msg: &[u8]) -> Result<HybridSignature> {
    let sig_ed = ed25519_sign(ed_seed, msg)?;
    let sig_mldsa = mldsa65_sign(mldsa_seed, msg)?;
    Ok(HybridSignature::from_parts(sig_ed, sig_mldsa))
}

pub(crate) fn hybrid_verify(
    pk_ed: &[u8; ED25519_PK_LEN],
    pk_mldsa: &[u8; ML_DSA_65_PK_LEN],
    msg: &[u8],
    sig: &HybridSignature,
) -> Result<()> {
    let ed_ok = ed25519_verify(pk_ed, msg, sig.ed25519());
    let ml_ok = mldsa65_verify(pk_mldsa, msg, sig.ml_dsa_65());
    if ed_ok && ml_ok {
        Ok(())
    } else {
        Err(Error::SignatureInvalid)
    }
}

// --- Suite 2 test helpers (ML-KEM-1024 & ML-DSA-87 compiled in pipeline) ---

#[cfg(test)]
pub(crate) fn mlkem1024_public_from_seed(seed: &[u8; 64]) -> Result<[u8; ML_KEM_1024_PK_LEN]> {
    let mut pk = [0u8; ML_KEM_1024_PK_LEN];
    let mut sk = Zeroizing::new([0u8; ML_KEM_1024_SK_LEN]);
    // SAFETY: buffers match ML-KEM-1024 sizes; `sk` is zeroized on drop.
    let rc = unsafe { kerosene_pq_mlkem1024_keypair_derand(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_ptr()) };
    if rc != 0 {
        return Err(Error::Decrypt);
    }
    Ok(pk)
}

#[cfg(test)]
pub(crate) fn mlkem1024_encaps_with_seed(
    pub_bytes: &[u8; ML_KEM_1024_PK_LEN],
    seed: &[u8; 32],
) -> Result<([u8; ML_KEM_1024_CT_LEN], Key32)> {
    let mut ct = [0u8; ML_KEM_1024_CT_LEN];
    let mut ss = Key32::zeroed()?;
    // SAFETY: buffers match ML-KEM-1024 sizes.
    let rc = unsafe {
        kerosene_pq_mlkem1024_enc_derand(
            ct.as_mut_ptr(),
            ss.as_mut_ptr(),
            pub_bytes.as_ptr(),
            seed.as_ptr(),
        )
    };
    if rc != 0 {
        return Err(Error::Malformed("invalid ML-KEM-1024 public key"));
    }
    Ok((ct, ss))
}

#[cfg(test)]
pub(crate) fn mlkem1024_decaps(seed: &[u8; 64], ct: &[u8; ML_KEM_1024_CT_LEN]) -> Result<Key32> {
    let mut pk = [0u8; ML_KEM_1024_PK_LEN];
    let mut sk = Zeroizing::new([0u8; ML_KEM_1024_SK_LEN]);
    let mut ss = Key32::zeroed()?;
    // SAFETY: buffers match ML-KEM-1024 sizes.
    let rc_kg =
        unsafe { kerosene_pq_mlkem1024_keypair_derand(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_ptr()) };
    if rc_kg != 0 {
        return Err(Error::Decrypt);
    }
    // SAFETY: buffers match ML-KEM-1024 sizes.
    let rc_dec = unsafe { kerosene_pq_mlkem1024_dec(ss.as_mut_ptr(), ct.as_ptr(), sk.as_ptr()) };
    if rc_dec != 0 {
        return Err(Error::Decrypt);
    }
    Ok(ss)
}

#[cfg(test)]
pub(crate) fn mldsa87_public_from_seed(seed: &[u8; 32]) -> Result<[u8; ML_DSA_87_PK_LEN]> {
    let mut pk = [0u8; ML_DSA_87_PK_LEN];
    let mut sk = Zeroizing::new([0u8; ML_DSA_87_SK_LEN]);
    // SAFETY: buffers match ML-DSA-87 sizes.
    let rc = unsafe { kerosene_pq_mldsa87_keypair_internal(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_ptr()) };
    if rc != 0 {
        return Err(Error::Decrypt);
    }
    Ok(pk)
}

#[cfg(test)]
pub(crate) fn mldsa87_sign(seed: &[u8; 32], msg: &[u8]) -> Result<[u8; ML_DSA_87_SIG_LEN]> {
    let mut pk = [0u8; ML_DSA_87_PK_LEN];
    let mut sk = Zeroizing::new([0u8; ML_DSA_87_SK_LEN]);
    // SAFETY: buffers match ML-DSA-87 sizes.
    let rc_kg =
        unsafe { kerosene_pq_mldsa87_keypair_internal(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_ptr()) };
    if rc_kg != 0 {
        return Err(Error::SignatureInvalid);
    }
    let mut sig = [0u8; ML_DSA_87_SIG_LEN];
    let msg_ptr = if msg.is_empty() {
        core::ptr::null()
    } else {
        msg.as_ptr()
    };
    // SAFETY: pure ML-DSA-87 deterministic signing (empty context, rnd = 0^32).
    let rc = unsafe {
        kerosene_pq_mldsa87_signature_internal(
            sig.as_mut_ptr(),
            msg_ptr,
            msg.len(),
            PURE_EMPTY_CTX_PREFIX.as_ptr(),
            PURE_EMPTY_CTX_PREFIX.len(),
            DETERMINISTIC_RND.as_ptr(),
            sk.as_ptr(),
            0,
        )
    };
    if rc != 0 {
        return Err(Error::SignatureInvalid);
    }
    Ok(sig)
}

#[cfg(test)]
pub(crate) fn mldsa87_verify(pk: &[u8; ML_DSA_87_PK_LEN], msg: &[u8], sig: &[u8; ML_DSA_87_SIG_LEN]) -> bool {
    let msg_ptr = if msg.is_empty() {
        core::ptr::null()
    } else {
        msg.as_ptr()
    };
    // SAFETY: buffers match ML-DSA-87 sizes; empty context.
    unsafe {
        kerosene_pq_mldsa87_verify(
            sig.as_ptr(),
            msg_ptr,
            msg.len(),
            core::ptr::null(),
            0,
            pk.as_ptr(),
        ) == 0
    }
}
