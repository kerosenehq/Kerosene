//! Post-quantum and hybrid Curve25519 primitives (FORMAT.md sections 13 and 16).
//!
//! - Linux / Android: AWS-LC (`aws-lc-sys`, formally verified `mlkem-native`,
//!   `mldsa-native`, `X25519`, `Ed25519`).
//! - wasm32: vendored `mlkem-native` + `mldsa-native` compiled with clang and
//!   `x25519-dalek` + `ed25519-dalek` ([`crate::pq_wasm`]), cross-verified
//!   against AWS-LC in tests.
//!
//! Both the device unlock slots (section 13) and the drop items (section 16) share the single
//! [`hybrid_kem_combine`] IND-CCA2 combiner — never forked.

#[cfg(any(target_os = "linux", target_os = "android"))]
use rand_core::CryptoRng;
use sha2::{Digest, Sha256};

use crate::Result;
use crate::device::{ML_KEM_768_CT_LEN, ML_KEM_768_PK_LEN, X25519_PK_LEN};
use crate::keys::hkdf32;
use crate::secret::{Key32, SecretBuf};
use crate::suite::labels;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod native {
    use core::ptr;
    use std::sync::Once;

    use aws_lc_sys as sys;
    use subtle::ConstantTimeEq;

    use crate::device::{
        ED25519_PK_LEN, ED25519_SIG_LEN, HybridSignature, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN,
        ML_KEM_768_CT_LEN, ML_KEM_768_PK_LEN, X25519_PK_LEN,
    };
    use crate::secret::{Key32, SecretBuf};
    use crate::{Error, Result};

    fn init_awslc() {
        static INIT: Once = Once::new();
        // SAFETY: idempotent library initialization.
        INIT.call_once(|| unsafe { sys::CRYPTO_library_init() });
    }

    struct PKey(*mut sys::EVP_PKEY);
    impl Drop for PKey {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: owns the EVP_PKEY returned by AWS-LC.
                unsafe { sys::EVP_PKEY_free(self.0) };
            }
        }
    }

    struct PKeyCtx(*mut sys::EVP_PKEY_CTX);
    impl Drop for PKeyCtx {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: owns the EVP_PKEY_CTX returned by AWS-LC.
                unsafe { sys::EVP_PKEY_CTX_free(self.0) };
            }
        }
    }

    struct MdCtx(*mut sys::EVP_MD_CTX);
    impl Drop for MdCtx {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: owns the EVP_MD_CTX returned by AWS-LC.
                unsafe { sys::EVP_MD_CTX_free(self.0) };
            }
        }
    }

    // --- X25519 ------------------------------------------------------------

    pub(crate) fn x25519_public_from_private(sk: &[u8; 32]) -> [u8; X25519_PK_LEN] {
        init_awslc();
        let mut pk = [0u8; X25519_PK_LEN];
        // SAFETY: both pointers refer to 32-byte arrays.
        unsafe { sys::X25519_public_from_private(pk.as_mut_ptr(), sk.as_ptr()) };
        pk
    }

    pub(crate) fn x25519_dh(sk: &[u8; 32], peer_pk: &[u8; X25519_PK_LEN]) -> Result<Key32> {
        init_awslc();
        let mut ss = Key32::zeroed()?;
        // SAFETY: pointers refer to 32-byte buffers.
        let ok = unsafe { sys::X25519(ss.as_mut_ptr(), sk.as_ptr(), peer_pk.as_ptr()) };
        if ok != 1 || bool::from(ss[..].ct_eq(&[0u8; 32])) {
            return Err(Error::Decrypt);
        }
        Ok(ss)
    }

    // --- ML-KEM-768 --------------------------------------------------------

    fn mlkem768_key_from_seed(seed: &[u8; 64]) -> Result<PKey> {
        init_awslc();
        // SAFETY: standard AWS-LC EVP_PKEY_CTX lifecycle for deterministic ML-KEM-768 keygen.
        unsafe {
            let ctx = PKeyCtx(sys::EVP_PKEY_CTX_new_id(sys::EVP_PKEY_KEM, ptr::null_mut()));
            if ctx.0.is_null() {
                return Err(Error::OutOfMemory);
            }
            if sys::EVP_PKEY_CTX_kem_set_params(ctx.0, sys::NID_MLKEM768) != 1 {
                return Err(Error::Decrypt);
            }
            if sys::EVP_PKEY_keygen_init(ctx.0) != 1 {
                return Err(Error::Decrypt);
            }
            let mut pkey: *mut sys::EVP_PKEY = ptr::null_mut();
            let mut seed_len = seed.len();
            if sys::EVP_PKEY_keygen_deterministic(ctx.0, &mut pkey, seed.as_ptr(), &mut seed_len) != 1
                || pkey.is_null()
            {
                return Err(Error::Decrypt);
            }
            Ok(PKey(pkey))
        }
    }

    pub(crate) fn mlkem768_public_from_seed(seed: &[u8; 64]) -> Result<[u8; ML_KEM_768_PK_LEN]> {
        let pkey = mlkem768_key_from_seed(seed)?;
        let mut pk = [0u8; ML_KEM_768_PK_LEN];
        let mut len = pk.len();
        // SAFETY: `pkey` is a valid ML-KEM-768 key and `pk` has 1184 bytes.
        let ok = unsafe { sys::EVP_PKEY_get_raw_public_key(pkey.0, pk.as_mut_ptr(), &mut len) };
        if ok != 1 || len != ML_KEM_768_PK_LEN {
            return Err(Error::Decrypt);
        }
        Ok(pk)
    }

    pub(crate) fn mlkem768_encaps_with_seed(
        pub_bytes: &[u8; ML_KEM_768_PK_LEN],
        seed: &[u8; 32],
    ) -> Result<([u8; ML_KEM_768_CT_LEN], Key32)> {
        init_awslc();
        // SAFETY: AWS-LC public key import + deterministic encapsulation into fixed-size buffers.
        unsafe {
            let pk = PKey(sys::EVP_PKEY_kem_new_raw_public_key(
                sys::NID_MLKEM768,
                pub_bytes.as_ptr(),
                pub_bytes.len(),
            ));
            if pk.0.is_null() {
                return Err(Error::Malformed("invalid ML-KEM-768 public key"));
            }
            let ctx = PKeyCtx(sys::EVP_PKEY_CTX_new(pk.0, ptr::null_mut()));
            if ctx.0.is_null() {
                return Err(Error::OutOfMemory);
            }
            let mut ct = [0u8; ML_KEM_768_CT_LEN];
            let mut ct_len = ct.len();
            let mut ss = Key32::zeroed()?;
            let mut ss_len = 32usize;
            let mut seed_len = seed.len();
            let ok = sys::EVP_PKEY_encapsulate_deterministic(
                ctx.0,
                ct.as_mut_ptr(),
                &mut ct_len,
                ss.as_mut_ptr(),
                &mut ss_len,
                seed.as_ptr(),
                &mut seed_len,
            );
            if ok != 1 || ct_len != ML_KEM_768_CT_LEN || ss_len != 32 {
                return Err(Error::Malformed("ML-KEM-768 encapsulation failed"));
            }
            Ok((ct, ss))
        }
    }

    pub(crate) fn mlkem768_decaps(seed: &[u8; 64], ct: &[u8; ML_KEM_768_CT_LEN]) -> Result<Key32> {
        let sk = mlkem768_key_from_seed(seed)?;
        // SAFETY: `sk` is a valid ML-KEM-768 private key, `ct` is 1088 bytes, `ss` is 32 bytes.
        unsafe {
            let ctx = PKeyCtx(sys::EVP_PKEY_CTX_new(sk.0, ptr::null_mut()));
            if ctx.0.is_null() {
                return Err(Error::OutOfMemory);
            }
            let mut ss = Key32::zeroed()?;
            let mut ss_len = 32usize;
            let ok = sys::EVP_PKEY_decapsulate(
                ctx.0,
                ss.as_mut_ptr(),
                &mut ss_len,
                ct.as_ptr().cast_mut(),
                ct.len(),
            );
            if ok != 1 || ss_len != 32 {
                return Err(Error::Decrypt);
            }
            Ok(ss)
        }
    }

    // --- Ed25519 + ML-DSA-65 hybrid signatures (FORMAT.md 13.6) ------------

    pub(crate) fn ed25519_public_from_seed(seed: &[u8; 32]) -> Result<[u8; ED25519_PK_LEN]> {
        init_awslc();
        let mut pk = [0u8; ED25519_PK_LEN];
        let mut priv_k = SecretBuf::new(64)?;
        priv_k.resize(64)?;
        // SAFETY: pk is 32 bytes, priv_k is 64 bytes, seed is 32 bytes.
        unsafe {
            sys::ED25519_keypair_from_seed(
                pk.as_mut_ptr(),
                priv_k.as_mut_slice().as_mut_ptr(),
                seed.as_ptr(),
            );
        }
        Ok(pk)
    }

    fn ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> Result<[u8; ED25519_SIG_LEN]> {
        init_awslc();
        let mut pk = [0u8; ED25519_PK_LEN];
        let mut priv_k = SecretBuf::new(64)?;
        priv_k.resize(64)?;
        let mut sig = [0u8; ED25519_SIG_LEN];
        // SAFETY: buffers match Ed25519 lengths; priv_k is wiped on drop.
        let ok = unsafe {
            sys::ED25519_keypair_from_seed(
                pk.as_mut_ptr(),
                priv_k.as_mut_slice().as_mut_ptr(),
                seed.as_ptr(),
            );
            sys::ED25519_sign(
                sig.as_mut_ptr(),
                msg.as_ptr(),
                msg.len(),
                priv_k.as_slice().as_ptr(),
            )
        };
        if ok != 1 {
            return Err(Error::SignatureInvalid);
        }
        Ok(sig)
    }

    pub(super) fn ed25519_verify(pk: &[u8; ED25519_PK_LEN], msg: &[u8], sig: &[u8; ED25519_SIG_LEN]) -> bool {
        init_awslc();
        // SAFETY: all slices have exact Ed25519 lengths.
        unsafe { sys::ED25519_verify(msg.as_ptr(), msg.len(), sig.as_ptr(), pk.as_ptr()) == 1 }
    }

    fn mldsa65_key_from_seed(seed: &[u8; 32]) -> Result<PKey> {
        init_awslc();
        // SAFETY: 32-byte FIPS 204 seed.
        let pkey =
            unsafe { sys::EVP_PKEY_pqdsa_new_raw_private_key(sys::NID_MLDSA65, seed.as_ptr(), seed.len()) };
        if pkey.is_null() {
            return Err(Error::Decrypt);
        }
        Ok(PKey(pkey))
    }

    pub(crate) fn mldsa65_public_from_seed(seed: &[u8; 32]) -> Result<[u8; ML_DSA_65_PK_LEN]> {
        let sk = mldsa65_key_from_seed(seed)?;
        let mut pk = [0u8; ML_DSA_65_PK_LEN];
        let mut len = pk.len();
        // SAFETY: `sk` is a valid ML-DSA-65 key and `pk` has 1952 bytes.
        let ok = unsafe { sys::EVP_PKEY_get_raw_public_key(sk.0, pk.as_mut_ptr(), &mut len) };
        if ok != 1 || len != ML_DSA_65_PK_LEN {
            return Err(Error::Decrypt);
        }
        Ok(pk)
    }

    fn mldsa65_sign(seed: &[u8; 32], msg: &[u8]) -> Result<[u8; ML_DSA_65_SIG_LEN]> {
        let sk = mldsa65_key_from_seed(seed)?;
        // SAFETY: AWS-LC pure ML-DSA-65 one-shot sign with empty context.
        unsafe {
            let md = MdCtx(sys::EVP_MD_CTX_new());
            if md.0.is_null() {
                return Err(Error::OutOfMemory);
            }
            if sys::EVP_DigestSignInit(md.0, ptr::null_mut(), ptr::null(), ptr::null_mut(), sk.0) != 1 {
                return Err(Error::SignatureInvalid);
            }
            let mut sig = [0u8; ML_DSA_65_SIG_LEN];
            let mut sig_len = sig.len();
            if sys::EVP_DigestSign(md.0, sig.as_mut_ptr(), &mut sig_len, msg.as_ptr(), msg.len()) != 1
                || sig_len != ML_DSA_65_SIG_LEN
            {
                return Err(Error::SignatureInvalid);
            }
            Ok(sig)
        }
    }

    fn mldsa65_verify(pk_bytes: &[u8; ML_DSA_65_PK_LEN], msg: &[u8], sig: &[u8; ML_DSA_65_SIG_LEN]) -> bool {
        init_awslc();
        // SAFETY: AWS-LC pure ML-DSA-65 one-shot verify with empty context.
        unsafe {
            let pk = PKey(sys::EVP_PKEY_pqdsa_new_raw_public_key(
                sys::NID_MLDSA65,
                pk_bytes.as_ptr(),
                pk_bytes.len(),
            ));
            if pk.0.is_null() {
                return false;
            }
            let md = MdCtx(sys::EVP_MD_CTX_new());
            if md.0.is_null() {
                return false;
            }
            if sys::EVP_DigestVerifyInit(md.0, ptr::null_mut(), ptr::null(), ptr::null_mut(), pk.0) != 1 {
                return false;
            }
            sys::EVP_DigestVerify(md.0, sig.as_ptr(), sig.len(), msg.as_ptr(), msg.len()) == 1
        }
    }

    pub(crate) fn hybrid_sign(
        ed_seed: &[u8; 32],
        mldsa_seed: &[u8; 32],
        msg: &[u8],
    ) -> Result<HybridSignature> {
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
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use native::{
    ed25519_public_from_seed, hybrid_sign, hybrid_verify, mldsa65_public_from_seed, mlkem768_decaps,
    mlkem768_encaps_with_seed, mlkem768_public_from_seed, x25519_dh, x25519_public_from_private,
};

#[cfg(target_arch = "wasm32")]
pub(crate) use crate::pq_wasm::{
    ed25519_public_from_seed, hybrid_sign, hybrid_verify, mldsa65_public_from_seed, mlkem768_decaps,
    mlkem768_encaps_with_seed, mlkem768_public_from_seed, x25519_dh, x25519_public_from_private,
};

// --- Shared hybrid KEM combiner (FORMAT.md 13.4 & 16) ----------------------

#[allow(clippy::too_many_arguments)]
fn hybrid_kem_combine(
    vault_id: &[u8; 16],
    label: &[u8],
    context: &[u8],
    eph_pk_x: &[u8; X25519_PK_LEN],
    pk_x: &[u8; X25519_PK_LEN],
    ct_ml: &[u8; ML_KEM_768_CT_LEN],
    pk_ml: &[u8; ML_KEM_768_PK_LEN],
    ss_ml: &Key32,
    ss_x: &Key32,
) -> Result<Key32> {
    let mut h = Sha256::new();
    h.update(labels::KEM_X25519_MLKEM768);
    h.update(eph_pk_x);
    h.update(pk_x);
    h.update(ct_ml);
    h.update(pk_ml);
    let kem_hash: [u8; 32] = h.finalize().into();

    let mut ikm = SecretBuf::new(64)?;
    ikm.extend_from_slice(&ss_ml[..])?;
    ikm.extend_from_slice(&ss_x[..])?;

    let mut info = Vec::with_capacity(label.len() + context.len() + 32);
    info.extend_from_slice(label);
    info.extend_from_slice(context);
    info.extend_from_slice(&kem_hash);

    hkdf32(vault_id, ikm.as_slice(), &info)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn kem_encaps_with(
    vault_id: &[u8; 16],
    label: &[u8],
    context: &[u8],
    pk_x: &[u8; X25519_PK_LEN],
    pk_ml: &[u8; ML_KEM_768_PK_LEN],
    eph_sk_x: &[u8; 32],
    ml_seed: &[u8; 32],
) -> Result<([u8; X25519_PK_LEN], [u8; ML_KEM_768_CT_LEN], Key32)> {
    let eph_pk_x = x25519_public_from_private(eph_sk_x);
    let ss_x = x25519_dh(eph_sk_x, pk_x)?;
    let (ct_ml, ss_ml) = mlkem768_encaps_with_seed(pk_ml, ml_seed)?;
    let key = hybrid_kem_combine(
        vault_id, label, context, &eph_pk_x, pk_x, &ct_ml, pk_ml, &ss_ml, &ss_x,
    )?;
    Ok((eph_pk_x, ct_ml, key))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn kem_encaps<R: CryptoRng + ?Sized>(
    rng: &mut R,
    vault_id: &[u8; 16],
    label: &[u8],
    context: &[u8],
    pk_x: &[u8; X25519_PK_LEN],
    pk_ml: &[u8; ML_KEM_768_PK_LEN],
) -> Result<([u8; X25519_PK_LEN], [u8; ML_KEM_768_CT_LEN], Key32)> {
    let mut eph_sk_x = Key32::zeroed()?;
    rng.fill_bytes(&mut eph_sk_x[..]);
    let mut ml_seed = Key32::zeroed()?;
    rng.fill_bytes(&mut ml_seed[..]);
    kem_encaps_with(vault_id, label, context, pk_x, pk_ml, &eph_sk_x, &ml_seed)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn kem_decaps(
    vault_id: &[u8; 16],
    label: &[u8],
    context: &[u8],
    sk_x: &[u8; 32],
    pk_x: &[u8; X25519_PK_LEN],
    seed_ml: &[u8; 64],
    pk_ml: &[u8; ML_KEM_768_PK_LEN],
    eph_pk_x: &[u8; X25519_PK_LEN],
    ct_ml: &[u8; ML_KEM_768_CT_LEN],
) -> Result<Key32> {
    let ss_x = x25519_dh(sk_x, eph_pk_x)?;
    let ss_ml = mlkem768_decaps(seed_ml, ct_ml)?;
    hybrid_kem_combine(
        vault_id, label, context, eph_pk_x, pk_x, ct_ml, pk_ml, &ss_ml, &ss_x,
    )
}

// --- Device unlock slot wrappers (section 13) -------------------------------

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    feature = "insecure-test-params"
))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn hybrid_kem_encaps_with(
    vault_id: &[u8; 16],
    device_id: &crate::device::DeviceId,
    dev_pk_x: &[u8; X25519_PK_LEN],
    dev_pk_ml: &[u8; ML_KEM_768_PK_LEN],
    eph_sk_x: &[u8; 32],
    ml_seed: &[u8; 32],
) -> Result<([u8; X25519_PK_LEN], [u8; ML_KEM_768_CT_LEN], Key32)> {
    kem_encaps_with(
        vault_id,
        labels::SLOT_DEVICE,
        device_id.as_bytes(),
        dev_pk_x,
        dev_pk_ml,
        eph_sk_x,
        ml_seed,
    )
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn hybrid_kem_encaps<R: CryptoRng + ?Sized>(
    rng: &mut R,
    vault_id: &[u8; 16],
    device_id: &crate::device::DeviceId,
    dev_pk_x: &[u8; X25519_PK_LEN],
    dev_pk_ml: &[u8; ML_KEM_768_PK_LEN],
) -> Result<([u8; X25519_PK_LEN], [u8; ML_KEM_768_CT_LEN], Key32)> {
    kem_encaps(
        rng,
        vault_id,
        labels::SLOT_DEVICE,
        device_id.as_bytes(),
        dev_pk_x,
        dev_pk_ml,
    )
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn hybrid_kem_decaps(
    vault_id: &[u8; 16],
    device_id: &crate::device::DeviceId,
    sk_x: &[u8; 32],
    dev_pk_x: &[u8; X25519_PK_LEN],
    seed_ml: &[u8; 64],
    dev_pk_ml: &[u8; ML_KEM_768_PK_LEN],
    eph_pk_x: &[u8; X25519_PK_LEN],
    ct_ml: &[u8; ML_KEM_768_CT_LEN],
) -> Result<Key32> {
    kem_decaps(
        vault_id,
        labels::SLOT_DEVICE,
        device_id.as_bytes(),
        sk_x,
        dev_pk_x,
        seed_ml,
        dev_pk_ml,
        eph_pk_x,
        ct_ml,
    )
}

#[cfg(all(test, any(target_os = "linux", target_os = "android"), kerosene_pq_c_host))]
mod tests {
    use super::*;
    use crate::pq_wasm;
    use aws_lc_sys as sys;
    use core::ptr;
    use rand_chacha::ChaCha20Rng;
    use rand_core::{Rng, SeedableRng};

    /// Pure-Rust wasm32 X25519 and ML-KEM-768 must agree bit-for-bit with AWS-LC
    /// (`mlkem-native` + `X25519`), including implicit rejection and invalid keys.
    #[test]
    fn awslc_and_wasm_pq_agree() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xB2_0001);

        // X25519: 32 random pairs + low-order point rejection.
        for _ in 0..32 {
            let mut sk1 = [0u8; 32];
            let mut sk2 = [0u8; 32];
            rng.fill_bytes(&mut sk1);
            rng.fill_bytes(&mut sk2);
            let pk1_a = native::x25519_public_from_private(&sk1);
            let pk1_w = pq_wasm::x25519_public_from_private(&sk1);
            assert_eq!(pk1_a, pk1_w, "X25519 pubkey mismatch");

            let pk2_a = native::x25519_public_from_private(&sk2);
            let ss_a = native::x25519_dh(&sk1, &pk2_a).unwrap();
            let ss_w = pq_wasm::x25519_dh(&sk1, &pk2_a).unwrap();
            assert_eq!(&ss_a[..], &ss_w[..], "X25519 DH mismatch");
        }
        // Low-order all-zero point must be rejected by both.
        let mut sk = [7u8; 32];
        assert!(native::x25519_dh(&sk, &[0u8; 32]).is_err());
        assert!(pq_wasm::x25519_dh(&sk, &[0u8; 32]).is_err());
        sk[0] = 9;
        assert!(pq_wasm::x25519_dh(&sk, &[0u8; 32]).is_err());

        // ML-KEM-768: 16 random seeds, encaps, decaps, and implicit rejection.
        for _ in 0..16 {
            let mut seed = [0u8; 64];
            let mut m = [0u8; 32];
            rng.fill_bytes(&mut seed);
            rng.fill_bytes(&mut m);

            let pk_a = native::mlkem768_public_from_seed(&seed).unwrap();
            let pk_w = pq_wasm::mlkem768_public_from_seed(&seed).unwrap();
            assert_eq!(pk_a, pk_w, "ML-KEM-768 keygen mismatch");

            let (ct_a, ss_a) = native::mlkem768_encaps_with_seed(&pk_a, &m).unwrap();
            let (ct_w, ss_w) = pq_wasm::mlkem768_encaps_with_seed(&pk_w, &m).unwrap();
            assert_eq!(ct_a, ct_w, "ML-KEM-768 ciphertext mismatch");
            assert_eq!(&ss_a[..], &ss_w[..], "ML-KEM-768 encaps shared secret mismatch");

            let dec_a = native::mlkem768_decaps(&seed, &ct_w).unwrap();
            let dec_w = pq_wasm::mlkem768_decaps(&seed, &ct_a).unwrap();
            assert_eq!(&dec_a[..], &ss_a[..]);
            assert_eq!(&dec_w[..], &ss_a[..]);

            // Corrupted ciphertext must produce identical implicit-rejection key.
            let mut bad_ct = ct_a;
            bad_ct[42] ^= 0x80;
            let rej_a = native::mlkem768_decaps(&seed, &bad_ct).unwrap();
            let rej_w = pq_wasm::mlkem768_decaps(&seed, &bad_ct).unwrap();
            assert_eq!(&rej_a[..], &rej_w[..], "ML-KEM-768 implicit rejection mismatch");
            assert_ne!(&rej_a[..], &ss_a[..]);
        }

        // Malformed public key (coefficient >= 3329) must be rejected by both.
        let mut bad_pk = [0u8; ML_KEM_768_PK_LEN];
        bad_pk[0] = 0xff;
        bad_pk[1] = 0x0f; // 4095 >= 3329
        assert!(native::mlkem768_encaps_with_seed(&bad_pk, &[1u8; 32]).is_err());
        assert!(pq_wasm::mlkem768_encaps_with_seed(&bad_pk, &[1u8; 32]).is_err());
    }

    /// WebAssembly Ed25519 (`ed25519-dalek`) and ML-DSA-65 (`mldsa-native`) must
    /// agree with AWS-LC (`ED25519` + `mldsa-native`): identical public keys,
    /// identical Ed25519 signatures, and cross-verifying ML-DSA-65 signatures in
    /// both directions.
    #[test]
    fn awslc_and_wasm_sig_agree() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xB5A_0001);

        // Ed25519: 16 random seeds + messages.
        for i in 0..16 {
            let mut seed = [0u8; 32];
            rng.fill_bytes(&mut seed);
            let msg = format!("kerosene backup manifest test #{i}");
            let pk_a = native::ed25519_public_from_seed(&seed).unwrap();
            let pk_w = pq_wasm::ed25519_public_from_seed(&seed).unwrap();
            assert_eq!(pk_a, pk_w, "Ed25519 pubkey mismatch");

            let sig_a = native::hybrid_sign(&seed, &seed, msg.as_bytes()).unwrap();
            let sig_w = pq_wasm::hybrid_sign(&seed, &seed, msg.as_bytes()).unwrap();
            assert_eq!(sig_a.ed25519(), sig_w.ed25519(), "Ed25519 signature mismatch");
            assert!(pq_wasm::ed25519_verify(&pk_a, msg.as_bytes(), sig_a.ed25519()));

            // ML-DSA-65 public keys must match bit-for-bit, and signatures cross-verify.
            let mpk_a = native::mldsa65_public_from_seed(&seed).unwrap();
            let mpk_w = pq_wasm::mldsa65_public_from_seed(&seed).unwrap();
            assert_eq!(mpk_a, mpk_w, "ML-DSA-65 pubkey mismatch");

            assert!(native::hybrid_verify(&pk_a, &mpk_a, msg.as_bytes(), &sig_w).is_ok());
            assert!(pq_wasm::hybrid_verify(&pk_w, &mpk_w, msg.as_bytes(), &sig_a).is_ok());
            assert!(pq_wasm::hybrid_verify(&pk_w, &mpk_w, msg.as_bytes(), &sig_w).is_ok());

            // Deterministic ML-DSA-65 signing must repeat identically.
            let sig_w2 = pq_wasm::hybrid_sign(&seed, &seed, msg.as_bytes()).unwrap();
            assert_eq!(
                sig_w.ml_dsa_65(),
                sig_w2.ml_dsa_65(),
                "ML-DSA-65 signing not deterministic"
            );

            // Tampering either half must be rejected by both.
            let mut bad_ed = sig_w.to_bytes();
            bad_ed[0] ^= 1;
            let bad_ed = crate::device::HybridSignature::from_bytes(&bad_ed).unwrap();
            assert!(native::hybrid_verify(&pk_a, &mpk_a, msg.as_bytes(), &bad_ed).is_err());
            assert!(pq_wasm::hybrid_verify(&pk_w, &mpk_w, msg.as_bytes(), &bad_ed).is_err());

            let mut bad_ml = sig_w.to_bytes();
            bad_ml[64] ^= 1;
            let bad_ml = crate::device::HybridSignature::from_bytes(&bad_ml).unwrap();
            assert!(native::hybrid_verify(&pk_a, &mpk_a, msg.as_bytes(), &bad_ml).is_err());
            assert!(pq_wasm::hybrid_verify(&pk_w, &mpk_w, msg.as_bytes(), &bad_ml).is_err());
        }
    }

    /// ML-KEM-1024 and ML-DSA-87 compiled into the same multi-level C pipeline
    /// must agree bit-for-bit with AWS-LC (`NID_MLKEM1024` / `NID_MLDSA87`).
    #[test]
    fn awslc_and_wasm_pq_1024_and_87_agree() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xB2_1024);

        // SAFETY: AWS-LC EVP lifecycle for ML-KEM-1024 and ML-DSA-87 cross-verification.
        unsafe { sys::CRYPTO_library_init() };

        for _ in 0..8 {
            let mut seed = [0u8; 64];
            let mut m = [0u8; 32];
            rng.fill_bytes(&mut seed);
            rng.fill_bytes(&mut m);

            let pk_w = pq_wasm::mlkem1024_public_from_seed(&seed).unwrap();
            let (ct_w, ss_w) = pq_wasm::mlkem1024_encaps_with_seed(&pk_w, &m).unwrap();
            let dec_w = pq_wasm::mlkem1024_decaps(&seed, &ct_w).unwrap();
            assert_eq!(&dec_w[..], &ss_w[..]);

            // Cross-check against AWS-LC ML-KEM-1024.
            // SAFETY: every pointer passed is either null where AWS-LC allows
            // it, a context or key AWS-LC just returned (checked non-null), or
            // a live local buffer whose length is passed alongside it.
            unsafe {
                let ctx = sys::EVP_PKEY_CTX_new_id(sys::EVP_PKEY_KEM, ptr::null_mut());
                assert!(!ctx.is_null());
                assert_eq!(sys::EVP_PKEY_CTX_kem_set_params(ctx, sys::NID_MLKEM1024), 1);
                assert_eq!(sys::EVP_PKEY_keygen_init(ctx), 1);
                let mut pkey: *mut sys::EVP_PKEY = ptr::null_mut();
                let mut slen = seed.len();
                assert_eq!(
                    sys::EVP_PKEY_keygen_deterministic(ctx, &mut pkey, seed.as_ptr(), &mut slen),
                    1
                );
                let mut pk_a = [0u8; pq_wasm::ML_KEM_1024_PK_LEN];
                let mut pk_len = pk_a.len();
                assert_eq!(
                    sys::EVP_PKEY_get_raw_public_key(pkey, pk_a.as_mut_ptr(), &mut pk_len),
                    1
                );
                assert_eq!(pk_a, pk_w, "ML-KEM-1024 pubkey mismatch");

                let ectx = sys::EVP_PKEY_CTX_new(pkey, ptr::null_mut());
                let mut ct_a = [0u8; pq_wasm::ML_KEM_1024_CT_LEN];
                let mut ct_len = ct_a.len();
                let mut ss_a = [0u8; 32];
                let mut ss_len = ss_a.len();
                let mut m_len = m.len();
                assert_eq!(
                    sys::EVP_PKEY_encapsulate_deterministic(
                        ectx,
                        ct_a.as_mut_ptr(),
                        &mut ct_len,
                        ss_a.as_mut_ptr(),
                        &mut ss_len,
                        m.as_ptr(),
                        &mut m_len,
                    ),
                    1
                );
                assert_eq!(ct_a, ct_w, "ML-KEM-1024 ciphertext mismatch");
                assert_eq!(&ss_a[..], &ss_w[..], "ML-KEM-1024 shared secret mismatch");

                // Implicit rejection on corrupted ciphertext.
                let mut bad_ct = ct_a;
                bad_ct[100] ^= 0x40;
                let dctx = sys::EVP_PKEY_CTX_new(pkey, ptr::null_mut());
                let mut rej_a = [0u8; 32];
                let mut rej_len = rej_a.len();
                assert_eq!(
                    sys::EVP_PKEY_decapsulate(
                        dctx,
                        rej_a.as_mut_ptr(),
                        &mut rej_len,
                        bad_ct.as_ptr().cast_mut(),
                        bad_ct.len(),
                    ),
                    1
                );
                let rej_w = pq_wasm::mlkem1024_decaps(&seed, &bad_ct).unwrap();
                assert_eq!(&rej_a[..], &rej_w[..], "ML-KEM-1024 implicit rejection mismatch");

                sys::EVP_PKEY_CTX_free(dctx);
                sys::EVP_PKEY_CTX_free(ectx);
                sys::EVP_PKEY_free(pkey);
                sys::EVP_PKEY_CTX_free(ctx);
            }
        }

        // Malformed ML-KEM-1024 public key rejected.
        let mut bad_pk = [0u8; pq_wasm::ML_KEM_1024_PK_LEN];
        bad_pk[0] = 0xff;
        bad_pk[1] = 0x0f;
        assert!(pq_wasm::mlkem1024_encaps_with_seed(&bad_pk, &[1u8; 32]).is_err());

        // ML-DSA-87 cross-check against AWS-LC.
        for i in 0..4 {
            let mut seed = [0u8; 32];
            rng.fill_bytes(&mut seed);
            let msg = format!("kerosene suite2 mldsa87 test #{i}");
            let pk_w = pq_wasm::mldsa87_public_from_seed(&seed).unwrap();
            let sig_w = pq_wasm::mldsa87_sign(&seed, msg.as_bytes()).unwrap();
            assert!(pq_wasm::mldsa87_verify(&pk_w, msg.as_bytes(), &sig_w));

            // SAFETY: as above: null only where AWS-LC allows it, keys and
            // digest contexts AWS-LC just returned, and live local buffers
            // passed with their lengths.
            unsafe {
                let pkey =
                    sys::EVP_PKEY_pqdsa_new_raw_private_key(sys::NID_MLDSA87, seed.as_ptr(), seed.len());
                assert!(!pkey.is_null());
                let mut pk_a = [0u8; pq_wasm::ML_DSA_87_PK_LEN];
                let mut pk_len = pk_a.len();
                assert_eq!(
                    sys::EVP_PKEY_get_raw_public_key(pkey, pk_a.as_mut_ptr(), &mut pk_len),
                    1
                );
                assert_eq!(pk_a, pk_w, "ML-DSA-87 pubkey mismatch");

                // AWS-LC verifies mldsa-native signature.
                let vmd = sys::EVP_MD_CTX_new();
                assert_eq!(
                    sys::EVP_DigestVerifyInit(vmd, ptr::null_mut(), ptr::null(), ptr::null_mut(), pkey),
                    1
                );
                assert_eq!(
                    sys::EVP_DigestVerify(
                        vmd,
                        sig_w.as_ptr(),
                        sig_w.len(),
                        msg.as_bytes().as_ptr(),
                        msg.len(),
                    ),
                    1,
                    "AWS-LC failed to verify mldsa-native ML-DSA-87 signature"
                );
                sys::EVP_MD_CTX_free(vmd);

                // mldsa-native verifies AWS-LC signature.
                let smd = sys::EVP_MD_CTX_new();
                assert_eq!(
                    sys::EVP_DigestSignInit(smd, ptr::null_mut(), ptr::null(), ptr::null_mut(), pkey),
                    1
                );
                let mut sig_a = [0u8; pq_wasm::ML_DSA_87_SIG_LEN];
                let mut sig_len = sig_a.len();
                assert_eq!(
                    sys::EVP_DigestSign(
                        smd,
                        sig_a.as_mut_ptr(),
                        &mut sig_len,
                        msg.as_bytes().as_ptr(),
                        msg.len(),
                    ),
                    1
                );
                assert_eq!(sig_len, pq_wasm::ML_DSA_87_SIG_LEN);
                assert!(pq_wasm::mldsa87_verify(&pk_a, msg.as_bytes(), &sig_a));
                let mut tampered = sig_a;
                tampered[50] ^= 1;
                assert!(!pq_wasm::mldsa87_verify(&pk_a, msg.as_bytes(), &tampered));
                sys::EVP_MD_CTX_free(smd);
                sys::EVP_PKEY_free(pkey);
            }
        }
    }

    /// Ed25519 verification edge cases from Chalkias, Garillot, Nikolaenko
    /// ("Taming the many EdDSAs", ePrint 2020/1244) plus non-canonical scalar S.
    /// Native AWS-LC and WebAssembly `ed25519-dalek` must return the exact same
    /// boolean on every vector so browser and CLI never disagree.
    #[test]
    fn awslc_and_dalek_ed25519_edge_cases_agree() {
        let decode32 = |s: &str| -> [u8; 32] { hex::decode(s).unwrap().try_into().unwrap() };
        let decode64 = |s: &str| -> [u8; 64] { hex::decode(s).unwrap().try_into().unwrap() };

        // Message from "Taming the many EdDSAs" test vectors: "Zcash" (5a63617368) or "test".
        // Vectors #0..#11 from https://github.com/novifinancial/ed25519-speccheck (message = b"Zcash").
        let cases: &[(&str, &str, &str, &[u8])] = &[
            // 0: Small-order A, small-order R (cofactorless fails, cofactor passes)
            (
                "case0_small_A_small_R_cofactor_only",
                "4cb5abf6ad79fbf5abbccafcc269d85cd2651ed4b885b5869f241aedf0a5ba29",
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                b"Zcash",
            ),
            // 1: Small-order A (identity), small-order R (identity), S = 0 -> [0]B - [k]0 = 0 = R
            (
                "case1_identity_A_identity_R",
                "0100000000000000000000000000000000000000000000000000000000000000",
                "01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                b"Zcash",
            ),
            // 2: Small-order A (order 2), small-order R (order 2), S = 0
            (
                "case2_order2_A_order2_R",
                "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
                "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f0000000000000000000000000000000000000000000000000000000000000000",
                b"Zcash",
            ),
            // 3: Mixed-order A, small-order R
            (
                "case3_mixed_A_small_R",
                "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
                "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa0000000000000000000000000000000000000000000000000000000000000000",
                b"Zcash",
            ),
            // 4: Non-canonical A (y = p + 1 = 2^255 - 18, encodes identity mod p), canonical R = identity, S = 0
            (
                "case4_noncanonical_A_identity",
                "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
                "01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                b"Zcash",
            ),
            // 5: Canonical A = identity, non-canonical R (y = p + 1), S = 0
            (
                "case5_noncanonical_R_identity",
                "0100000000000000000000000000000000000000000000000000000000000000",
                "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f0000000000000000000000000000000000000000000000000000000000000000",
                b"Zcash",
            ),
            // 6: Non-canonical A (x = 0 with sign bit 1: 0100..0080 and ecff..ffff)
            (
                "case6_negative_zero_one_A",
                "0100000000000000000000000000000000000000000000000000000000000080",
                "01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                b"Zcash",
            ),
            (
                "case6b_negative_zero_minus_one_A",
                "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f0000000000000000000000000000000000000000000000000000000000000000",
                b"Zcash",
            ),
            // 7: Non-canonical S = L (exact group order)
            (
                "case7_noncanonical_S_eq_L",
                "0100000000000000000000000000000000000000000000000000000000000000",
                "0100000000000000000000000000000000000000000000000000000000000000edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
                b"Zcash",
            ),
            // 8: Valid signature with canonical S = 0 on order-4 small-order A & R
            (
                "case8_order4_A_order4_R",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                b"test",
            ),
            // 9: Non-point A (not on curve)
            (
                "case9_off_curve_A",
                "0200000000000000000000000000000000000000000000000000000000000000",
                "01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                b"Zcash",
            ),
        ];

        for &(name, pk_hex, sig_hex, msg) in cases {
            let pk = decode32(pk_hex);
            let sig = decode64(sig_hex);
            let awslc = native::ed25519_verify(&pk, msg, &sig);
            let dalek = pq_wasm::ed25519_verify(&pk, msg, &sig);
            assert_eq!(
                awslc, dalek,
                "Ed25519 edge-case mismatch on {name}: aws-lc={awslc}, dalek={dalek}"
            );
        }

        // Also test a valid signature where S is replaced by S + L (malleated scalar).
        let seed = [0x42u8; 32];
        let pk = native::ed25519_public_from_seed(&seed).unwrap();
        let valid = pq_wasm::ed25519_sign(&seed, b"malleability check").unwrap();
        assert!(native::ed25519_verify(&pk, b"malleability check", &valid));
        assert!(pq_wasm::ed25519_verify(&pk, b"malleability check", &valid));

        // Add L to S (mod 2^256) so S >= L.
        let order: [u64; 4] = [
            0x5812_631a_5cf5_d3ed,
            0x14de_f9de_a2f7_9cd6,
            0,
            0x1000_0000_0000_0000,
        ];
        let mut malleated = valid;
        let mut carry = 0u128;
        for (i, &ord) in order.iter().enumerate() {
            let off = 32 + i * 8;
            let limb = u64::from_le_bytes(malleated[off..off + 8].try_into().unwrap()) as u128;
            let sum = limb + (ord as u128) + carry;
            malleated[off..off + 8].copy_from_slice(&(sum as u64).to_le_bytes());
            carry = sum >> 64;
        }
        assert!(!native::ed25519_verify(&pk, b"malleability check", &malleated));
        assert!(!pq_wasm::ed25519_verify(&pk, b"malleability check", &malleated));
    }
}
