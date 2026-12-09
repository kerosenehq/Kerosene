//! ChaCha20-Poly1305 (RFC 8439) behind one interface, two implementations:
//!
//! - Linux: AWS-LC through `aws-lc-sys` (assembly, about 1.5x faster). The
//!   `EVP_AEAD_CTX`, which holds the key inline, lives in a locked slot, and
//!   sealing reads the caller's buffer and writes the output directly, so no
//!   plaintext or key lands in unlocked memory.
//! - wasm32: RustCrypto's `chacha20poly1305`.
//!
//! Both are compiled for native tests, which check they agree byte for byte.

use crate::secret::Locked;
use crate::{Ciphertext, Error, Result};

/// Poly1305 tag length.
pub(crate) const TAG: usize = 16;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use awslc::{Aead, XAead};
#[cfg(target_arch = "wasm32")]
pub(crate) use rustcrypto::{Aead, XAead};

#[cfg(any(target_os = "linux", target_os = "android"))]
mod awslc {
    use super::*;
    use aws_lc_sys as sys;
    use core::ptr;
    use std::sync::Once;

    /// An initialised `EVP_AEAD_CTX` for ChaCha20-Poly1305 with an `N`-byte
    /// nonce: 12 (RFC 8439) or 24 (XChaCha20-Poly1305, FORMAT.md 11.2).
    #[repr(transparent)]
    pub(crate) struct AeadN<const N: usize>(sys::EVP_AEAD_CTX);

    /// ChaCha20-Poly1305 (RFC 8439).
    pub(crate) type Aead = AeadN<12>;
    /// XChaCha20-Poly1305.
    pub(crate) type XAead = AeadN<24>;

    // SAFETY: AWS-LC documents seal and open on a const EVP_AEAD_CTX as
    // thread-safe; the context is only mutated at init and cleanup.
    unsafe impl<const N: usize> Send for AeadN<N> {}
    unsafe impl<const N: usize> Sync for AeadN<N> {}

    impl<const N: usize> AeadN<N> {
        const NONCE_OK: () = assert!(N == 12 || N == 24);

        pub(crate) fn new(key: &[u8; 32]) -> Result<Locked<Self>> {
            #[allow(clippy::let_unit_value)]
            let () = Self::NONCE_OK;
            static INIT: Once = Once::new();
            // SAFETY: library initialisation, idempotent.
            INIT.call_once(|| unsafe { sys::CRYPTO_library_init() });
            // SAFETY: `slot` is a zeroed, locked, suitably aligned slot for
            // an EVP_AEAD_CTX (Aead is a transparent newtype around it).
            // EVP_AEAD_CTX_init fully initialises it and returns 1 on success.
            unsafe {
                Locked::init_with(|slot: *mut Self| {
                    let ctx = slot.cast::<sys::EVP_AEAD_CTX>();
                    sys::EVP_AEAD_CTX_zero(ctx);
                    let ok = sys::EVP_AEAD_CTX_init(
                        ctx,
                        if N == 12 {
                            sys::EVP_aead_chacha20_poly1305()
                        } else {
                            sys::EVP_aead_xchacha20_poly1305()
                        },
                        key.as_ptr(),
                        key.len(),
                        TAG,
                        ptr::null_mut(),
                    );
                    if ok == 1 { Ok(()) } else { Err(Error::OutOfMemory) }
                })
            }
        }

        /// Seals `plaintext` into `out`: ciphertext then tag.
        pub(crate) fn seal(&self, nonce: &[u8; N], aad: &[u8], plaintext: &[u8], out: &mut [u8]) {
            assert_eq!(out.len(), plaintext.len() + TAG, "output length");
            // SAFETY: `out` is a live, writable slice of the right length that
            // cannot overlap `plaintext` (it is borrowed mutably).
            unsafe { self.seal_raw(nonce, aad, plaintext, out.as_mut_ptr()) }
        }

        /// Seals `plaintext` and appends ciphertext and tag to `out`, writing
        /// straight into its spare capacity.
        pub(crate) fn seal_append(
            &self,
            nonce: &[u8; N],
            aad: &[u8],
            plaintext: &[u8],
            out: &mut Ciphertext,
        ) {
            // SAFETY: seal_raw writes exactly plaintext.len() + TAG bytes or
            // panics; the spare capacity cannot overlap the borrowed plaintext.
            unsafe { out.append_with(plaintext.len() + TAG, |p| self.seal_raw(nonce, aad, plaintext, p)) }
        }

        /// # Safety
        /// `out` must be valid for writes of `plaintext.len() + TAG` bytes
        /// and must not overlap `plaintext`.
        unsafe fn seal_raw(&self, nonce: &[u8; N], aad: &[u8], plaintext: &[u8], out: *mut u8) {
            let mut tag_len = 0usize;
            // SAFETY: the caller guarantees `out`; the other pointers come
            // from live slices with their own lengths.
            let ok = unsafe {
                sys::EVP_AEAD_CTX_seal_scatter(
                    &self.0,
                    out,
                    out.add(plaintext.len()),
                    &mut tag_len,
                    TAG,
                    nonce.as_ptr(),
                    nonce.len(),
                    plaintext.as_ptr(),
                    plaintext.len(),
                    ptr::null(),
                    0,
                    aad.as_ptr(),
                    aad.len(),
                )
            };
            // Fails only for lengths beyond 2^38 bytes, which callers never pass.
            assert!(ok == 1 && tag_len == TAG, "ChaCha20-Poly1305 seal failed");
        }

        /// Opens `sealed` (ciphertext then tag) into `out`. AWS-LC verifies
        /// the tag before writing; on failure `out` is wiped regardless.
        pub(crate) fn open(&self, nonce: &[u8; N], aad: &[u8], sealed: &[u8], out: &mut [u8]) -> Result<()> {
            let ct_len = sealed.len().checked_sub(TAG).ok_or(Error::Decrypt)?;
            if out.len() != ct_len {
                return Err(Error::Decrypt);
            }
            let (ct, tag) = sealed.split_at(ct_len);
            // SAFETY: as in `seal`.
            let ok = unsafe {
                sys::EVP_AEAD_CTX_open_gather(
                    &self.0,
                    out.as_mut_ptr(),
                    nonce.as_ptr(),
                    nonce.len(),
                    ct.as_ptr(),
                    ct.len(),
                    tag.as_ptr(),
                    tag.len(),
                    aad.as_ptr(),
                    aad.len(),
                )
            };
            if ok == 1 {
                Ok(())
            } else {
                crate::secret::wipe(out);
                Err(Error::Decrypt)
            }
        }
    }

    impl<const N: usize> Drop for AeadN<N> {
        fn drop(&mut self) {
            // SAFETY: initialised in `new`; cleanup wipes the key schedule.
            // Locked then wipes the whole slot.
            unsafe { sys::EVP_AEAD_CTX_cleanup(&mut self.0) };
        }
    }
}

#[cfg(any(target_arch = "wasm32", test))]
mod rustcrypto {
    use super::*;
    use chacha20poly1305::aead::inout::InOutBuf;
    use chacha20poly1305::{
        AeadInOut, ChaCha20Poly1305, Key, KeyInit, Nonce, Tag, XChaCha20Poly1305, XNonce,
    };

    pub(crate) struct Aead(ChaCha20Poly1305);

    /// XChaCha20-Poly1305 (FORMAT.md 11.2).
    pub(crate) struct XAead(XChaCha20Poly1305);

    impl XAead {
        pub(crate) fn new(key: &[u8; 32]) -> Result<Locked<XAead>> {
            let key = <&Key>::try_from(&key[..]).expect("32 bytes");
            Locked::new(XAead(XChaCha20Poly1305::new(key)))
        }

        pub(crate) fn seal(&self, nonce: &[u8; 24], aad: &[u8], plaintext: &[u8], out: &mut [u8]) {
            assert_eq!(out.len(), plaintext.len() + TAG, "output length");
            let (ct, tag_out) = out.split_at_mut(plaintext.len());
            let buf = InOutBuf::new(plaintext, ct).expect("equal lengths");
            let tag = self
                .0
                .encrypt_inout_detached(&XNonce::from(*nonce), aad, buf)
                .expect("XChaCha20-Poly1305 accepts this length");
            tag_out.copy_from_slice(&tag);
        }

        pub(crate) fn open(&self, nonce: &[u8; 24], aad: &[u8], sealed: &[u8], out: &mut [u8]) -> Result<()> {
            let ct_len = sealed.len().checked_sub(TAG).ok_or(Error::Decrypt)?;
            let (ct, tag) = sealed.split_at(ct_len);
            let buf = InOutBuf::new(ct, out).map_err(|_| Error::Decrypt)?;
            let tag = <&Tag>::try_from(tag).expect("16 bytes");
            if self
                .0
                .decrypt_inout_detached(&XNonce::from(*nonce), aad, buf, tag)
                .is_err()
            {
                crate::secret::wipe(out);
                return Err(Error::Decrypt);
            }
            Ok(())
        }
    }

    impl Aead {
        pub(crate) fn new(key: &[u8; 32]) -> Result<Locked<Aead>> {
            let key = <&Key>::try_from(&key[..]).expect("32 bytes");
            Locked::new(Aead(ChaCha20Poly1305::new(key)))
        }

        pub(crate) fn seal(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8], out: &mut [u8]) {
            assert_eq!(out.len(), plaintext.len() + TAG, "output length");
            let (ct, tag_out) = out.split_at_mut(plaintext.len());
            let buf = InOutBuf::new(plaintext, ct).expect("equal lengths");
            let tag = self
                .0
                .encrypt_inout_detached(&Nonce::from(*nonce), aad, buf)
                .expect("ChaCha20-Poly1305 accepts this length");
            tag_out.copy_from_slice(&tag);
        }

        pub(crate) fn open(&self, nonce: &[u8; 12], aad: &[u8], sealed: &[u8], out: &mut [u8]) -> Result<()> {
            let ct_len = sealed.len().checked_sub(TAG).ok_or(Error::Decrypt)?;
            let (ct, tag) = sealed.split_at(ct_len);
            let buf = InOutBuf::new(ct, out).map_err(|_| Error::Decrypt)?;
            let tag = <&Tag>::try_from(tag).expect("16 bytes");
            if self
                .0
                .decrypt_inout_detached(&Nonce::from(*nonce), aad, buf, tag)
                .is_err()
            {
                crate::secret::wipe(out);
                return Err(Error::Decrypt);
            }
            Ok(())
        }

        #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
        pub(crate) fn seal_append(
            &self,
            nonce: &[u8; 12],
            aad: &[u8],
            plaintext: &[u8],
            out: &mut Ciphertext,
        ) {
            self.seal(nonce, aad, plaintext, out.grow(plaintext.len() + TAG));
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_core::{Rng, SeedableRng};

    /// The browser build and the server build must produce identical bytes.
    #[test]
    fn awslc_and_rustcrypto_agree() {
        let mut rng = ChaCha20Rng::seed_from_u64(77);
        let lens = [
            0, 1, 15, 16, 17, 63, 64, 65, 255, 256, 257, 4096, 65535, 65536, 65537, 200_000,
        ];
        for (i, &len) in lens.iter().chain([1000usize; 50].iter()).enumerate() {
            let mut key = [0u8; 32];
            let mut nonce = [0u8; 12];
            let mut aad = vec![0u8; i % 40];
            let mut pt = vec![0u8; len];
            rng.fill_bytes(&mut key);
            rng.fill_bytes(&mut nonce);
            rng.fill_bytes(&mut aad);
            rng.fill_bytes(&mut pt);
            let a = awslc::Aead::new(&key).unwrap();
            let r = rustcrypto::Aead::new(&key).unwrap();
            let mut out_a = vec![0u8; len + TAG];
            let mut out_r = vec![0u8; len + TAG];
            a.seal(&nonce, &aad, &pt, &mut out_a);
            r.seal(&nonce, &aad, &pt, &mut out_r);
            assert_eq!(out_a, out_r, "len {len}");
            let (mut app_a, mut app_r) = (Ciphertext::new(), Ciphertext::new());
            a.seal_append(&nonce, &aad, &pt, &mut app_a);
            r.seal_append(&nonce, &aad, &pt, &mut app_r);
            assert_eq!(app_a.as_bytes(), &out_a[..]);
            assert_eq!(app_r.as_bytes(), &out_a[..]);

            let mut back = vec![0u8; len];
            a.open(&nonce, &aad, &out_r, &mut back).unwrap();
            assert_eq!(back, pt);
            r.open(&nonce, &aad, &out_a, &mut back).unwrap();
            assert_eq!(back, pt);

            let mut bad = out_a.clone();
            let bit = rng.next_u32() as usize % (bad.len() * 8);
            bad[bit / 8] ^= 1 << (bit % 8);
            back.fill(0xEE);
            assert_eq!(a.open(&nonce, &aad, &bad, &mut back), Err(Error::Decrypt));
            assert!(back.iter().all(|&b| b == 0), "failed open wipes output");
            assert_eq!(r.open(&nonce, &aad, &bad, &mut back), Err(Error::Decrypt));
        }
    }

    /// XChaCha20-Poly1305: AWS-LC and RustCrypto agree, and a changed byte fails.
    #[test]
    fn xchacha_backends_agree() {
        let mut rng = ChaCha20Rng::seed_from_u64(78);
        for len in [0usize, 1, 16, 63, 64, 65, 255, 256, 300, 4096, 70_000] {
            let mut key = [0u8; 32];
            let mut nonce = [0u8; 24];
            let mut aad = vec![0u8; len % 37];
            let mut pt = vec![0u8; len];
            rng.fill_bytes(&mut key);
            rng.fill_bytes(&mut nonce);
            rng.fill_bytes(&mut aad);
            rng.fill_bytes(&mut pt);
            let a = awslc::XAead::new(&key).unwrap();
            let r = rustcrypto::XAead::new(&key).unwrap();
            let mut out_a = vec![0u8; len + TAG];
            let mut out_r = vec![0u8; len + TAG];
            a.seal(&nonce, &aad, &pt, &mut out_a);
            r.seal(&nonce, &aad, &pt, &mut out_r);
            assert_eq!(out_a, out_r, "len {len}");
            let mut back = vec![0u8; len];
            r.open(&nonce, &aad, &out_a, &mut back).unwrap();
            assert_eq!(back, pt);
            let mut bad = out_a.clone();
            bad[len / 2] ^= 0x20;
            assert_eq!(a.open(&nonce, &aad, &bad, &mut back), Err(Error::Decrypt));
            let mut other = nonce;
            other[23] ^= 1;
            assert_eq!(a.open(&other, &aad, &out_a, &mut back), Err(Error::Decrypt));
        }
    }

    /// draft-irtf-cfrg-xchacha-03, appendix A.3.1, through both backends.
    #[test]
    fn xchacha_draft_vector() {
        let key: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
        let nonce: [u8; 24] = core::array::from_fn(|i| 0x40 + i as u8);
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        for out in [
            {
                let mut o = vec![0u8; pt.len() + TAG];
                awslc::XAead::new(&key).unwrap().seal(&nonce, &aad, pt, &mut o);
                o
            },
            {
                let mut o = vec![0u8; pt.len() + TAG];
                rustcrypto::XAead::new(&key)
                    .unwrap()
                    .seal(&nonce, &aad, pt, &mut o);
                o
            },
        ] {
            assert_eq!(hex::encode(&out[..16]), "bd6d179d3e83d43b9576579493c0e939");
            assert_eq!(hex::encode(&out[pt.len()..]), "c0875924c1c7987947deafd8780acf49");
        }
    }

    /// RFC 8439 section 2.8.2 test vector, through the AWS-LC backend.
    #[test]
    fn rfc8439_vector() {
        let key: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
        let nonce = [0x07, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut out = vec![0u8; pt.len() + TAG];
        awslc::Aead::new(&key).unwrap().seal(&nonce, &aad, pt, &mut out);
        assert_eq!(hex::encode(&out[pt.len()..]), "1ae10b594f09e26a7e902ecbd0600691");
        assert_eq!(hex::encode(&out[..16]), "d31a8d34648e60db7b86afbc53ef7ec2");
    }
}
