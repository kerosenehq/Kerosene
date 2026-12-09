//! Encrypt arbitrary data in arbitrary pieces, then decrypt: the plaintext
//! must come back, the output must not depend on the piece sizes, and one
//! flipped bit anywhere must fail.
#![no_main]
use kerosene_crypto::secret::SecretBuf;
use kerosene_crypto::{BlobEncryptor, BlobId, Ciphertext, decrypt_blob, testing};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (u16, u32, Vec<u8>)| {
    let (piece, flip, seed) = input;
    // Stretch the input so multi-chunk blobs are common.
    let len = (seed.len() * 997) % (3 * 65536 + 5);
    let data: Vec<u8> = (0..len)
        .map(|i| seed.get(i % seed.len().max(1)).copied().unwrap_or(0) ^ i as u8)
        .collect();
    let key = testing::file_key(&[2; 32]).unwrap();
    let id = BlobId::from_bytes([3; 16]);
    let encrypt = |piece: usize| {
        let mut out = Ciphertext::new();
        let mut enc = BlobEncryptor::new(&key, &id, &mut out).unwrap();
        for p in data.chunks(piece.max(1)) {
            enc.update(p, &mut out).unwrap();
        }
        enc.finish(&mut out).unwrap();
        out.as_bytes().to_vec()
    };
    let file = encrypt(piece as usize * 7 + 1);
    assert_eq!(file, encrypt(data.len().max(1)), "piece size changed the output");
    let mut out = SecretBuf::new(data.len()).unwrap();
    decrypt_blob(&key, &id, &file, &mut out).unwrap();
    assert_eq!(out.as_slice(), &data[..]);
    let mut bad = file.clone();
    let bit = flip as usize % (bad.len() * 8);
    bad[bit / 8] ^= 1 << (bit % 8);
    assert!(
        decrypt_blob(&key, &id, &bad, &mut out).is_err(),
        "bit {bit} flip accepted"
    );
});
