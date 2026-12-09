//! Any bytes as a padded blob, with any claimed exact length (FORMAT.md
//! 11.8): opening must fail cleanly, never panic, and leave the output
//! empty. A blob the fuzzer's bytes produce through the writer must round-trip.
#![no_main]
use kerosene_crypto::secret::SecretBuf;
use kerosene_crypto::{BlobDecryptor, BlobEncryptor, BlobId, CHUNK_SIZE, Ciphertext, decrypt_blob_exact, testing};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let key = testing::file_key(&[1; 32]).unwrap();
    let id = BlobId::from_bytes(data.get(12..28).and_then(|s| s.try_into().ok()).unwrap_or([0; 16]));
    let exact = data.get(..8).map(|b| u64::from_le_bytes(b.try_into().unwrap())).unwrap_or(0) % (1 << 22);
    if let Ok(dec) = BlobDecryptor::with_exact_len(&key, &id, data, data.len() as u64, exact) {
        let mut out = SecretBuf::new(CHUNK_SIZE).unwrap();
        let layout = dec.layout();
        for i in 0..layout.chunk_count().min(64) {
            let (off, len) = layout.chunk_range(i);
            let sealed = &data[off as usize..off as usize + len];
            assert!(dec.open_chunk(i, sealed, &mut out).is_err(), "forged chunk accepted");
            assert!(out.is_empty());
        }
    }
    // The writer and reader agree on the fuzzer's bytes as plaintext.
    let id = BlobId::from_bytes([7; 16]);
    let mut out = Ciphertext::new();
    let mut enc = BlobEncryptor::new_padded(&key, &id, data.len() as u64, &mut out).unwrap();
    enc.update(data, &mut out).unwrap();
    enc.finish(&mut out).unwrap();
    let mut back = SecretBuf::new(data.len().max(1)).unwrap();
    decrypt_blob_exact(&key, &id, out.as_bytes(), data.len() as u64, &mut back).unwrap();
    assert_eq!(back.as_slice(), data);
});
