//! Any bytes as a blob file: every chunk must fail cleanly, never panic, and
//! a failed open must leave the output buffer empty.
#![no_main]
use kerosene_crypto::secret::SecretBuf;
use kerosene_crypto::{BlobDecryptor, BlobId, CHUNK_SIZE, testing};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let key = testing::file_key(&[1; 32]).unwrap();
    // Use the id the input claims, so fuzzing reaches the chunk code.
    let id = BlobId::from_bytes(
        data.get(12..28)
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0; 16]),
    );
    let Ok(dec) = BlobDecryptor::new(&key, &id, data, data.len() as u64) else {
        return;
    };
    let mut out = SecretBuf::new(CHUNK_SIZE).unwrap();
    let layout = dec.layout();
    assert_eq!(layout.file_len(), data.len() as u64);
    for i in 0..layout.chunk_count().min(64) {
        let (off, len) = layout.chunk_range(i);
        let sealed = &data[off as usize..off as usize + len];
        assert!(
            dec.open_chunk(i, sealed, &mut out).is_err(),
            "forged chunk accepted"
        );
        assert!(out.is_empty());
    }
});
