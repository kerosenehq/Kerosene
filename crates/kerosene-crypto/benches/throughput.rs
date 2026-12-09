//! Single-core throughput of the content path.
//!
//! Run pinned to one core: `taskset -c 2 cargo bench -p kerosene-crypto`.

use chacha20poly1305::aead::inout::InOutBuf;
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit};
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use kerosene_crypto::secret::SecretBuf;
use kerosene_crypto::{BlobDecryptor, BlobEncryptor, BlobId, CHUNK_SIZE, Ciphertext, FileKey};
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};
use std::hint::black_box;

const STREAM_LEN: usize = 16 * 1024 * 1024;

fn content(c: &mut Criterion) {
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    let key = FileKey::generate(&mut rng).unwrap();
    let id = BlobId::generate(&mut rng);
    let mut data = vec![0u8; STREAM_LEN];
    rng.fill_bytes(&mut data);

    let mut g = c.benchmark_group("content");
    g.throughput(Throughput::Bytes(STREAM_LEN as u64));
    g.sample_size(30);

    // Upload path: 256 KiB pieces as they would arrive from the network.
    let mut out = Ciphertext::with_capacity(STREAM_LEN + STREAM_LEN / 64 + 64);
    g.bench_function("encrypt 16 MiB stream", |b| {
        b.iter(|| {
            out.clear();
            let mut enc = BlobEncryptor::new(&key, &id, &mut out).unwrap();
            for piece in data.chunks(256 * 1024) {
                enc.update(piece, &mut out).unwrap();
            }
            enc.finish(&mut out).unwrap();
            black_box(out.len());
        })
    });

    // Upload path with 16 KiB pieces, the size of typical HTTP/2 frames:
    // every chunk goes through the encryptor's locked pending buffer.
    g.bench_function("encrypt 16 MiB stream, 16 KiB pieces", |b| {
        b.iter(|| {
            out.clear();
            let mut enc = BlobEncryptor::new(&key, &id, &mut out).unwrap();
            for piece in data.chunks(16 * 1024) {
                enc.update(piece, &mut out).unwrap();
            }
            enc.finish(&mut out).unwrap();
            black_box(out.len());
        })
    });

    // Download path: open every chunk, one at a time, as a Range read does.
    out.clear();
    let mut enc = BlobEncryptor::new(&key, &id, &mut out).unwrap();
    enc.update(&data, &mut out).unwrap();
    let layout = enc.finish(&mut out).unwrap();
    let file = out.as_bytes();
    let dec = BlobDecryptor::new(&key, &id, file, file.len() as u64).unwrap();
    let mut chunk = SecretBuf::new(CHUNK_SIZE).unwrap();
    g.bench_function("decrypt 16 MiB by chunk", |b| {
        b.iter(|| {
            for i in 0..layout.chunk_count() {
                let (off, len) = layout.chunk_range(i);
                dec.open_chunk(i, &file[off as usize..off as usize + len], &mut chunk)
                    .unwrap();
            }
            black_box(chunk.len());
        })
    });

    // Baseline: the bare RustCrypto AEAD (the wasm32 backend) on 64 KiB buffers.
    let aead = ChaCha20Poly1305::new(&[7u8; 32].into());
    let mut buf = vec![0u8; CHUNK_SIZE];
    g.bench_function("bare RustCrypto chacha20poly1305 (wasm backend)", |b| {
        b.iter(|| {
            for (i, piece) in data.chunks(CHUNK_SIZE).enumerate() {
                let mut nonce = [0u8; 12];
                nonce[4..12].copy_from_slice(&(i as u64).to_be_bytes());
                let tag = aead
                    .encrypt_inout_detached(&nonce.into(), b"", InOutBuf::new(piece, &mut buf).unwrap())
                    .unwrap();
                black_box(tag);
            }
        })
    });
    g.finish();
}

fn per_blob(c: &mut Criterion) {
    let mut rng = ChaCha20Rng::seed_from_u64(2);
    let key = FileKey::generate(&mut rng).unwrap();
    let id = BlobId::generate(&mut rng);
    let mut out = Ciphertext::with_capacity(1024);
    let mut g = c.benchmark_group("per blob");
    g.bench_function("create, encrypt and finish a 100-byte blob", |b| {
        b.iter(|| {
            out.clear();
            let mut enc = BlobEncryptor::new(&key, &id, &mut out).unwrap();
            enc.update(&[1u8; 100], &mut out).unwrap();
            enc.finish(&mut out).unwrap();
        })
    });
    g.finish();
}

criterion_group!(benches, content, per_blob);
criterion_main!(benches);
