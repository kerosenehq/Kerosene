//! Threads that open their first vaults at the same moment must not race
//! SQLCipher's process-wide initialization. This file holds one test, so
//! these are the first connections its process opens.

use std::sync::{Arc, Barrier};

use kerosene_crypto::{KdfParams, Password};
use kerosene_vault::{OpenOptions, Vault, os_rng};

const THREADS: usize = 16;

fn temp_dir(name: &str) -> std::path::PathBuf {
    let mut rng = os_rng();
    let id = kerosene_crypto::BlobId::generate(&mut rng);
    let p = std::env::temp_dir().join(format!("kerosene-init-race-{name}-{id}"));
    let _ = std::fs::remove_dir_all(&p);
    p
}

#[test]
fn concurrent_first_opens_all_succeed() {
    let barrier = Arc::new(Barrier::new(THREADS));
    let threads: Vec<_> = (0..THREADS)
        .map(|i| {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                let dir = temp_dir(&format!("vault{i}"));
                let seen = temp_dir(&format!("seen{i}"));
                let pw = Password::new("vault-secret-pass").unwrap();
                let opts = OpenOptions {
                    seen_dir: Some(seen.clone()),
                    enforce_kdf_floor: false,
                    accept_older_state: false,
                };
                barrier.wait();
                // Staggered starts: a thread that arrives while another is
                // still inside SQLCipher's initialization is the one at risk.
                let t0 = std::time::Instant::now();
                while t0.elapsed() < std::time::Duration::from_micros(i as u64 * 40) {}
                let result = Vault::init(&dir, &pw, KdfParams::read(64, 1, 1).unwrap(), &opts).map(|_| ());
                let _ = std::fs::remove_dir_all(&dir);
                let _ = std::fs::remove_dir_all(&seen);
                result
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap().unwrap();
    }
}
