//! Prints the Argon2id parameters `init` would choose on this machine and
//! times one derivation with them.
//!
//! 256 MiB must be lockable; without a raised RLIMIT_MEMLOCK pass
//! `--best-effort` to measure with unlocked memory.

use std::time::{Duration, Instant};

use kerosene_crypto::secret::{LockPolicy, set_lock_policy, unlocked_bytes};
use kerosene_crypto::{KdfParams, Password, create_vault};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

fn main() {
    if std::env::args().any(|a| a == "--best-effort") {
        set_lock_policy(LockPolicy::BestEffort);
    }
    let epoch = Instant::now();
    let params = KdfParams::calibrate(Duration::from_secs(1), || epoch.elapsed()).expect("calibrate");
    println!(
        "calibrated: m = {} MiB, t = {}, p = {}",
        params.m_cost_kib() / 1024,
        params.t_cost(),
        params.p_cost()
    );
    let pw = Password::new("calibration check").unwrap();
    let mut rng = ChaCha20Rng::seed_from_u64(0);
    let vault = create_vault(&mut rng, &pw, params).unwrap();
    let start = Instant::now();
    vault.header.unlock_with_password(&pw).unwrap();
    println!("unlock took {:.3} s", start.elapsed().as_secs_f64());
    if unlocked_bytes() > 0 {
        println!("note: ran with unlocked memory (best effort)");
    }
}
