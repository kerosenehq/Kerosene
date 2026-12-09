//! End-to-end vault tests for post-quantum device keys, sealed rosters,
//! backups, revocation and header-rollback detection (FORMAT.md section 13).

use kerosene_crypto::{DeviceKeyPair, DeviceRole, KdfParams, Password};
use kerosene_vault::seen::Seen;
use kerosene_vault::{OpenOptions, Unlock, Vault, backup, os_rng, verify};

fn temp_dir(name: &str) -> std::path::PathBuf {
    let mut rng = os_rng();
    let id = kerosene_crypto::BlobId::generate(&mut rng);
    let p = std::env::temp_dir().join(format!("kerosene-pq-{name}-{id}"));
    let _ = std::fs::remove_dir_all(&p);
    p
}

fn test_params() -> KdfParams {
    KdfParams::read(64, 1, 1).unwrap()
}

fn opts(seen: &std::path::Path) -> OpenOptions {
    OpenOptions {
        seen_dir: Some(seen.to_path_buf()),
        enforce_kdf_floor: false,
        accept_older_state: false,
    }
}

#[test]
fn enroll_unlock_backup_revoke_and_header_rollback_refused() {
    let dir = temp_dir("vault");
    let bak = temp_dir("backup");
    let seen_dir = temp_dir("seen");
    let pw = Password::new("vault-secret-pass").unwrap();

    let (mut vault, _) = Vault::init(&dir, &pw, test_params(), &opts(&seen_dir)).unwrap();
    let mut rng = os_rng();
    let dev_client = DeviceKeyPair::generate(&mut rng).unwrap();
    let dev_sync = DeviceKeyPair::generate(&mut rng).unwrap();

    // Enroll client (with unlock slot) and sync peer (signing only).
    let r1 = vault
        .enroll_device(
            dev_client.public().clone(),
            "ThinkPad".into(),
            DeviceRole::Client,
            true,
        )
        .unwrap();
    assert_eq!(r1.version, 1);
    let r2 = vault
        .enroll_device(
            dev_sync.public().clone(),
            "Backup Pi".into(),
            DeviceRole::Sync,
            false,
        )
        .unwrap();
    assert_eq!(r2.version, 2);
    assert_eq!(r2.entries.len(), 2);

    // Verify checks roster + slot bindings.
    let rep = verify(&vault, true, 1, &mut |_, _| {}).unwrap();
    assert!(rep.is_ok(), "{rep:?}");

    // Backup preserves vault.roster + devices.auth in its snapshot generation.
    let rep = backup(&mut vault, &bak, &mut |_| {}).unwrap();
    drop(vault);

    // Client device unlocks both the vault and its backup snapshot; sync-only device cannot unlock.
    let v_dev = Vault::open(&dir, Unlock::Device(&dev_client), &opts(&seen_dir)).unwrap();
    assert_eq!(v_dev.roster().unwrap().unwrap().entries.len(), 2);
    drop(v_dev);

    let snap_dir = bak.join("snapshots").join(rep.counter.to_string());
    let v_bak = Vault::open(&snap_dir, Unlock::Device(&dev_client), &opts(&seen_dir)).unwrap();
    assert_eq!(v_bak.roster().unwrap().unwrap().entries.len(), 2);
    drop(v_bak);

    assert!(matches!(
        Vault::open(&dir, Unlock::Device(&dev_sync), &opts(&seen_dir)),
        Err(kerosene_vault::Error::Crypto(
            kerosene_crypto::Error::BadCredentials
        ))
    ));

    // Snapshot pre-revocation header + roster to simulate a server rollback attack.
    let old_header = std::fs::read(dir.join("vault.header")).unwrap();
    let old_roster = std::fs::read(dir.join("vault.roster")).unwrap();

    // Revoke client device (bumps roster_version to 3).
    let mut v = Vault::open(&dir, Unlock::Password(&pw), &opts(&seen_dir)).unwrap();
    let (removed, r3) = v.revoke_device(&dev_client.device_id()).unwrap();
    assert!(removed);
    assert_eq!(r3.version, 3);
    assert_eq!(r3.entries.len(), 1);
    drop(v);

    // Revoked device can no longer unlock.
    assert!(matches!(
        Vault::open(&dir, Unlock::Device(&dev_client), &opts(&seen_dir)),
        Err(kerosene_vault::Error::Crypto(
            kerosene_crypto::Error::BadCredentials
        ))
    ));

    // Tampering with vault.roster is caught by slot 5 digest.
    let mut bad_roster = std::fs::read(dir.join("vault.roster")).unwrap();
    bad_roster[40] ^= 1;
    std::fs::write(dir.join("vault.roster"), &bad_roster).unwrap();
    assert!(matches!(
        Vault::open(&dir, Unlock::Password(&pw), &opts(&seen_dir)),
        Err(kerosene_vault::Error::Crypto(
            kerosene_crypto::Error::RosterMismatch
        ))
    ));

    // Rolling back header + roster to version 2 (trying to un-revoke dev_client)
    // is refused by seen roster_version = 3!
    std::fs::write(dir.join("vault.header"), &old_header).unwrap();
    std::fs::write(dir.join("vault.roster"), &old_roster).unwrap();
    assert!(matches!(
        Vault::open(&dir, Unlock::Password(&pw), &opts(&seen_dir)),
        Err(kerosene_vault::Error::Crypto(
            kerosene_crypto::Error::RosterRollback
        ))
    ));
    assert!(matches!(
        Vault::open(&dir, Unlock::Device(&dev_client), &opts(&seen_dir)),
        Err(kerosene_vault::Error::Crypto(
            kerosene_crypto::Error::RosterRollback
        ))
    ));

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&bak);
    let _ = std::fs::remove_dir_all(&seen_dir);
}

#[test]
fn first_contact_same_counter_fork_is_caught() {
    let dir = temp_dir("fork");
    let seen_dir = temp_dir("fork-seen");
    let pw = Password::new("vault-secret-pass").unwrap();
    let (vault, _) = Vault::init(
        &dir,
        &pw,
        test_params(),
        &OpenOptions {
            seen_dir: None,
            enforce_kdf_floor: false,
            accept_older_state: false,
        },
    )
    .unwrap();
    let vault_id = vault.header().vault_id();
    let seq = vault.tree().seq();
    let mut wrong_digest = *vault.tree().state_digest();
    wrong_digest[0] ^= 0xff;
    drop(vault);

    // Pin a first-contact anchor at the exact same counter with a different digest.
    let seen = Seen::new(&seen_dir, &vault_id);
    seen.raise_all(seq, Some(test_params()), 0, Some(wrong_digest))
        .unwrap();

    assert!(matches!(
        Vault::open(&dir, Unlock::Password(&pw), &opts(&seen_dir)),
        Err(kerosene_vault::Error::Crypto(
            kerosene_crypto::Error::StateMismatch
        ))
    ));

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&seen_dir);
}
