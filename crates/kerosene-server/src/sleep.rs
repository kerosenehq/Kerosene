//! Locks the vault before the system sleeps or hibernates.
//!
//! Hibernation writes all of RAM, locked pages included, to disk. logind
//! announces sleep with the `PrepareForSleep(true)` signal; a "delay"
//! inhibitor makes it wait (up to `InhibitDelayMaxSec`, 5 s by default)
//! until we close it. So: hold an inhibitor, and on the signal lock the
//! vault (keys wiped, index closed), then release it. After resume
//! (`PrepareForSleep(false)`) take a new one.
//!
//! Without logind (a container, another init) this does nothing; the idle
//! lock still applies.

use futures_util::StreamExt;
use zbus::{Connection, MatchRule, MessageStream, OwnedFd};

use crate::state::AppState;

const LOGIND: &str = "org.freedesktop.login1";
const PATH: &str = "/org/freedesktop/login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";

async fn inhibit(conn: &Connection) -> zbus::Result<OwnedFd> {
    let reply = conn
        .call_method(
            Some(LOGIND),
            PATH,
            Some(MANAGER),
            "Inhibit",
            &("sleep", "Kerosene", "Lock the vault before sleep", "delay"),
        )
        .await?;
    reply.body().deserialize::<OwnedFd>()
}

/// Locks, also when the vault is locked already: an unlock that is still
/// waiting must not finish during sleep.
async fn lock_for_sleep(state: &AppState) {
    let s = state.clone();
    let _ =
        tokio::task::spawn_blocking(move || s.lock_with_reason(kerosene_crypto::lock_reason::SLEEP)).await;
    eprintln!("locked before sleep");
}

/// Watches logind until the connection ends. Returns an error if the
/// system bus or logind is not there.
pub async fn watch(state: AppState) -> zbus::Result<()> {
    let conn = Connection::system().await?;
    let rule = MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(LOGIND)
        .path(PATH)
        .interface(MANAGER)
        .member("PrepareForSleep")
        .build()?;
    let mut signals = MessageStream::for_match_rule(rule, &conn, None).await?;
    let mut inhibitor = Some(inhibit(&conn).await?);
    eprintln!("sleep lock: holding a logind delay inhibitor");
    while let Some(msg) = signals.next().await {
        let going_to_sleep: bool = msg?.body().deserialize()?;
        if going_to_sleep {
            lock_for_sleep(&state).await;
            // Closing the inhibitor lets the system go to sleep.
            inhibitor = None;
        } else if inhibitor.is_none() {
            inhibitor = inhibit(&conn).await.ok();
        }
    }
    drop(inhibitor);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use kerosene_crypto::{AuthTarget, Password, testing};
    use kerosene_vault::{OpenOptions, Vault};

    use super::*;
    use crate::state::{Config, UnlockError};

    /// An unlock that has passed its first step does not finish after sleep
    /// began, although the vault was locked at that time.
    #[tokio::test]
    async fn sleep_ends_an_unfinished_unlock() {
        let dir = std::env::temp_dir().join(format!("kerosene-sleep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let opts = OpenOptions {
            seen_dir: None,
            enforce_kdf_floor: false,
            accept_older_state: false,
        };
        let pw = Password::new("sleep test password").unwrap();
        let params = testing::insecure_params(256, 1, 1).unwrap();
        let (vault, _) = Vault::init(&dir, &pw, params, &opts).unwrap();
        let header = vault.header().clone();
        drop(vault);
        let state = AppState::new(Config {
            data_dir: dir.clone(),
            allowed_hosts: ["localhost".to_owned()].into(),
            idle_lock: Duration::from_secs(900),
            listen: vec!["127.0.0.1:8443".parse().unwrap()],
            backup_dir: None,
            backup_every: None,
            backup_keep: kerosene_vault::DEFAULT_KEEP_GENERATIONS,
            drop_quota: kerosene_vault::DEFAULT_DROP_QUOTA,
        });
        let auth = header
            .public_params()
            .unwrap()
            .derive(&pw)
            .unwrap()
            .auth_key()
            .unwrap();
        let server_key = || header.unlock_with_password(&pw).unwrap().server_key().unwrap();

        let (token, _) = state
            .prove(AuthTarget::Password, auth.as_slice())
            .await
            .ok()
            .unwrap();
        lock_for_sleep(&state).await;
        let refused = state.open(&token, server_key()).await;
        assert!(matches!(refused, Err(UnlockError::NotProven)));
        assert!(state.unlocked().is_none());

        // After the sleep, it works again.
        let (token, _) = state
            .prove(AuthTarget::Password, auth.as_slice())
            .await
            .ok()
            .unwrap();
        assert!(state.open(&token, server_key()).await.is_ok());
        state.lock();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
