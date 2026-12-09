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
            if state.unlocked().is_some() {
                let s = state.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    s.lock_with_reason(kerosene_crypto::lock_reason::SLEEP)
                })
                .await;
                eprintln!("locked before sleep");
            }
            // Closing the inhibitor lets the system go to sleep.
            inhibitor = None;
        } else if inhibitor.is_none() {
            inhibitor = inhibit(&conn).await.ok();
        }
    }
    drop(inhibitor);
    Ok(())
}
