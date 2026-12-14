# Activity log & drop box

Kerosene keeps a sealed history of what happens to your vault: unlocks (by
password, recovery phrase, device, or password + hardware 2FA), failed unlock
attempts, locks (manual, idle, system sleep, or panic), password changes,
recovery phrase rotations, device enrollments and revocations, backups, and
server restarts. The binary format is specified in [FORMAT.md](FORMAT.md) section 16.

## Where to see it

- **Web app**: if someone tried to guess the password while you were away, a
  banner right after unlock tells you how many failed attempts occurred.
  **Settings → Activity** shows the full log, newest first, with device names.
- **Android**: the same banner after unlock, and **Settings → Activity**.
- **Command line**:

  ```sh
  kerosene --data ~/kerosene-data log                 # server stopped
  kerosene log --url https://192.168.1.20:8443 --ca ~/kerosene-data/tls/ca.crt
  kerosene log --limit 20
  ```

  If the server is running and holds the vault lock, pass `--url` instead of
  reading the directory directly. `--device-key` and `--hw-secret-fd` work the
  same way as on other CLI commands.

## How it stays private

A locked server holds no vault key, so it cannot write straight into your
encrypted log. Instead, the vault header carries a **drop public key** (slot 7,
X25519 + ML-KEM-768, derived from the master key and verified by every
unlocking client). The server seals batches of events to that public key and
writes them into `drop/` beside `blobs/`; only a client holding the master key
can read them. On unlock, the client ingests those drop items into sealed log
pages in the vault index and removes them from `drop/`.

- Failed unlock attempts are counted in memory and flushed at most once a
  minute (and on the next unlock or shutdown), so a burst of guesses produces a
  couple of tiny files rather than one per attempt. Requests rejected by rate
  limiting are counted too, and consecutive failures collapse into a single
  entry.
- `drop/` is capped at 10,000 items and 64 MiB. Past that cap, a single
  overflow entry records how many events were dropped.
- The server never sees the drop private key — the canary check scans the
  running server's address space to verify it stays absent.
- The log retains the newest 50 pages (around 5,000 events). Log pages are
  covered by the vault's sealed state digest just like every other record, so a
  server that hides, replays, or modifies one is caught immediately.
