# Security review brief

Kerosene is a self-hosted, end-to-end encrypted drive for files and photos: a
Linux server on your home network, used from browsers, an Android app, and the
command line. Every key that can read file contents, names, or metadata stays
on the client; the server only ever holds ciphertext and an index it can serve
but not read.

This note is for anyone auditing Kerosene — it lays out where the security-critical
code lives, what the threat model covers, and the trade-offs worth scrutinizing.

## 1. Scope

In rough order of priority:

1. [`docs/FORMAT.md`](FORMAT.md): key hierarchy, vault header, STREAM chunked
   blobs, SQLCipher index (sections 1–8), end-to-end encryption records, name tags,
   state digest, Padmé size padding, and reload bundle (section 11), signed web-app
   release manifests (section 12), hybrid post-quantum device keys and panic lock
   (section 13), optional WebAuthn PRF / FIDO2 `hmac-secret` hardware second factor
   (section 14), albums, favorites, and file versions (section 15), drop box and sealed
   activity log (section 16), and signed online backups (section 17).
2. `crates/kerosene-crypto`: `header.rs`, `keys.rs`, `e2ee.rs`, `record.rs`,
   `stream.rs`, `kdf.rs`, `passphrase.rs`, `pq.rs`, `device.rs`, `drop.rs`,
   `backup.rs`.
3. `crates/kerosene-client`: client-side verification of everything the server
   serves (`tree.rs`: checking records against the sealed state digest, blob
   and thumbnail bindings, monotonic counter).
4. Browser key handling: `crates/kerosene-wasm` (the WebAssembly core inside
   the key worker so raw keys never live as JS values),
   `web/src/lib/key.worker.ts`, and `web/src/sw.ts`.
5. Release signing and verification: `extension/` (Kerosene Verify) and
   `crates/kerosene-release`.

Out of scope: TLS (`rustls`, TLS 1.3 only, `X25519MLKEM768` preferred, local
CA), media parsers (fuzzed and run without keys), and UI styling.

## 2. Where everything lives

| What | Where |
|---|---|
| Format specification | `docs/FORMAT.md` |
| Rust implementation | `crates/kerosene-crypto`, `crates/kerosene-client` |
| Test vectors | `crates/kerosene-crypto/tests/vectors/suite1.json`, `suite1-e2ee.json`, `suite1-pq.json`, `suite1-hw2fa.json`, `suite1-drop.json`, `suite1-backup.json` |
| Independent Python verifier | `tools/verify_vectors.py`; `tools/e2ee_client.py` (second client used by the canary) |
| Fuzz targets | `crates/kerosene-crypto/fuzz`, `crates/kerosene-media/fuzz`, `crates/kerosene-probe/fuzz` |
| Lying-server browser tests | `tools/ui/tamper.mjs`, `tools/ui/verify.mjs`, `tools/ui/webauthn_2fa.mjs` |

## 3. Threat model

| Attacker | What Kerosene does |
|---|---|
| Stolen disk or backup (powered off) | Ciphertext only: Padmé-padded blob sizes, record count and sizes in 256-byte steps, write times, and keyslot count. No names, exact sizes, file types, folder tree, or contents. |
| Root on the running, unlocked server | Holds `K_server`: sees node IDs, blob IDs, padded sizes, which nodes have blobs or thumbnails, name tags, and access times. Cannot read names, types, exact sizes, folder structure, or contents, and clients reject tampered records. |
| Root on the server, also modifying the served web app | Caught wherever the Kerosene Verify extension runs (signed release manifest, section 12) and on the native Android app. Browsers without the extension are not covered; use a desktop browser with the extension, Android, or the CLI when that matters. |
| Server replaying old records, hiding files, or rolling back state | Rejected by any client that has seen a newer state (section 11.7) or was enrolled with a first-contact anchor (QR code or `kerosene device anchor`). Header rollbacks attempting to un-revoke a device are rejected via `roster_version` (section 13.5). |
| Attacker on the LAN without the password | TLS 1.3 only; the password slot is only sent after the client proves the password (slot type 3), preventing offline guessing over the LAN. Online guesses are rate-limited and logged into the drop box. |
| Offline password guessing from a copied disk | Argon2id at 256 MiB and ~1 s per guess (never lowered). Setup and password changes offer a 7-word passphrase (77 bits) and warn before accepting a weak password. Optional WebAuthn PRF / FIDO2 `hmac-secret` mixes a 256-bit hardware secret into the password slot. |
| The service user (a compromised server process) while root runs an offline command such as `sudo kerosene import` | Root keeps the vault's owner on every file it creates (`fchown` on the open file), refuses symlinks at the vault and backup paths it writes, and writes `tls/` and other atomic files through a directory descriptor opened with `O_NOFOLLOW`. Opening the vault as root is refused while the vault's owner has any process running, because SQLite opens its files by path and a running process could swap them mid-write; stopping `kerosene.service` ends every process in its cgroup. Root still trusts the owner of a backup folder it is pointed at: point `sudo kerosene backup` only at a folder owned by root, by you, or by the stopped service. |
| Future quantum computer | Symmetric 256-bit keys at rest; hybrid post-quantum TLS (`X25519MLKEM768`); hybrid X25519 + ML-KEM-768 and Ed25519 + ML-DSA-65/87 for device keys, drop box, backups, and release manifests. |

## 4. Areas worth close scrutiny

1. **First contact.** Rollback detection (section 11.7) compares against what a client
   has previously seen. Out-of-band pairing (the client-built Add-a-device QR
   code and `kerosene device anchor`) carries `(vault_id, counter,
   state_digest, m_cost, t_cost)` from an already-trusted device so
   first-contact rollbacks, same-counter forks, and KDF downgrades are caught.
   Opening a browser straight to the server URL without scanning a code still
   trusts the first state it sees.
2. **Web app integrity chain.** Without the extension, a browser executes
   whatever JavaScript the server delivers. Kerosene Verify closes that gap on
   desktop browsers (section 12). Because Chromium does not let extensions inspect
   sub-fetches made inside dedicated/shared workers or service workers, the
   verified scripts carry pinned SHA-256 hashes for their WebAssembly modules
   and the service worker pins every file `pdf.js` loads (`/pdfjs/`). Is that
   chain airtight, and does anything slip past it?
3. **Record and state sealing.** Records and the state record use
   XChaCha20-Poly1305 with random 192-bit nonces (section 11.2), and the state digest
   is an XOR of keyed per-record HMAC tags (section 11.7). Is the XOR combiner's
   algebraic structure any concern when every tag is keyed under `K_state_tag`?
4. **Name tags.** Name tags (section 11.6) let the server enforce unique names inside
   a folder without knowing the names, and the unnamed form hides trash state.
   Is there any metadata leak we missed?
5. **Size padding.** Padmé (section 11.8) caps overhead at 12%. Thumbnails and
   previews are padded too, though a photo still shows up as three blobs
   written around the same time.
6. **Reload bundle.** To avoid running Argon2id again on page reload, a tab
   stores the master key in `sessionStorage` sealed under a per-session secret
   kept only in server RAM (section 11.10). A server compromised while a session is
   live can unwrap it; locking wipes the secret immediately.
7. **Browser memory.** Keys live inside WebAssembly linear memory and are wiped
   on lock, while decrypted file bytes pass through browser caches or GPU
   memory outside our control. Every plaintext response sets `Cache-Control:
   no-store`.

## 5. Automated checks

- Every tampered-server refusal path is tested against the real server behind a
  tampering proxy: flipped bytes, dropped/replayed/moved records, stale state,
  corrupted deltas, modified blobs, altered web assets, and missing manifest
  signatures (`tools/ui/`).
- The canary (`tools/canary.sh`) writes unique markers into file contents,
  filenames, and passwords, exercises every feature (including crashes
  mid-write), and scans the data directory, temp directories, swap, and the
  running server's full memory space to make sure none leak.
- The server sandboxes itself with Landlock (access restricted to its data
  directory, not even `/usr`) and seccomp (no `exec`, no `fork`, no `ptrace`,
  no UDP or raw sockets). Landlock uses best-effort mode against ABI v9:
  filesystem rules apply from kernel 5.13+, file truncation from 6.2+, and
  TCP bind/connect rules from 6.7+, so kernels older than ABI v9 log
  `PartiallyEnforced` even when filesystem and TCP rules are both enforced.

## 6. Running the checks and reporting issues

The source lives at https://github.com/kerosenehq/kerosene. Run `tools/check.sh`
for formatting, lints, unit/integration tests, WebAssembly builds, vector
verification, and advisory checks (`--ui` adds browser tests, `--fuzz` runs the
fuzz targets). Please report non-sensitive issues on GitHub, and report anything
security-sensitive privately as [SECURITY.md](../SECURITY.md) describes.
