<div align="center">

<img src="docs/images/logo.png" alt="Kerosene logo" width="180">

<h1>Kerosene</h1>

<p>Your photos, encrypted end to end. Your server only ever stores ciphertext.</p>

<img src="docs/images/showcase.png" alt="Kerosene's Files view" width="100%">

</div>

A self-hosted encrypted drive for files and photos: one Linux machine at home holds ciphertext only, while your browser, phone app, or CLI holds the keys.

## Install

For a complete step-by-step walkthrough — signed `apt`/`dnf` repositories, verifying tarball downloads, systemd or Docker setup, creating your vault in the browser, trusting the local CA on each device, Android photo backup, backups, and troubleshooting — read **[docs/GETTING_STARTED.md](docs/GETTING_STARTED.md)**.

### Debian / Ubuntu (`apt`)

Supported: Debian 12+, Ubuntu 22.04+ (`amd64` and `arm64`). The package manager verifies every download against Kerosene's OpenPGP repository signing key (fingerprint: `E592B5CD9D60654D134E86DD26D3C75C3F5EB3F6`, see [docs/release-keys/README.md](docs/release-keys/README.md)):

```sh
curl -fsSL https://kerosenehq.github.io/packages/kerosene-archive-keyring.gpg \
  | sudo tee /usr/share/keyrings/kerosene-archive-keyring.gpg >/dev/null
gpg --show-keys --with-fingerprint /usr/share/keyrings/kerosene-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/kerosene-archive-keyring.gpg] https://kerosenehq.github.io/packages/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/kerosene.list
sudo apt update && sudo apt install kerosene
sudo kerosene setup
```

### Fedora / RHEL / Rocky (`dnf`)

Supported: Fedora 40+, RHEL/Rocky 9+ (`x86_64` and `aarch64`):

```sh
sudo tee /etc/yum.repos.d/kerosene.repo <<'EOF'
[kerosene]
name=Kerosene
baseurl=https://kerosenehq.github.io/packages/rpm/$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://kerosenehq.github.io/packages/kerosene-archive-keyring.asc
EOF
sudo dnf install kerosene
sudo kerosene setup
```

`apt upgrade` / `dnf upgrade` keeps Kerosene current without touching your vault. Switching from an existing `install.sh` install? Run `sudo ./install.sh --uninstall` (keeps `/var/lib/kerosene`), then `sudo kerosene setup`.

### Tarball (`install.sh`) and other Linux distributions

Download the Linux release tarball (`x86_64` or `arm64`), `SHA256SUMS`, and `SHA256SUMS.sig` from [Releases](https://github.com/kerosenehq/kerosene/releases/tag/v1.4.0), verify before unpacking, and run `install.sh`:

- **Upgrading from 1.2.0 or later (strong check):** use your already-installed `kerosene` binary (which compiles in the Ed25519, ML-DSA-65, and ML-DSA-87 release keys) before unpacking anything:

  ```sh
  kerosene verify-release SHA256SUMS SHA256SUMS.sig kerosene-v1.4.0-linux-x86_64.tar.gz
  tar -xf kerosene-v1.4.0-linux-x86_64.tar.gz
  cd kerosene-v1.4.0-linux-x86_64
  sudo ./install.sh --upgrade
  ```

- **First install (and upgrades from 1.1.0):** verify `SHA256SUMS.sig` with stock OpenSSL against [`docs/release-keys/`](docs/release-keys/README.md) (see [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md#verify-a-first-download) for exact Debian 13 and Ubuntu 24.04 commands), then unpack and run `sudo ./install.sh` (terminal `init`) or `sudo ./install.sh --browser-setup` (create the vault in the browser). On a first install, these PEM keys come from the same GitHub repository as the tarball, so compare their SHA-256 fingerprints out of band if you have another copy:

  | Key file | SHA-256 |
  |---|---|
  | `docs/release-keys/ed25519.pem` | `be34298e8124a3b455f5d1bb2366a2b105548b726581eb782d0dd3c8adadc783` |
  | `docs/release-keys/ml-dsa-65.pem` | `ba000a1c9b52050bdcc39984a0d9b7369719b5e4261ec7069161496848f58543` |
  | `docs/release-keys/ml-dsa-87.pem` | `25a30183fac17e317974251c6619ba4a73a1886db9e8bc11acf239d9ca4d03ac` |

Requires Linux with `systemd`, Landlock (kernel 5.13+; 6.7+ also restricts TCP), glibc 2.34+, and OpenSSL 3. Tested on x86-64 and ARM64 (CI runs ARM64 builds, `install.sh` as a systemd service, Docker, and release tarball checks on real ARM64 hardware). The release tarball does not include `kerosene-media-worker`; if you need `kerosene media`, [build from source](#build-from-source).

Prefer Docker on Linux? Start in browser setup mode with [`compose.yaml`](compose.yaml) — see [docs/DOCKER.md](docs/DOCKER.md).

## First steps

1. **Create or unlock your vault:** if you used `kerosene setup`, `install.sh --browser-setup` or Docker, open the setup link or QR code it printed (`sudo kerosene setup-code`, or `docker compose run --rm cli setup-code`, shows it again) to create the vault in your browser and save your 24-word recovery phrase; if you created the vault in the terminal, open the printed URL and unlock with your password.
2. **Trust the local CA on each device:** use the setup page's Apple `.mobileconfig` profile (iPhone/iPad/macOS), `kerosene trust` on Linux, or the native Android APK ([docs/ANDROID.md](docs/ANDROID.md), no OS CA setup needed). See [docs/DEVICES.md](docs/DEVICES.md).
3. **Install Kerosene Verify** from [Releases](https://github.com/kerosenehq/kerosene/releases/tag/v1.4.0) on desktop browsers (Firefox `.xpi` or Chromium unpacked `.zip`) to verify web app release signatures before code runs.
4. **Configure backups and run `sudo kerosene doctor`** to verify your installation — full walkthrough in [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md).

## Away from home

Kerosene answers only on your private network. To reach it from outside,
join that network through a VPN (WireGuard, or Tailscale over IPv6). Do
not put it behind a reverse proxy or port forward: see
[docs/DEVICES.md](docs/DEVICES.md#7-away-from-home).

## Features

- **Files**: folders, drag-and-drop and resumable uploads of any size, Range
  downloads and video streaming, ZIP downloads, search, trash, previews of
  images, PDFs, text, audio and video.
- **Photos**: a timeline by month and day that scrolls 100,000 photos at
  60 fps, thumbnails for JPEG, PNG, WebP, GIF, TIFF, HEIC/AVIF, camera RAW
  and video (MP4, MOV, WebM, MKV, 3GP). Albums and favorites, sealed like
  everything else (the server sees neither album names nor what is in
  them); quick filters for favorites, videos, RAW, screenshots and
  panoramas; select a whole month or day, or a range with shift-click.
- **Private by construction**: one vault password (Argon2id) and a recovery
  phrase; ChaCha20-Poly1305 for every file, SQLCipher for the index, TLS 1.3
  with a post-quantum key exchange on the wire. No accounts, no cloud, no
  telemetry, no outbound connections.

## How it keeps data safe

Kerosene is end-to-end encrypted: your browser, phone app, or the `kerosene`
command line holds the keys, while the server only ever stores ciphertext and
an index it cannot read.

| Threat | What Kerosene does |
|---|---|
| A stolen or discarded disk, or a backup copy | Ciphertext only, with sizes padded; the key needs the password |
| Someone who controls the running server | It never holds a key to contents, names or the folder tree; clients refuse records it changes, hides or rolls back |
| A server that changes the web app to catch the password | The Kerosene Verify extension refuses any app that is not a release signed with Ed25519 and ML-DSA-65 |
| Someone on the network | TLS 1.3 with a local CA checked by QR code; the password is proven before the server hands out anything worth guessing against |
| Guessing the password from a copied disk | Argon2id at 256 MiB per guess, never lowered; a generated seven-word passphrase is offered; optional WebAuthn PRF (FIDO2 `hmac-secret`) hardware second factor mixes a 32-byte hardware secret into the password slot |
| A malicious photo or video | Parsed in WebAssembly in a worker with no keys, or in a separate sandboxed process |
| Plaintext reaching disk or swap on the server | It never has any; locked memory, Landlock and seccomp besides |
| Someone guessing at the locked server | The server seals failed attempts, unlocks, locks and restarts into a drop box with a post-quantum public key it cannot open; the next unlock shows "N failed unlock attempts" and the sealed log in Settings → Activity or `kerosene log` ([docs/ACTIVITY.md](docs/ACTIVITY.md)) |
| A lost or stolen device | Any other enrolled device locks the server at once, even while it is locked, and can block the lost one until you revoke it: a phone tile, `kerosene panic`, or Settings → Lock everything now ([docs/PANIC.md](docs/PANIC.md)) |
| A forgotten password | The 24-word recovery phrase shown once at `init`; rotatable anytime via `kerosene recovery rotate` or Settings → New recovery phrase ([docs/RECOVERY.md](docs/RECOVERY.md)) |

What it does not protect against: a compromised phone or browser, a
browser without the extension when the server itself is compromised (use a
laptop or the CLI for that case), and a rollback shown to a client that has
never seen the vault before. The format, the reasoning and the limits are
in [docs/FORMAT.md](docs/FORMAT.md) and [docs/REVIEW.md](docs/REVIEW.md).

**Audit status:** Kerosene has not yet undergone an independent third-party
security audit. The format and security-critical surfaces are documented for
review in [docs/REVIEW.md](docs/REVIEW.md); as with any encrypted storage,
keep independent backups of important data.

## Add your phone and other computers

`kerosene serve` prints a QR code, and the web app shows it under
Settings → Add a device.

- **Android app** (`android/`): install the native APK ([docs/ANDROID.md](docs/ANDROID.md)),
  scan the QR code inside the app to pin Kerosene's local CA over post-quantum
  TLS 1.3 (`X25519MLKEM768`) with zero OS CA setup, and optionally enroll a
  StrongBox hardware PQ device key for biometric unlock.
- **Browser / other computers**: scan the QR code to open the setup page,
  check the certificate against the fingerprint, pin the rollback anchor, and
  install the local CA. Details and manual steps: [docs/DEVICES.md](docs/DEVICES.md).

## Command line

| Command | What it does |
|---|---|
| `setup` | Configure and start the Kerosene systemd service as root (listen detection, mDNS/avahi check, browser setup mode by default, `kerosene-listen-check.timer`, and `doctor`) |
| `init` | Create a vault in the terminal; shows the recovery phrase once |
| `serve` | Serve the web app over HTTPS; starts locked when a vault exists, or in browser setup mode on an empty data directory |
| `setup-code` | Print the one-time setup code and QR code while the server is in browser setup mode |
| `doctor [--json]` | Run non-secret health checks on a server install (service, version, addresses, cert expiry, memlock, Landlock, disk space, backups, unit file) |
| `trust --url URL --fingerprint FP [--system] [--remove]` | Verify a server's CA fingerprint and install (or remove) it in Linux browser NSS stores or the system trust store |
| `import <paths>` | Bring in files and folders; re-running resumes. `--photos`: into Photos, photos and videos only |
| `export <dir>` | Write decrypted copies (a deliberate plaintext export): the whole vault as `<dir>/Files` and `<dir>/Photos`, or one part with `--from /path` or `--photos` |
| `backup <dir>` | Incremental copy of the vault; stays encrypted |
| `verify` | Check the index and authenticate every blob |
| `verify-release SHA256SUMS SHA256SUMS.sig [files...]` | Verify a downloaded release's Ed25519, ML-DSA-65 and ML-DSA-87 signatures against this binary's release keys, then check file digests |
| `change-password` | New password; nothing is re-encrypted |
| `recovery rotate [--url <server>]` | Generate a new 24-word recovery phrase and invalidate the old one immediately (offline with password or `--device`, or online with `--url`; see [docs/RECOVERY.md](docs/RECOVERY.md)) |
| `log [--url <server>] [--limit N]` | The sealed activity log, newest first: unlocks, failed unlock attempts, locks, password/recovery/device changes. Takes in the server's drop box first (offline, or online with `--url`; see [docs/ACTIVITY.md](docs/ACTIVITY.md)) |
| `panic --url <server> [--block ID]` / `panic --local` | Lock a running server at once, even while locked, signed with `--device-key`; optionally block a lost device until it is revoked or kept (`device keep`). `--local` signals the server on this machine (see [docs/PANIC.md](docs/PANIC.md)) |
| `versions PATH [--restore N] [--delete N] [--url <server>]` | A file's earlier contents, newest first; restore or delete one. `versions --settings [--keep N] [--days D]` shows and sets how long they are kept. `import --replace` and `export --versions` work with them too (see [docs/VERSIONS.md](docs/VERSIONS.md)) |
| `tls show` / `tls renew` | The certificate authority's fingerprint and names |
| `media --url <server>` | Thumbnails for formats browsers cannot decode (some RAW and video codecs, or HEIC files the WebAssembly decoder skips), as a client of the running server; decoding runs in the sandboxed `kerosene-media-worker` |
| `device init\|show\|enroll\|list\|revoke\|keep\|anchor` | Manage post-quantum device keys (X25519 + ML-KEM-768, Ed25519 + ML-DSA-65) and first-contact rollback anchors; pass `--device-key` to unlock CLI commands with an enrolled device |
| `mount <dir>` | Mount the encrypted vault as a local RAM-only FUSE folder (`Files/` and `Photos/`) over `--data` or a running server (`--url` + `--ca`); streams decrypted chunks on demand without writing plaintext copies to disk ([docs/MOUNT.md](docs/MOUNT.md)) |

Every command takes `--data <vault dir>` (or `KEROSENE_DATA`), and `--hw-secret-fd <FD>` when unlocking a vault with Hardware 2FA enabled (Settings → Hardware 2FA in the browser).

## Verifying the web app

The browser gets its code from the server it protects you from. Each
release signs the hashes of every file of the web app with Ed25519 and
ML-DSA-65 (`docs/FORMAT.md`, section 12), and the **Kerosene Verify**
extension (`extension/`, for Chromium and Firefox) checks every page,
script, style and worker the app loads against that signed list before the
browser runs it. One changed byte, a missing signature or an older release
than one seen before, and the page is replaced by a warning.

In Chromium the extension uses the debugger interface to hold each
response until it is checked, so Chromium shows a bar saying "Kerosene
Verify started debugging this browser" while a Kerosene tab is open. Turn
on checking for your server from the extension's button. Phones have no
extension: use a laptop or the `kerosene` command line as the trusted way
in when it matters.

Release signing (`kerosene-release`, in `crates/kerosene-release`):

    kerosene-release keygen release.key release-public.json   # once, offline; keep release.key secret
    npm --prefix web run build
    kerosene-release sign web/dist release.key 1.4.0           # before building the server, which embeds web/dist
    kerosene-release sign-sums SHA256SUMS release.key          # signs SHA256SUMS -> SHA256SUMS.sig (all three keys)
    tools/build_extension.sh release-public.json out/          # out/chromium, out/firefox

## Build from source

### Requirements

- Linux with Landlock (kernel 5.13 or later; 6.7 or later also restricts
  the network). Built and tested on x86-64; ARM64 builds are
  cross-compiled and run on real ARM64 hardware in CI.
- To build the server (`kerosene`, with the web app built in): Rust 1.91+
  (with the `wasm32-unknown-unknown` target), Node.js 22.12+, `clang` with
  `wasm32` target support and `llvm-ar` (used to compile `mlkem-native` and
  `mldsa-native` into the web app's key worker and the verifying
  extension), pkg-config, and the OpenSSL development package (SQLCipher
  links the system `libcrypto`).

  ```sh
  # Fedora
  sudo dnf install clang llvm pkgconf openssl-devel
  # Debian, Ubuntu
  sudo apt install clang llvm pkg-config libssl-dev
  ```

- Optional, only for `kerosene media` (thumbnails for formats browsers
  cannot decode): the `kerosene-media-worker` binary also needs the
  development packages of libheif, FFmpeg (libavformat, libavcodec,
  libswscale) and LibRaw. The server does not link them.

  ```sh
  # Fedora
  sudo dnf install libheif-devel ffmpeg-free-devel LibRaw-devel
  # Debian, Ubuntu
  sudo apt install libheif-dev libavformat-dev libavcodec-dev libswscale-dev libraw-dev
  ```

  HEVC photos from iPhones also need an HEVC decoder for libheif
  (`libde265`). The web app needs none of this: it decodes HEIC with its
  own libheif + libde265 build in WebAssembly (`web/vendor/heif`,
  LGPL-3.0, rebuilt from pinned sources by `tools/heif-wasm/build.sh`).

### Quick start

```sh
npm --prefix web ci && npm --prefix web run build
cargo build --release -p kerosene    # the server only; `cargo build --release` also builds the media worker
sudo install -m 0755 target/release/kerosene /usr/local/bin/

kerosene --data ~/kerosene-data init          # choose a password; write down the recovery phrase
kerosene --data ~/kerosene-data serve --listen 192.168.1.20:8443
```

Use your machine's LAN address in `--listen` (`ip -4 addr`). Open the
printed address in a browser and unlock with the password.

Kerosene locks all of its memory, which needs a locked-memory limit of at
least 1 GiB. The systemd unit sets that for you; to try it from a shell
first, add `--allow-unlocked-memory` (secrets may then reach swap).

### Run it as a service

[dist/kerosene.service](dist/kerosene.service) runs Kerosene as its own
user with its data in `/var/lib/kerosene`, the memory limit raised, and
systemd's sandbox on top of Kerosene's own. After building, install it in
one step:

```sh
sudo dist/install.sh
```

Pass `--upgrade` on later releases to replace the binary and unit file
without touching your vault or configuration, or follow the manual steps
at the top of [dist/kerosene.service](dist/kerosene.service).

## Development

`tools/check.sh` runs formatting, lints, every test, the WebAssembly build,
the test vectors, the advisory checks and (with `--fuzz`) the fuzzers.
`tools/canary.sh` fills a vault with marked data, exercises every feature,
kills the process mid-write, and scans the disk and swap for the markers;
`tools/perf.py` measures the performance targets.

Contributions are welcome: read [CONTRIBUTING.md](CONTRIBUTING.md) (including
the AI usage policy) and the [Code of Conduct](CODE_OF_CONDUCT.md). Report
vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Licence

GNU Affero General Public License v3.0 or later. See [LICENSE](LICENSE).
