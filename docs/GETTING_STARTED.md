# Getting started with Kerosene

This guide takes you from downloading a release to a running Kerosene server
with your computers and phone backing up photos end to end.

## 1. Install Kerosene

### Option A: Signed `apt` or `dnf` repository (recommended)

Supported: **Debian 12+**, **Ubuntu 22.04+** (`amd64`, `arm64`), **Fedora 40+**,
and **RHEL/Rocky 9+** (`x86_64`, `aarch64`). `apt` and `dnf` verify every
download against Kerosene's offline Ed25519 OpenPGP repository key before
installing:

- Repository OpenPGP key fingerprint: `TODO_REPLACE_WITH_40_HEX_OPENPGP_FINGERPRINT`
  (see [docs/release-keys/README.md](release-keys/README.md))

#### Debian / Ubuntu (`apt`)

```sh
curl -fsSL https://kerosenehq.github.io/packages/kerosene-archive-keyring.gpg \
  | sudo tee /usr/share/keyrings/kerosene-archive-keyring.gpg >/dev/null
gpg --show-keys --with-fingerprint /usr/share/keyrings/kerosene-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/kerosene-archive-keyring.gpg] https://kerosenehq.github.io/packages/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/kerosene.list
sudo apt update && sudo apt install kerosene
```

#### Fedora / RHEL / Rocky (`dnf`)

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
```

Installing the package creates the `kerosene` system user (via `sysusers.d`)
and installs `/usr/bin/kerosene` and the hardened systemd units in
`/usr/lib/systemd/system/`. It does **not** start the service automatically.

Next, run:

```sh
sudo kerosene setup
```

`kerosene setup` detects your private LAN address(es), checks for a host mDNS
responder (offering to restrict `avahi-daemon`'s `allow-interfaces`), enables
`kerosene.service` and `kerosene-listen-check.timer`, starts Kerosene in
browser setup mode, prints the setup link, QR code, and one-time setup code,
and finishes with `kerosene doctor`. Pass `--init` to create the vault in the
terminal instead, `--listen HOST:PORT` to pin explicit addresses, or
`--tailscale` to also bind your Tailscale IPv6 address.

- **Upgrades:** `sudo apt upgrade` or `sudo dnf upgrade` reloads systemd,
  restarts `kerosene.service` only if it was running, and runs
  `kerosene doctor`. It never touches `/var/lib/kerosene`.
- **Removal:** `sudo apt remove kerosene` stops and disables the service and
  timer and keeps `/var/lib/kerosene`. `sudo apt purge kerosene` and
  `sudo dnf remove kerosene` also keep `/var/lib/kerosene` whenever it holds a
  vault (printing the exact `sudo rm -rf /var/lib/kerosene` command), and
  remove `/var/lib/kerosene` automatically only if it is empty or still in
  setup mode.
- **Switching from an `install.sh` install:** `/etc/systemd/system/kerosene.service`
  and `/usr/local/bin/kerosene` from `install.sh` override the packaged unit
  and binary. Remove them without touching your vault, then run setup:

  ```sh
  sudo ./install.sh --uninstall   # keeps /var/lib/kerosene
  sudo kerosene setup
  ```

### Option B: Download and verify a release tarball (`install.sh`)

Download the Linux release tarball for your architecture (`x86_64` or `arm64`),
`SHA256SUMS`, and `SHA256SUMS.sig` from
[Releases](https://github.com/kerosenehq/kerosene/releases/tag/v1.2.0):

```sh
# x86_64 (replace x86_64 with arm64 on ARM64)
curl -fLO https://github.com/kerosenehq/kerosene/releases/download/v1.2.0/kerosene-v1.2.0-linux-x86_64.tar.gz
curl -fLO https://github.com/kerosenehq/kerosene/releases/download/v1.2.0/SHA256SUMS
curl -fLO https://github.com/kerosenehq/kerosene/releases/download/v1.2.0/SHA256SUMS.sig
```

### First install (no trusted binary yet)

Verify `SHA256SUMS.sig` with stock OpenSSL against the three public keys in
[`docs/release-keys/`](release-keys/README.md) before unpacking anything.

> On a first install, these PEM keys come from the same GitHub repository as
> the tarball, so this check proves the download matches the keys committed in
> the repository — not that the keys are independent of GitHub. Compare the
> SHA-256 of each PEM file out of band if you have another copy. The strong
> check is on upgrades via your already-installed `kerosene verify-release`.

| Key file | SHA-256 |
|---|---|
| `docs/release-keys/ed25519.pem` | `be34298e8124a3b455f5d1bb2366a2b105548b726581eb782d0dd3c8adadc783` |
| `docs/release-keys/ml-dsa-65.pem` | `ba000a1c9b52050bdcc39984a0d9b7369719b5e4261ec7069161496848f58543` |
| `docs/release-keys/ml-dsa-87.pem` | `25a30183fac17e317974251c6619ba4a73a1886db9e8bc11acf239d9ca4d03ac` |

On **Debian 13** (or any system with OpenSSL 3.5+), check all three signatures
(Ed25519, ML-DSA-65, and ML-DSA-87) and then the tarball checksum:

```sh
for k in ed25519.pem ml-dsa-65.pem ml-dsa-87.pem; do
  curl -fLO "https://raw.githubusercontent.com/kerosenehq/kerosene/v1.2.0/docs/release-keys/$k"
done
sha256sum ed25519.pem ml-dsa-65.pem ml-dsa-87.pem

{ printf 'kerosene release checksums v1\0'; cat SHA256SUMS; } > SHA256SUMS.msg
sed -n 's/.*"ed25519"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' SHA256SUMS.sig | base64 -d > ed25519.sig
sed -n 's/.*"ml_dsa_65"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' SHA256SUMS.sig | base64 -d > ml-dsa-65.sig
sed -n 's/.*"ml_dsa_87"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' SHA256SUMS.sig | base64 -d > ml-dsa-87.sig
test -s ed25519.sig
test -s ml-dsa-65.sig
test -s ml-dsa-87.sig
openssl pkeyutl -verify -pubin -inkey ed25519.pem -rawin -in SHA256SUMS.msg -sigfile ed25519.sig
openssl pkeyutl -verify -pubin -inkey ml-dsa-65.pem -rawin -in SHA256SUMS.msg -sigfile ml-dsa-65.sig
openssl pkeyutl -verify -pubin -inkey ml-dsa-87.pem -rawin -in SHA256SUMS.msg -sigfile ml-dsa-87.sig
rm -f SHA256SUMS.msg ed25519.sig ml-dsa-65.sig ml-dsa-87.sig

sha256sum -c SHA256SUMS --ignore-missing
```

On **Ubuntu 24.04**, stock OpenSSL (3.0) verifies only Ed25519, so the
post-quantum signatures (ML-DSA-65 and ML-DSA-87) are not checked. To verify
all three before unpacking on Ubuntu 24.04, run the commands above inside a
`debian:trixie-slim` container (see [docs/release-keys/README.md](release-keys/README.md)),
or verify with `kerosene verify-release` once Kerosene is installed.

### Upgrading from an existing install

From **Kerosene 1.2.0 or later**, use your already-installed binary before
unpacking anything from the new release. It checks all three signatures against
the release public keys compiled into it, then checks the tarball digest:

```sh
kerosene verify-release SHA256SUMS SHA256SUMS.sig kerosene-v1.2.0-linux-x86_64.tar.gz
tar -xf kerosene-v1.2.0-linux-x86_64.tar.gz
cd kerosene-v1.2.0-linux-x86_64
sudo ./install.sh --upgrade
```

(Upgrades from `1.1.0` use the OpenSSL check above because `1.1.0` did not ship
`verify-release`.)

## 2. Install the server

Kerosene runs on Linux (kernel 5.13+ for Landlock filesystem sandboxing; 6.7+
also restricts TCP ports). Choose **systemd** (recommended, strongest sandbox)
or **Docker**.

### Option A: Linux with systemd (recommended)

Unpack the verified tarball and run `install.sh`.

To create your vault in the browser, pass `--browser-setup`:

```sh
tar -xf kerosene-v1.2.0-linux-x86_64.tar.gz
cd kerosene-v1.2.0-linux-x86_64
sudo ./install.sh --browser-setup
```

If you prefer to create the vault directly in the terminal instead, omit
`--browser-setup` (`sudo ./install.sh` runs `kerosene init`, prints the 24-word
recovery phrase once, starts the service, and finishes with `kerosene doctor`).

`install.sh` creates the `kerosene` system user, installs the binary, hardened
systemd service, and `kerosene-listen-check.timer`, binds `127.0.0.1:8443` plus
your detected private LAN address(es) at each start via
`kerosene detect-listen` (or pin explicit addresses with
`--listen 192.168.1.20:8443`), checks for a host mDNS responder, enables and
starts `kerosene.service`, prints the `https://<hostname>.local:8443` setup
link and QR code (with the LAN IP as a fallback), and runs `kerosene doctor`.

- **mDNS responder for `.local`:** Kerosene stays free of UDP, so the host
  needs `avahi-daemon` (or `systemd-resolved` with `MulticastDNS=yes`) for
  `https://<hostname>.local:8443` to resolve on your LAN. `install.sh` checks
  for one and prints the install/enable command if missing (it never installs
  packages itself). When `avahi-daemon` is active, `install.sh` asks to set
  `allow-interfaces=<lan-iface>` (or pass `--configure-avahi` /
  `--no-configure-avahi`) after backing up `/etc/avahi/avahi-daemon.conf`, so
  Docker or VPN addresses are not published for the `.local` name.
- **Surviving DHCP IP changes:** `kerosene-listen-check.timer` runs every 60 s
  outside the sandbox and restarts `kerosene.service` only when the host's
  private IP changes (which locks the vault). Devices using
  `https://<hostname>.local:8443` keep connecting without re-trusting the CA.
  If your network blocks mDNS, use the fallback IP line shown under the QR code
  (and set a DHCP reservation on your router).
- Allow `8443/tcp` from your LAN on the host firewall (for example
  `sudo ufw allow from 192.168.1.0/24 to any port 8443 proto tcp`).
- To remove Kerosene later without deleting your vault:
  `sudo ./install.sh --uninstall` (stops/disables the service and timer,
  removes the binary and units, and restores any backed-up
  `/etc/avahi/avahi-daemon.conf`; add `--purge` to delete the data directory
  and `kerosene` user as well, after confirming the path).

### Option B: Docker (Linux)

Download [`compose.yaml`](../compose.yaml), pull the image, start the server in
setup mode on your machine's LAN IP, and print the one-time setup code and QR
code:

```sh
docker compose pull
KEROSENE_LISTEN=192.168.1.20:8443 docker compose up -d
KEROSENE_LISTEN=192.168.1.20:8443 docker compose run --rm cli setup-code
```

Putting `KEROSENE_LISTEN=192.168.1.20:8443` in a `.env` file next to
`compose.yaml` lets `docker compose` pick it up automatically. See
[docs/DOCKER.md](DOCKER.md) for image verification, building from `Dockerfile`,
and the security differences compared with systemd.

## 3. Create your vault in the browser

If you ran `install.sh --browser-setup` or started Docker without `init`,
Kerosene is running in **setup mode**. It has generated a local TLS certificate
authority and a 128-bit one-time setup code (`DATA/setup-code`, mode `0600`,
never written to logs or the journal).

You can display the setup code and QR code again at any time before setup
completes:

```sh
# systemd
sudo kerosene setup-code

# Docker
docker compose run --rm cli setup-code
```

1. **Open the setup link** (or scan the QR code). Because the browser does not
   trust Kerosene's local CA yet, either install the CA first on `/setup`
   (step 4 below) or click through the browser warning for this first visit and
   compare the displayed **Certificate fingerprint** against the one printed by
   `kerosene setup-code`. If they do not match, stop immediately.
2. **Enter the one-time setup code** (pre-filled automatically if you followed
   the link from `setup-code`, and scrubbed from the URL bar right away).

   ![Browser vault setup — certificate check and one-time setup code](images/browser-setup-code.png)

3. **Choose a vault password** (or click **Generate a passphrase** for a
   seven-word random passphrase). Your browser derives the keys at the full
   256 MiB Argon2id cost inside its WebAssembly key worker — this takes a few
   seconds on purpose — and sends only the encrypted header and initial root
   folders to the server.
4. **Write down your 24-word recovery phrase** in order and keep it offline
   (paper or a password manager). Kerosene shows it once and asks you to type
   back three of its words before opening your vault.

   ![Browser vault setup — 24-word recovery phrase](images/browser-setup-recovery.png)

Once setup finishes, `DATA/setup-code` is deleted and all `/api/setup` endpoints
return `404`. A vault created in the browser has the exact same on-disk format
as one created with `kerosene init` and opens directly with the `kerosene` CLI.

## 4. Trust the local CA on each device

Kerosene serves HTTPS using its own local certificate authority whose private
key was deleted immediately after signing the server certificate. Trusting that
CA once on each device tells your browser to trust this server and nothing
else.

Open **Settings → Add a device** in Kerosene (or scan the QR code from
`kerosene setup-code` / `kerosene serve`) to reach the device setup page
(`/setup`). It checks the downloaded certificate against the fingerprint in the
QR code and shows short numbered steps for your device:

![Device setup page showing verified certificate fingerprint and trust instructions](images/device-setup.png)

- **iPhone, iPad, and macOS**: click **Download Apple profile (`.mobileconfig`)**
  (built in the browser from the checked certificate with the CA as its only
  payload), install the profile in Settings / System Settings, and turn on full
  trust for **Kerosene local CA** (Certificate Trust Settings on iOS/iPadOS;
  Keychain Access → Always Trust for SSL on macOS).
- **Linux desktop**: run the `kerosene trust` command shown on the page to add
  the CA to Chrome/Chromium (`~/.pki/nssdb`) and every Firefox profile:

  ```sh
  kerosene trust --url https://<hostname>.local:8443 --fingerprint AA:BB:...
  ```

  Add `--system` with `sudo` to also update the OS trust store; pass `--remove`
  later to undo either.
- **Windows**: download `kerosene-ca.crt` from the checked setup page, open it,
  and install it into **Local Machine → Trusted Root Certification
  Authorities**, then restart your browser.

For manual certificate installation without helpers, see
[docs/DEVICES.md](DEVICES.md).

## 5. Set up the Android app and phone photo backup

1. Download `kerosene-v1.2.0-android.apk` from
   [Releases](https://github.com/kerosenehq/kerosene/releases/tag/v1.2.0) (or
   configure automatic updates with Obtainium — see
   [docs/ANDROID.md](ANDROID.md#install-and-update-with-obtainium)).
2. On your computer, unlock Kerosene and open **Settings → Add a device**.
3. Open the Kerosene Android app and scan that QR code. The app pins your
   server's CA over post-quantum TLS 1.3 (`X25519MLKEM768`) and pins the
   first-contact rollback anchor — no Android OS CA installation is needed.
4. Unlock with your vault password, then optionally enable **Biometric /
   StrongBox unlock** (enrolls a revocable post-quantum device key) and
   **Background camera-roll backup** so new photos are encrypted on your phone
   and uploaded to the server's drop box even while the vault is locked.

## 6. Install Kerosene Verify on desktop browsers

Because a browser loads the web app from the server it protects you from,
install the **Kerosene Verify** extension from
[Releases](https://github.com/kerosenehq/kerosene/releases/tag/v1.2.0) on your
desktop browsers:

- **Firefox**: open `kerosene-verify-firefox.xpi` (signed by Mozilla).
- **Chromium / Chrome**: unzip `kerosene-verify-chromium.zip`, open
  `chrome://extensions`, enable **Developer mode**, and click **Load unpacked**.

Click the Kerosene Verify toolbar icon on your Kerosene tab and enable
verification for your server's origin. It checks every HTML, JS, CSS, and WASM
file against the Ed25519 + ML-DSA-65/87 release manifest before the browser
executes it. You can also see the server version and web app version anytime
under **Settings**.

## 7. Configure backups

Keep encrypted backups on a separate disk or network share (mounted before
Kerosene starts):

- **Scheduled online backups (recommended)**: pass `--backup-dir DIR` and
  `--backup-every 6h` to `kerosene serve` (in systemd, add `ReadWritePaths=DIR`
  via `sudo systemctl edit kerosene`; in Docker, mount a second volume as shown
  in [docs/DOCKER.md](DOCKER.md#optional-backup-volume)). The server copies
  ciphertext on schedule, and your browser automatically verifies and signs
  pending snapshots when you unlock. You can also trigger one anytime from
  **Settings → Backups → Back up now**.
- **Offline / manual backups**: run `kerosene backup /mnt/backup` (or
  `kerosene backup --url https://192.168.1.20:8443` while the server is
  running).
- **Verify periodically**: run `kerosene backup verify /mnt/backup --deep` to
  check hybrid signatures, the rollback counter, and decrypt every chunk.

## 8. Check your installation with `kerosene doctor`

Run `kerosene doctor` anytime (after install, after an upgrade, or when
something stops connecting). It reads and prints nothing secret and exits `1`
if any check reports `FAIL` (pass `--json` for scripts):

```sh
# systemd
sudo kerosene doctor

# Docker
docker compose run --rm cli doctor
```

It checks the service state, binary vs running version, listen addresses
against live interfaces and the TLS certificate, whether the certificate's
`.local` name matches the host, `.local` mDNS resolution, certificate expiry,
locked memory (`RLIMIT_MEMLOCK`), kernel Landlock ABI, free disk space, backup
freshness/signatures, and whether the installed systemd unit matches the
release.

## 9. Reach Kerosene away from home

Kerosene drops connections from public IP addresses before the TLS handshake.
**Do not expose it with port forwarding or a reverse proxy** (a reverse proxy
terminates TLS and bypasses both the private-network check and local CA
pinning).

Instead, join your home network over a VPN:

- **WireGuard** on a private RFC 1918 (`10.x` / `192.168.x`) or IPv6 ULA
  (`fd00::/8`) subnet.
- **Tailscale over IPv6 (`fd7a:...`)**: pass `--tailscale` to `install.sh` (or
  add `--listen '[fd7a:...]:8443'` and order the unit after
  `tailscaled.service`).

Full VPN instructions are in [section 7 of docs/DEVICES.md](DEVICES.md#7-away-from-home).

## Troubleshooting

Each entry below corresponds to a check reported by `kerosene doctor`:

- **`service` (`FAIL`)** — `kerosene.service` is inactive or failed. Inspect
  recent logs with `sudo journalctl -u kerosene -n 50 --no-pager`, check for a
  port conflict on `8443`, and start the unit with
  `sudo systemctl start kerosene`.
- **`version` (`WARN` / `FAIL`)** — The binary on disk does not match the
  running service (common right after an upgrade until restart) or
  `/api/status` could not be reached. Restart with
  `sudo systemctl restart kerosene` (or `docker compose up -d`). If `/api/status`
  is unreachable, check that the server is listening on the expected address
  and that `DATA/tls/ca.crt` exists.
- **`addresses` (`FAIL`)** — A configured listen address is no longer on a
  local network interface, or is missing from the server's TLS certificate
  without a matching `<hostname>.local` name. On a default systemd install,
  `kerosene-listen-check.timer` rebinds automatically within about a minute of
  a DHCP change; restart manually with `sudo systemctl restart kerosene` if
  needed. If you pinned `--listen` by hand without `.local`, either restore the
  IP via a DHCP reservation or update `--listen` and run
  `sudo kerosene --data /var/lib/kerosene tls renew` (note: renewing creates a
  new CA, so **every device must trust the new CA**).
- **`cert_hostname` (`WARN`)** — The machine's hostname changed since `init`,
  so the server certificate's `.local` name no longer matches
  `<hostname>.local`. Either change the hostname back, or run
  `sudo kerosene --data /var/lib/kerosene tls renew` (every device must trust
  the new CA afterwards).
- **`mdns` (`WARN`)** — `<hostname>.local` did not resolve on this host, or
  resolved to an extra address Kerosene does not listen on (such as an IPv6
  link-local or `docker0` address). Install/enable `avahi-daemon` (plus
  `libnss-mdns` / `nss-mdns` so this host can resolve `.local` itself) or
  enable `MulticastDNS=yes` in `systemd-resolved`, and set
  `allow-interfaces=<lan-iface>` under `[server]` in
  `/etc/avahi/avahi-daemon.conf`. Devices on networks without mDNS can still
  use the IP fallback line shown under the setup QR code.
- **`cert_expiry` (`WARN` / `FAIL`)** — The server certificate or local CA is
  expiring within 30 days or has expired. Run
  `sudo kerosene --data /var/lib/kerosene tls renew`, restart the service, and
  install the new CA on each device.
- **`memlock` (`FAIL`)** — The process's locked-memory limit (`RLIMIT_MEMLOCK`)
  is below 1 GiB. Keep `LimitMEMLOCK=infinity` in `kerosene.service` (or
  `ulimits.memlock: -1` in `compose.yaml`) so keys and Argon2id memory never
  swap to disk.
- **`landlock` (`WARN` / `FAIL`)** — Landlock is unavailable (kernel older than
  5.13, so Kerosene refuses to start) or lacks TCP network rules (kernels
  5.13–6.6, reported as `WARN` / `PartiallyEnforced`). Upgrading to Linux 6.7+
  enables full filesystem and TCP port enforcement.
- **`disk_space` (`WARN`)** — Free space on the vault data directory is below
  10% or 5 GiB. Empty Trash in Kerosene, check version retention under
  **Settings → Versions**, or move the data directory to a larger volume.
- **`backups` (`WARN` / `FAIL`)** — Online backups are not configured, the
  newest snapshot is older than 48 hours, or snapshots are waiting for a
  signature. Add `--backup-dir DIR --backup-every 6h` to `kerosene serve` (with
  `ReadWritePaths=DIR` in systemd), unlock Kerosene in the browser to sign
  pending snapshots, or run `kerosene backup DIR`.
- **`unit_file` (`WARN`)** — The installed `kerosene.service` (packaged
  `/usr/lib/systemd/system/kerosene.service` or `install.sh`'s
  `/etc/systemd/system/kerosene.service`) differs from this release, or both
  an `install.sh` install and a package install are present at the same time.
  To switch from `install.sh` to the package, run
  `sudo ./install.sh --uninstall` (keeps `/var/lib/kerosene`), then
  `sudo kerosene setup`. Keep site-specific tweaks in a drop-in via
  `sudo systemctl edit kerosene`.
- **`drop_ins` (`WARN`)** — A systemd drop-in under
  `/etc/systemd/system/kerosene.service.d/` still references
  `/usr/local/bin/kerosene` while using the packaged `/usr/bin/kerosene` unit.
  Update the path in that drop-in (or remove the stale drop-in) and run
  `sudo systemctl daemon-reload && sudo systemctl restart kerosene`.
