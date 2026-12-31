# Getting started with Kerosene

This guide takes you from downloading a release to a running Kerosene server
with your computers and phone backing up photos end to end.

## 1. Install Kerosene

Kerosene runs on Linux (kernel 5.13+ for Landlock filesystem sandboxing; 6.7+
also restricts TCP ports). Pick **one** of these, then go to
[section 2](#2-create-your-vault-in-the-browser):

| Your server | Use |
|---|---|
| Debian 12+, Ubuntu 22.04+, Fedora 40+, RHEL/Rocky 9+ | [`apt` or `dnf`](#apt-or-dnf-recommended) (recommended) |
| Another Linux distribution with systemd | [Release tarball](#release-tarball-installsh) |
| Docker on Linux | [Docker](#docker) |

`apt`, `dnf` and the tarball run Kerosene as a systemd service, which has the
strongest sandbox.

### `apt` or `dnf` (recommended)

Packages are built for `amd64`/`x86_64` and `arm64`/`aarch64`. `apt` and `dnf`
verify every download against Kerosene's OpenPGP repository key. Check that the
fingerprint you are shown is
`E592B5CD9D60654D134E86DD26D3C75C3F5EB3F6`
(see [docs/release-keys/README.md](release-keys/README.md)).

**Debian / Ubuntu:**

```sh
curl -fsSL https://kerosenehq.github.io/packages/kerosene-archive-keyring.gpg \
  | sudo tee /usr/share/keyrings/kerosene-archive-keyring.gpg >/dev/null
gpg --show-keys --with-fingerprint /usr/share/keyrings/kerosene-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/kerosene-archive-keyring.gpg] https://kerosenehq.github.io/packages/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/kerosene.list
sudo apt update && sudo apt install kerosene
sudo kerosene setup
```

**Fedora / RHEL / Rocky:**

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

The package does not start anything by itself. `kerosene setup` finds your
private LAN address(es), starts Kerosene, prints a setup link, a QR code and a
one-time setup code, and finishes with `kerosene doctor`. Useful options:

- `--init`: create the vault in the terminal instead of the browser.
- `--listen HOST:PORT`: use a fixed address instead of automatic detection.
- `--tailscale`: also listen on this machine's Tailscale IPv6 address.

**Upgrading:** `sudo apt update && sudo apt upgrade` or `sudo dnf upgrade`. The
service is restarted only if it was running (which locks the vault), and
`/var/lib/kerosene` is never touched.

**Switching from an `install.sh` install:** the files `install.sh` placed in
`/etc/systemd/system` and `/usr/local/bin` override the packaged ones. Run
`sudo ./install.sh --uninstall` (keeps your vault), install the package, then
run `sudo kerosene setup`.

### Release tarball (`install.sh`)

#### Download

Get the tarball for your architecture (`x86_64` or `arm64`), `SHA256SUMS`, and
`SHA256SUMS.sig` from
[Releases](https://github.com/kerosenehq/kerosene/releases/tag/v1.4.0):

```sh
# x86_64 (replace x86_64 with arm64 on ARM64)
curl -fLO https://github.com/kerosenehq/kerosene/releases/download/v1.4.0/kerosene-v1.4.0-linux-x86_64.tar.gz
curl -fLO https://github.com/kerosenehq/kerosene/releases/download/v1.4.0/SHA256SUMS
curl -fLO https://github.com/kerosenehq/kerosene/releases/download/v1.4.0/SHA256SUMS.sig
```

#### Verify a first download

If Kerosene 1.2.0 or later is already installed, skip to
[Upgrade](#upgrade-a-tarball-install).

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
  curl -fLO "https://raw.githubusercontent.com/kerosenehq/kerosene/v1.4.0/docs/release-keys/$k"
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

#### Install

```sh
tar -xf kerosene-v1.4.0-linux-x86_64.tar.gz
cd kerosene-v1.4.0-linux-x86_64
sudo ./install.sh --browser-setup
```

This installs the binary and the systemd service, then does the same steps as
`kerosene setup` above. Without `--browser-setup`, it creates the vault in the
terminal and prints the 24-word recovery phrase once.

#### Upgrade a tarball install

From **Kerosene 1.2.0 or later**, verify the download with your
already-installed binary before unpacking it. It checks all three signatures
against the release keys compiled into it, then the tarball's checksum:

```sh
kerosene verify-release SHA256SUMS SHA256SUMS.sig kerosene-v1.4.0-linux-x86_64.tar.gz
tar -xf kerosene-v1.4.0-linux-x86_64.tar.gz
cd kerosene-v1.4.0-linux-x86_64
sudo ./install.sh --upgrade
```

Version `1.1.0` has no `verify-release`: use the OpenSSL check
[above](#verify-a-first-download), then run the last three commands.

### Docker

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

### Network: name, address and firewall

The firewall rule applies to every install. The other two points are for the
`apt`, `dnf` and tarball installs; for Docker, see [docs/DOCKER.md](DOCKER.md).

- **Firewall:** allow `8443/tcp` from your LAN, or your other devices cannot
  connect. Use your own subnet in place of `192.168.1.0/24`:

  ```sh
  # ufw (Ubuntu, Debian)
  sudo ufw allow from 192.168.1.0/24 to any port 8443 proto tcp

  # firewalld (Fedora, RHEL, Rocky)
  sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="192.168.1.0/24" port port="8443" protocol="tcp" accept'
  sudo firewall-cmd --reload
  ```

- **The `.local` name:** devices reach Kerosene at
  `https://<hostname>.local:8443`. Kerosene itself uses no UDP, so the server
  needs `avahi-daemon` (or `systemd-resolved` with `MulticastDNS=yes`) to
  answer for that name. Setup checks for one and prints the command to install
  or enable it if it is missing. If `avahi-daemon` is active, setup offers to
  limit it to your LAN interface, so Docker or VPN addresses are not published
  for the name; it backs up `/etc/avahi/avahi-daemon.conf` first. Answer in
  advance with `--configure-avahi` or `--no-configure-avahi`.
- **When the server's IP address changes:** `kerosene-listen-check.timer` checks
  every 60 s and restarts Kerosene on the new address, which locks the vault.
  Devices using the `.local` name keep connecting without trusting anything
  again. If your network blocks mDNS, use the fallback IP address shown under
  the QR code and reserve that address on your router.

### Removing Kerosene

- **`apt` / `dnf`:** `sudo apt remove kerosene` stops and disables the service and
  timer and keeps `/var/lib/kerosene`. `sudo apt purge kerosene` and
  `sudo dnf remove kerosene` also keep `/var/lib/kerosene` whenever it holds a
  vault (printing the exact `sudo rm -rf /var/lib/kerosene` command), and
  remove `/var/lib/kerosene` automatically only if it is empty or still in
  setup mode. Both keep `/etc/kerosene/tls` so browsers and phones that
  already trust the CA keep working if you reinstall (and print
  `sudo rm -rf /etc/kerosene/tls` if you want to remove it too).
- **Tarball:** `sudo ./install.sh --uninstall` removes the service, the timer
  and the binary, restores any backed-up `/etc/avahi/avahi-daemon.conf`, and
  keeps your vault. Add `--purge` to delete the vault and the `kerosene` user
  too, after confirming the path; `/etc/kerosene/tls` is kept across a purge
  and can be removed with `sudo rm -rf /etc/kerosene/tls`.

On a reinstall, `kerosene setup` reuses `/etc/kerosene/tls` when the
certificate is still valid and still names this host; otherwise it creates a
new one and prints why. On an upgrade from 1.3.x, `kerosene setup` moves
`DATA/tls` to `/etc/kerosene/tls` once (copying, verifying, then removing the
old files; if it is interrupted, run it again). If `/etc/kerosene/tls` already
exists, a vault outside `/var/lib/kerosene` that has its own `DATA/tls` keeps
using it, and `kerosene setup` checks and renews that one. Docker installs are unchanged and keep the certificate in
`DATA/tls` inside the volume.

## 2. Create your vault in the browser

After `kerosene setup`, `install.sh --browser-setup` or a first Docker start,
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
   ([section 3](#3-trust-the-local-ca-on-each-device)) or click through the
   browser warning for this first visit and compare the displayed
   **Certificate fingerprint** against the one printed by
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

## 3. Trust the local CA on each device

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

## 4. Set up the Android app and phone photo backup

1. Download `kerosene-v1.4.0-android.apk` from
   [Releases](https://github.com/kerosenehq/kerosene/releases/tag/v1.4.0) (or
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

## 5. Install Kerosene Verify on desktop browsers

Because a browser loads the web app from the server it protects you from,
install the **Kerosene Verify** extension from
[Releases](https://github.com/kerosenehq/kerosene/releases/tag/v1.4.0) on your
desktop browsers:

- **Firefox**: open `kerosene-verify-firefox.xpi` (signed by Mozilla).
- **Chromium / Chrome**: unzip `kerosene-verify-chromium.zip`, open
  `chrome://extensions`, enable **Developer mode**, and click **Load unpacked**.

Click the Kerosene Verify toolbar icon on your Kerosene tab and enable
verification for your server's origin. It checks every HTML, JS, CSS, and WASM
file against the Ed25519 + ML-DSA-65/87 release manifest before the browser
executes it. You can also see the server version and web app version anytime
under **Settings**.

## 6. Configure backups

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
  Run with `sudo`, it keeps the backup folder's owner, so the same folder can
  also take scheduled backups. Create the folder for the service first, because
  a folder `sudo kerosene backup` creates itself belongs to root and the
  service cannot write to it:

  ```sh
  sudo install -d -o kerosene -g kerosene -m 700 /mnt/backup
  ```

  An offline `sudo kerosene backup` opens the vault, so stop the service first
  (`sudo systemctl stop kerosene`); as root, Kerosene refuses to open a vault
  while its owner has processes running. `--url` backups need the service
  running and do not open the vault. A backup disk whose file system cannot
  change owners as root asks (some sshfs, SMB or NFS mounts, for example with
  `root_squash`) fails with a permission error under `sudo`; give the folder
  to root, or run the backup without `sudo` as the folder's owner.
- **Verify periodically**: run `kerosene backup verify /mnt/backup --deep` to
  check hybrid signatures, the rollback counter, and decrypt every chunk.

## 7. Check your installation with `kerosene doctor`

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
locked memory (`RLIMIT_MEMLOCK`), kernel Landlock ABI, free disk space, vault
file ownership, backup freshness/signatures, and whether the installed systemd
unit matches the release.

### Importing existing files into a service install

On a systemd install, `/var/lib/kerosene` is owned by the `kerosene` user
(`0700`), which cannot read files in your private home folder. To import a
local folder into the vault, stop the service, run `import` with `sudo`, and
start the service again (Kerosene keeps `/var/lib/kerosene` owned by the
service user):

```sh
sudo systemctl stop kerosene
sudo kerosene --data /var/lib/kerosene import --photos ~/Pictures
sudo systemctl start kerosene
```

Drop `--photos` to import regular files and folders into `Files` instead of
`Photos`. While the service runs, offline commands run with `sudo` are
refused.

### Importing from Google Takeout or iCloud Photos

`kerosene import --photos` automatically detects unpacked Google Takeout and
iCloud Photos exports — no extra flag is needed.

1. **Export and unpack:**
   - **Google Takeout:** go to [takeout.google.com](https://takeout.google.com),
     select **Google Photos**, download all archive parts, and unpack them
     (either merged into one folder or into separate part folders).
   - **iCloud Photos:** go to [privacy.apple.com](https://privacy.apple.com),
     request a copy of **iCloud Photos**, download all parts, and unpack them
     keeping the `Photos/`, `Photo Details*.csv`, and `Albums/*.csv` files
     together.
2. **Import in one run** (pass all unpacked part folders together so sidecars
   and duplicate copies match across parts):

```sh
# systemd install (stop the service first, start it again after)
sudo systemctl stop kerosene
sudo kerosene --data /var/lib/kerosene import --photos ~/takeout-part-1 ~/takeout-part-2
sudo systemctl start kerosene

# Docker (set TZ so sidecar/CSV timestamps are not stored as UTC)
docker compose run --rm -e TZ=Europe/Istanbul -v ~/takeout:/import:ro cli \
  import --photos /import
```

3. **What is kept and what is not:**
   - **Kept:** capture times from Takeout JSON sidecars and iCloud
     `Photo Details*.csv` (used for files that lack EXIF timestamps; EXIF
     `DateTimeOriginal` extracted later still takes precedence, but the UTC
     time inside a video file does not), favorite marks, and albums (Takeout
     album folders using `metadata.json` titles when present, and iCloud
     `Albums/*.csv`). Photos that Google Takeout places in both a year
     folder and one or more album folders are imported
     once and added to each album. A photo already in Photos with the same
     content, for example uploaded earlier from your phone under another
     name, is not imported again: the copy in Photos gets the export's
     albums and favorite mark, and its capture time if it has none. Google's
     "Storage saver" copies are recompressed, so they do not match the
     originals. Both files of a Live Photo or motion photo
     pair are imported with the same date, favorite mark and albums.
     Cameras reuse file names; when a sidecar, CSV row or album list could
     mean several photos, none of them gets it, and the summary counts those
     photos.
   - **Not kept:** descriptions, people/face tags, sidecar `geoData`
     (location continues to come from EXIF), and Live Photo pairing links.
   - **Time zone:** sidecar and CSV capture times are UTC instants and are
     converted once at import time using the importing host's local time zone.
     If the host or container defaults to `UTC`, set `TZ` (for example
     `TZ=Europe/Istanbul kerosene import --photos ...`). Re-running the
     command resumes safely without creating duplicates or duplicate album
     entries.

## 8. Reach Kerosene away from home

Kerosene drops connections from public IP addresses before the TLS handshake.
**Do not expose it with port forwarding or a reverse proxy** (a reverse proxy
terminates TLS and bypasses both the private-network check and local CA
pinning).

Instead, join your home network over a VPN:

- **WireGuard** on a private RFC 1918 (`10.x` / `192.168.x`) or IPv6 ULA
  (`fd00::/8`) subnet.
- **Tailscale over IPv6 (`fd7a:...`)**: pass `--tailscale` to
  `kerosene setup` or `install.sh` (or add `--listen '[fd7a:...]:8443'` and
  order the unit after `tailscaled.service`).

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
  and that `/etc/kerosene/tls/ca.crt` (or `DATA/tls/ca.crt`) exists.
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
- **`mdns` (`WARN`)** — No mDNS responder is running (so other devices cannot
  resolve `<hostname>.local`, even if this host can), the name did not resolve
  on this host, or it resolved to an extra address Kerosene does not listen on
  (such as an IPv6 link-local or `docker0` address). Install/enable
  `avahi-daemon` (plus `libnss-mdns` / `nss-mdns` so this host can resolve
  `.local` itself) or enable `MulticastDNS=yes` in `systemd-resolved`, and set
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
- **`ownership` (`WARN` / `FAIL`)** — One or more entries inside the vault
  directory (or the vault directory itself on a systemd service install) belong
  to a different user or group than the service expects, for example after an
  older version ran an offline command with `sudo`. Run the exact
  `sudo chown -R <user>:<group> <path>` command printed by `kerosene doctor`
  (no data is lost). A `WARN` means `kerosene doctor` did not have permission
  to read the vault directory (re-run with `sudo kerosene doctor`), or that the
  vault has more than a million entries and only the first million were checked.
- **`backups` (`WARN` / `FAIL`)** — Online backups are not configured, the
  newest snapshot is older than 48 hours, or snapshots are waiting for a
  signature. Add `--backup-dir DIR --backup-every 6h` to `kerosene serve` (with
  `ReadWritePaths=DIR` in systemd), unlock Kerosene in the browser to sign
  pending snapshots, or run `kerosene backup DIR`. If scheduled backups fail
  after `sudo kerosene backup DIR` with version 1.3.0 or older, give the folder
  back to the service: `sudo chown -R kerosene:kerosene DIR`.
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
