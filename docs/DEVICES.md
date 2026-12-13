# Using Kerosene from other devices on your network

For the full walkthrough from download and install to phone backup and
troubleshooting, start with [docs/GETTING_STARTED.md](GETTING_STARTED.md).

Kerosene only speaks HTTPS, with a certificate from its own small certificate
authority (CA), made by `kerosene init` or first-run setup mode. Each device
that opens Kerosene has to trust that CA once. The CA's private key was
deleted right after it signed the server certificate, so trusting it lets a
device trust this server and nothing else.

## 1. Serve on the LAN address

By default Kerosene listens on 127.0.0.1 only. Find the server's address
(`ip -4 addr`, for example `192.168.1.20`) and start it there:

    kerosene serve --listen 192.168.1.20:8443

Connections from addresses outside your private network are dropped before
the TLS handshake. Give the server a DHCP reservation (static lease) in
your router so its LAN address does not change after a reboot. If the
address does change and is not in the certificate yet, renew it:

    kerosene tls renew --name 192.168.1.20

## 2. Scan the setup code

When Kerosene listens on a LAN address, `kerosene serve` prints a QR code,
and the web app shows a QR code under Settings → Add a device. The web
app builds its code locally in the already-trusted browser so the URL
fragment carries both the CA fingerprint and the vault's verified
first-contact rollback anchor (change counter, state digest and Argon2id
cost). Scan it with the new device: the setup page checks the downloaded
certificate against the fingerprint, pins the rollback anchor for the
first unlock, and shows how to install the certificate on that device. If
the check fails, do not install the certificate: something on the network
is answering in the server's place.

The steps below do the same by hand.

## 3. Trust the certificate

Use the helper for your device after checking the fingerprint (via the setup QR
code or `sudo /usr/local/bin/kerosene --data /var/lib/kerosene tls show`). Once
trusted, open the server's address: the page should load with no browser
warning. If it still warns, see [Troubleshooting](#troubleshooting) below.

### Android (native app — recommended)

Install the Kerosene APK ([docs/ANDROID.md](ANDROID.md)) and scan the *Add a
device* QR code directly inside the app. It pins Kerosene's CA inside the app
over TLS 1.3 (`X25519MLKEM768`), captures the first-contact rollback anchor
automatically, and needs no OS certificate installation.

### iPhone, iPad and macOS (`.mobileconfig` profile)

Open the setup link (scan the QR code) on your Apple device. Once the page
confirms the certificate fingerprint matches, download the unsigned Apple
configuration profile (`kerosene-ca.mobileconfig`) — built in the browser from
the checked certificate with the CA as its only payload:

- **iPhone / iPad**: tap **Allow**, then **Settings → Profile Downloaded →
  Install**. Then **Settings → General → About → Certificate Trust Settings**
  and turn on full trust for **Kerosene local CA**.
- **macOS**: open `kerosene-ca.mobileconfig`, install **Kerosene** under
  **System Settings → General → Device Management** (or **Profiles**), then in
  **Keychain Access** set **Kerosene local CA** SSL to **Always Trust** and
  restart your browser.

### Linux desktop (`kerosene trust`)

On a Linux client with the `kerosene` CLI installed, fetch `/ca.crt`, verify
its SHA-256 fingerprint, and install it into Chrome/Chromium (`~/.pki/nssdb`,
created if missing) and every Firefox profile automatically via `certutil`:

```sh
kerosene trust --url https://192.168.1.20:8443 --fingerprint AA:BB:...
```

If `certutil` is not installed yet, install the NSS tools package first
(Debian/Ubuntu: `sudo apt install libnss3-tools`; Fedora/RHEL:
`sudo dnf install nss-tools`; Arch: `sudo pacman -S nss`), then restart your
browser.

To also add the CA to the system-wide OS trust store (`update-ca-certificates`
on Debian/Ubuntu, `update-ca-trust` on Fedora/RHEL/Arch):

```sh
sudo kerosene trust --system --url https://192.168.1.20:8443 --fingerprint AA:BB:...
```

To undo either later (removing all Kerosene CAs, or one specific fingerprint):

```sh
kerosene trust --remove
sudo kerosene trust --remove --system
```

### Windows

From the checked setup page, download `kerosene-ca.crt`, double-click it, and
choose **Install Certificate → Local Machine → Trusted Root Certification
Authorities**, then restart your browser.

## 4. Manual certificate setup (fallback)

If you prefer not to use the `.mobileconfig` profile or `kerosene trust`, you
can copy `tls/ca.crt` from the server and import it by hand. For the installed
service it lives at `/var/lib/kerosene/tls/ca.crt` (root-readable only):

```sh
sudo cp /var/lib/kerosene/tls/ca.crt ~/kerosene-ca.crt
sudo chown "$USER" ~/kerosene-ca.crt
```

Move the copy to the device over USB, a cable, or a chat with yourself. It is
public and holds no secret. Before you install it, compare its fingerprint
against the one the server prints:

```sh
sudo /usr/local/bin/kerosene --data /var/lib/kerosene tls show
```

The two fingerprints must match exactly. If they don't, do not install the
file.

- **Android (browser)** (13 and later): Settings → Security and privacy → More
  security settings → Encryption and credentials → Install a certificate → CA
  certificate → pick `kerosene-ca.crt`. Chrome and Firefox (with "Use
  third-party root certificates" on) then trust it.
- **iPhone / iPad (raw `.crt`)**: open `kerosene-ca.crt` (AirDrop, Files or
  Mail), then Settings → Profile Downloaded → Install. Then Settings → General
  → About → Certificate Trust Settings → turn on full trust for "Kerosene local
  CA".
- **macOS (raw `.crt`)**: double-click `kerosene-ca.crt`, then in Keychain
  Access set it to "Always Trust" for SSL. Restart the browser.
- **Linux desktop (manual `certutil` / Firefox)**: install NSS tools
  (`libnss3-tools` / `nss-tools` / `nss`) and import into `~/.pki/nssdb`:

  ```sh
  mkdir -p "$HOME/.pki/nssdb"
  certutil -d sql:"$HOME/.pki/nssdb" -N --empty-password   # only if the database is new
  certutil -d sql:"$HOME/.pki/nssdb" -A -t C,, -n kerosene -i kerosene-ca.crt
  ```

  Restart Chrome/Chromium. For Firefox: Settings → Privacy & Security →
  Certificates → View Certificates → Authorities → Import, pick
  `kerosene-ca.crt`, and turn on "Trust this CA to identify websites".
- **Windows**: double-click `kerosene-ca.crt` → Install Certificate → Local
  Machine → "Trusted Root Certification Authorities". Restart the browser.

## Troubleshooting

- **"Your connection is not private" after installing.** Check the file you
  installed: it must be the CA certificate (`kerosene-ca.crt` or
  `kerosene-ca.mobileconfig`), not the server certificate, and its fingerprint
  must match `tls show`. Restart the browser after installing.
- **Firefox still complains.** Firefox keeps its own NSS store. Run
  `kerosene trust` on Linux (which updates every Firefox profile), or import
  the file into Firefox's own Authorities list with the trust box ticked.
- **The page loads but the app won't open offline.** The service worker only
  runs on a trusted connection. Fix the trust first, then reload.
- **After `kerosene tls renew`, every device warns again.** Renewing makes a
  new CA, so install the new CA on each device.
- **Retiring a device.** Remove the CA from that device's store (on Linux:
  `kerosene trust --remove` and, if installed system-wide,
  `sudo kerosene trust --remove --system`; on Apple/Windows/Android: remove the
  profile or CA from the same place you installed it).


## 5. Open it

Browse to `https://192.168.1.20:8443` and unlock with the vault password.
The vault locks itself after 15 minutes without activity, when you press
Lock, and when the server stops.

## 6. Post-quantum CLI device keys

Linux clients (`kerosene` CLI and `kerosene media`)
can be enrolled with their own hybrid post-quantum keys (X25519 +
ML-KEM-768 for wrapping, Ed25519 + ML-DSA-65 for challenge-response
unlock and signing):

```sh
# On the new Linux machine (creates an Argon2id-encrypted device.key, mode 0600):
kerosene device init ~/.config/kerosene/device.key --pub device.pub

# On an already-trusted machine (verify the printed fingerprint out-of-band):
kerosene device enroll device.pub --name "ThinkPad" --url https://192.168.1.20:8443 --ca ca.crt

# On the new machine, pin the printed first-contact anchor, then unlock with --device-key:
kerosene device anchor 'kero-anchor:v1:...'
kerosene --device-key ~/.config/kerosene/device.key media --url https://192.168.1.20:8443 --ca ca.crt

# List or revoke enrolled devices at any time (revoking kills active sessions immediately):
kerosene device list --url https://192.168.1.20:8443 --ca ca.crt
kerosene device revoke "ThinkPad" --url https://192.168.1.20:8443 --ca ca.crt
```

## 7. Away from home

Kerosene only accepts connections from loopback, link-local, RFC 1918
(`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and IPv6 unique-local
(`fc00::/7`) addresses; everything else is dropped before the TLS
handshake. To reach your vault outside your home network, join that
network over a VPN.

### Do not use a reverse proxy or port forward

- **No port forwarding:** exposing Kerosene's port to the internet does
  not work (public client IPs are rejected before TLS) and puts the
  server on the public internet for no reason.
- **No reverse proxy (Caddy, Traefik, nginx):** a reverse proxy terminates
  TLS and connects to Kerosene from its own private IP. That silently
  bypasses the private-network check, replaces Kerosene's pinned local
  CA and post-quantum TLS 1.3, and puts the proxy in a position to serve
  modified JavaScript to any browser without the Kerosene Verify
  extension (including phones).

### WireGuard

Run WireGuard with a private RFC 1918 subnet (for example `10.10.0.0/24`)
or an IPv6 unique-local subnet (`fd00::/8`):

- If your WireGuard peer routes your home LAN, clients can keep using
  Kerosene's existing LAN address (`https://192.168.1.20:8443`) with no
  changes on the Kerosene server.
- Otherwise, bring the WireGuard interface up, run `kerosene tls renew`
  so the server certificate covers the WireGuard address (note: renewing
  creates a new local CA that existing devices must trust), and repeat
  `--listen` to bind both the LAN and WireGuard addresses:

  ```sh
  kerosene serve --listen 192.168.1.20:8443 --listen 10.10.0.1:8443
  ```

### Tailscale (IPv6)

Tailscale's IPv4 addresses live in `100.64.0.0/10` (carrier-grade NAT),
which Kerosene and `dist/kerosene.service` reject before the TLS
handshake. Tailscale's IPv6 addresses (`fd7a:…`) are inside `fc00::/7`
and are accepted by both:

1. Find the server's Tailscale IPv6 address (`tailscale ip -6`,
   starting with `fd7a:`).
2. With `tailscale0` up, run `kerosene tls renew` so the new certificate
   includes that `fd7a:…` address (check with `kerosene tls show`, and
   install the new `kerosene-ca.crt` on your devices).
3. Listen on the `fd7a:…` address (repeat `--listen` to keep the LAN
   address as well):

   ```sh
   kerosene serve --listen 192.168.1.20:8443 --listen '[fd7a:115c:a1e0::1]:8443'
   ```

4. Connect to `https://[fd7a:115c:a1e0::1]:8443` directly from other
   devices on your tailnet (do not use the MagicDNS name, which also
   resolves to the `100.x` address that Kerosene drops).

If you run Kerosene as a systemd service (`dist/kerosene.service`), it
can start at boot before `tailscaled` brings `fd7a:…` up and fail to
bind. Order it after `tailscaled` in `sudo systemctl edit kerosene`:

```ini
[Unit]
After=tailscaled.service
Wants=tailscaled.service
```

Nothing else in the unit needs changing: `IPAddressAllow` already
includes `fc00::/7`, which covers Tailscale's `fd7a:115c:a1e0::/48`.
