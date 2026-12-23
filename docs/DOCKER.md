# Running Kerosene in Docker

For the full end-to-end walkthrough (including browser setup, trusting the CA
on each device, Android photo backup, backups, and troubleshooting), see
[docs/GETTING_STARTED.md](GETTING_STARTED.md).

Kerosene publishes a server image for `linux/amd64` and `linux/arm64` at
`ghcr.io/kerosenehq/kerosene`, and ships the `Dockerfile` and `compose.yaml`
it is built from, so you can also build it yourself on Linux.

## Requirements

- **Linux host** with Docker Engine **25.0 or later** (required so Docker's
  default seccomp profile allows the Landlock system calls; do not disable
  seccomp or use `--privileged`).
- Linux kernel **5.13 or later** for Landlock filesystem sandboxing (**6.7 or
  later** also restricts TCP ports).
- **Docker Desktop on macOS and Windows is unsupported.** Kerosene requires
  `network_mode: host` on a Linux kernel so its local TLS certificate matches
  the host's real network interfaces and so Landlock and locked memory work.

## Pull and first run

Download `compose.yaml` (or clone the repository), pull the image, start the
server in setup mode on your machine's LAN IP address (replace `192.168.1.20`
with your host's address), and print the one-time setup code and QR code:

```sh
docker compose pull
KEROSENE_LISTEN=192.168.1.20:8443 docker compose up -d
KEROSENE_LISTEN=192.168.1.20:8443 docker compose run --rm cli setup-code
```

Open the printed link in your browser (or scan the QR code) to verify the CA
fingerprint, enter the one-time setup code, choose a vault password, and save
your 24-word recovery phrase. You can also put
`KEROSENE_LISTEN=192.168.1.20:8443` in a `.env` file next to `compose.yaml` so
`docker compose` picks it up automatically.

`compose.yaml` pins the image to a release (for example
`ghcr.io/kerosenehq/kerosene:1.4.0`), never `latest`, so the image only changes
when you [upgrade](#upgrading).

If you prefer to create the vault in the terminal instead of the browser, run
`init` before `docker compose up -d`:

```sh
docker compose run --rm cli init
```

`init` asks for a vault password and prints your 24-word recovery phrase once.
Write it down and keep it offline.

Use the `cli` service for every command you run by hand. It has the same
hardening as the server but keeps no logs (`logging: driver: none`), so the
one-time setup code printed by `setup-code` and the recovery phrase printed by
`init` and `recovery rotate` never reach Docker's log driver, which may be
journald or a remote log server. Don't run those commands with
`docker compose run kerosene` or `docker compose logs`: that container's output
is logged.

Inspect the startup logs to see the URL, CA fingerprint, and sandbox status
(these are not secret; the setup code itself is never written to logs):

```sh
docker compose logs kerosene
```

Look for a line confirming that Kerosene's own sandbox is active:

```text
sandbox: landlock FullyEnforced, seccomp denies ... system calls
```

(`PartiallyEnforced` is expected on kernels between 5.13 and 6.6 that support
Landlock filesystem rules without TCP port rules.)

## Build it yourself

To build the image from the `Dockerfile` instead of pulling it, clone the
repository and give the local image its own name, so it can't be mistaken for
the published one or replaced by `docker compose pull`:

```sh
echo KEROSENE_IMAGE=kerosene:local >> .env
docker compose build
docker compose run --rm cli init
```

Then start the server as above. The build downloads the release tarball,
`SHA256SUMS`, and `SHA256SUMS.sig`, verifies all three signatures (Ed25519,
ML-DSA-65, and ML-DSA-87) with OpenSSL 3.5 against the PEM keys in
`docs/release-keys/`, and checks the tarball's SHA-256 before unpacking.

## Verify the image

The published image is built by GitHub Actions in this repository
(`.github/workflows/docker.yml`) and carries a signed build provenance
attestation. With the [GitHub CLI](https://cli.github.com/), check that an
image was built there:

```sh
gh attestation verify oci://ghcr.io/kerosenehq/kerosene:1.4.0 -R kerosenehq/kerosene
```

The image adds nothing of its own to Kerosene: it repackages the official
Linux release tarball, verifying `SHA256SUMS.sig` (Ed25519, ML-DSA-65, and
ML-DSA-87) against `docs/release-keys/` and checking `SHA256SUMS` before
unpacking it. If you already have Kerosene 1.2.0 or later installed and download release
files yourself, verify them first with
`kerosene verify-release SHA256SUMS SHA256SUMS.sig <file>` before unpacking
(upgrades from 1.1.0 use the OpenSSL check in
[docs/release-keys/README.md](release-keys/README.md), because 1.1.0 does not
have `verify-release`).
The web app it serves is still checked by the **Kerosene Verify** extension
against the signed release manifest, as with any other install (see
[README.md](../README.md#verifying-the-web-app)).

## Why host networking is required

Kerosene generates a local certificate authority and server certificate whose
Subject Alternative Names come from the machine's active network interfaces,
and `kerosene serve` refuses to bind `0.0.0.0`. Behind a Docker bridge network
the container only sees an internal `172.x` address, which does not match your
LAN address. `network_mode: host` gives the server direct access to the host's
real interfaces without exposing a wildcard listener.

## Security details

- **Release verification:** The `Dockerfile` downloads the official Linux
  release tarball, `SHA256SUMS`, and `SHA256SUMS.sig` from GitHub Releases and
  verifies all three signatures (Ed25519, ML-DSA-65, and ML-DSA-87) with
  OpenSSL 3.5 against `docs/release-keys/` before checking `SHA256SUMS` and
  unpacking `/usr/local/bin/kerosene`. On a first install, those PEM keys come
  from the same GitHub repository as the release (see
  [docs/release-keys/README.md](release-keys/README.md) for their SHA-256
  fingerprints). To verify the web app signature end to end, install the
  **Kerosene Verify** browser extension as described in
  [README.md](../README.md#verifying-the-web-app).
- **Non-root user and read-only root:** The container runs as an unprivileged
  `kerosene` user (`uid 10001`), drops all Linux capabilities (`cap_drop: ALL`),
  sets `no-new-privileges:true`, and mounts the container root filesystem
  read-only. Only the `/var/lib/kerosene` volume is writable.
- **Locked memory:** `compose.yaml` sets `ulimits.memlock: -1` (unlimited) and
  `core: 0`, matching `LimitMEMLOCK=infinity` and `LimitCORE=0` in
  `dist/kerosene.service`. No key or plaintext page is swapped to disk.
- **Sandbox:** Keep Docker's default seccomp profile. Never run Kerosene with
  `--privileged` or `seccomp=unconfined`. Kerosene enters its own Landlock and
  seccomp sandbox on startup.
- **No `logind` sleep lock:** Inside a container there is no host `systemd-logind`
  system bus, so Kerosene cannot automatically lock the vault on host
  suspend/hibernate. The idle lock still applies, and you can lock manually
  from any client or with `docker compose stop`.

## What Docker gives up compared with systemd

The systemd service in the release tarball is the more hardened setup. In
Docker:

- **No IP address restriction.** The unit's `IPAddressDeny=any` with
  `IPAddressAllow=` local ranges has no Docker equivalent. On kernels 6.7 and
  later Kerosene's Landlock rules still block every outgoing TCP connection;
  on 5.13 to 6.6 nothing in the container limits where it can connect. If you
  need that limit there, add host firewall rules (for example nftables).
- **A broader sandbox around Kerosene.** There is no equivalent of
  `ProtectProc=invisible`, `ProtectKernel*`, `RestrictNamespaces`,
  `MemorySwapMax=0` or the narrow `SystemCallFilter=@system-service`, and
  Docker's default seccomp profile allows more system calls. Kerosene's own
  Landlock and seccomp sandbox still applies inside the container.
- **The `docker` group is root.** Anyone who can run `docker` can open a shell
  in the container, copy the volume, or start a privileged container that
  reads Kerosene's memory. With systemd, only root can. Keep the `docker`
  group to people you would give root.
- **The data volume is easy to copy.** The vault lives under
  `/var/lib/docker/volumes/`. It is encrypted, but backup or volume tools may
  copy it without you noticing.
- **Base image updates and first-install key trust.** The `Dockerfile`
  verifies `SHA256SUMS.sig` against `docs/release-keys/`, which live in the
  same GitHub repository as the release — that proves the downloaded tarball
  matches the repository's release keys, not that the keys are independent of
  GitHub (on upgrades, an existing `kerosene` binary can check a download
  independently with `kerosene verify-release`). The base image
  `debian:trixie-slim` is pulled by tag, not pinned to a digest, so a rebuild
  picks up Debian's security updates. The published image is only rebuilt for a
  release, so between releases its Debian packages can fall behind; building
  it yourself picks them up whenever you rebuild.

## Optional backup volume

To enable scheduled online backups to a separate disk or network share mounted
on the host (for example `/mnt/kerosene-backup`), mount a second volume in
`compose.yaml` and pass `--backup-dir` and `--backup-every`:

```yaml
    command:
      - serve
      - --listen
      - ${KEROSENE_LISTEN:-127.0.0.1:8443}
      - --backup-dir
      - /var/lib/kerosene-backup
      - --backup-every
      - 6h
    volumes:
      - kerosene-data:/var/lib/kerosene
      - /mnt/kerosene-backup:/var/lib/kerosene-backup
```

Make sure `/mnt/kerosene-backup` is writable by UID `10001` (the `kerosene`
user inside the container).

## Upgrading

To upgrade to a newer release, change the image tag in `compose.yaml` (or set
`KEROSENE_IMAGE=ghcr.io/kerosenehq/kerosene:<version>` in `.env`), then pull
and recreate the container. Your vault lives in the `kerosene-data` volume and
is untouched:

```sh
docker compose pull
docker compose up -d
```

If you build the image yourself, rebuild with the new release instead:

```sh
docker compose build --build-arg KEROSENE_VERSION=<version>
docker compose up -d
```

## Notes

- The release tarball does not include `kerosene-media-worker`; if you need
  `kerosene media`, build from source on a Linux machine.
- To run CLI commands against the vault in the volume (for example `verify` or
  `tls show`), use `docker compose run --rm cli <command>`.
