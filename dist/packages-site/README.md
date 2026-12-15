<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/banner-on-dark.png">
  <img src="images/banner.png" alt="Kerosene packages" width="100%">
</picture>

</div>

# Kerosene packages

Signed `apt` and `dnf` repositories for
[Kerosene](https://github.com/kerosenehq/Kerosene), a self-hosted end-to-end
encrypted drive for files and photos. They are served at
`https://kerosenehq.github.io/packages/`.

## Install

### Debian 12+ and Ubuntu 22.04+ (`amd64`, `arm64`)

```sh
curl -fsSL https://kerosenehq.github.io/packages/kerosene-archive-keyring.gpg \
  | sudo tee /usr/share/keyrings/kerosene-archive-keyring.gpg >/dev/null
gpg --show-keys --with-fingerprint /usr/share/keyrings/kerosene-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/kerosene-archive-keyring.gpg] https://kerosenehq.github.io/packages/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/kerosene.list
sudo apt update && sudo apt install kerosene
sudo kerosene setup
```

### Fedora 40+, RHEL and Rocky 9+ (`x86_64`, `aarch64`)

```sh
sudo tee /etc/yum.repos.d/kerosene.repo <<'REPO'
[kerosene]
name=Kerosene
baseurl=https://kerosenehq.github.io/packages/rpm/$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://kerosenehq.github.io/packages/kerosene-archive-keyring.asc
REPO
sudo dnf install kerosene
sudo kerosene setup
```

`kerosene setup` starts Kerosene and prints a link for creating your vault in
the browser. The full walkthrough is in
[GETTING_STARTED.md](https://github.com/kerosenehq/Kerosene/blob/main/docs/GETTING_STARTED.md).

## Signing key

Every package and every repository index is signed with Kerosene's OpenPGP
repository key. Before you trust it, check that the fingerprint `gpg` prints
matches the one in
[docs/release-keys/README.md](https://github.com/kerosenehq/Kerosene/blob/main/docs/release-keys/README.md).
