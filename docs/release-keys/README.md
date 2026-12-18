# Kerosene release public keys

These SubjectPublicKeyInfo (SPKI) PEM public keys are the same release signing
keys as `extension/release-public.json`, formatted for `openssl pkeyutl`:

| File | Algorithm | SHA-256 of PEM file |
|---|---|---|
| `ed25519.pem` | Ed25519 (RFC 8032) | `be34298e8124a3b455f5d1bb2366a2b105548b726581eb782d0dd3c8adadc783` |
| `ml-dsa-65.pem` | ML-DSA-65 (FIPS 204) | `ba000a1c9b52050bdcc39984a0d9b7369719b5e4261ec7069161496848f58543` |
| `ml-dsa-87.pem` | ML-DSA-87 (FIPS 204) | `25a30183fac17e317974251c6619ba4a73a1886db9e8bc11acf239d9ca4d03ac` |

## What this verifies

On a **first install**, these PEM keys come from the same GitHub repository as
the release tarball: verifying `SHA256SUMS.sig` against them proves that the
downloaded release matches the keys committed in this repository, not that the
keys are independent of GitHub. Compare the SHA-256 fingerprints above against
an out-of-band copy if you have one.

The strong check is on **upgrades from 1.2.0 or later**, where your
already-installed `kerosene` binary verifies the new release using the keys
compiled into it (upgrades from 1.1.0 use the OpenSSL check below, because
1.1.0 does not have `verify-release`):

```sh
kerosene verify-release SHA256SUMS SHA256SUMS.sig kerosene-v1.3.1-linux-x86_64.tar.gz
```

## Verifying with OpenSSL (first install)

OpenSSL 3.5 or later (for example Debian 13) verifies all three signatures
(Ed25519, ML-DSA-65 and ML-DSA-87):

```sh
{ printf 'kerosene release checksums v1\0'; cat SHA256SUMS; } > SHA256SUMS.msg

sed -n 's/.*"ed25519"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' SHA256SUMS.sig | base64 -d > ed25519.sig
test -s ed25519.sig
openssl pkeyutl -verify -pubin -inkey ed25519.pem -rawin -in SHA256SUMS.msg -sigfile ed25519.sig

sed -n 's/.*"ml_dsa_65"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' SHA256SUMS.sig | base64 -d > ml-dsa-65.sig
test -s ml-dsa-65.sig
openssl pkeyutl -verify -pubin -inkey ml-dsa-65.pem -rawin -in SHA256SUMS.msg -sigfile ml-dsa-65.sig

sed -n 's/.*"ml_dsa_87"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' SHA256SUMS.sig | base64 -d > ml-dsa-87.sig
test -s ml-dsa-87.sig
openssl pkeyutl -verify -pubin -inkey ml-dsa-87.pem -rawin -in SHA256SUMS.msg -sigfile ml-dsa-87.sig

rm -f SHA256SUMS.msg ed25519.sig ml-dsa-65.sig ml-dsa-87.sig
```

On **Ubuntu 24.04**, stock OpenSSL (3.0) checks only Ed25519 — the two
post-quantum signatures (ML-DSA-65 and ML-DSA-87) are not checked. To check
all three signatures on Ubuntu 24.04 before installing, run the OpenSSL
commands inside a `debian:trixie-slim` container, or run `kerosene verify-release`
once Kerosene is installed.

## OpenPGP repository signing key (apt and dnf)

`apt` and `dnf` / `rpm` verify OpenPGP signatures rather than raw SPKI
signatures, so the signed package repositories use a separate offline Ed25519
OpenPGP key with a two-year expiry and no encryption subkeys.

| Artifact | Value |
|---|---|
| Public keyring (binary, for `apt`) | `docs/release-keys/kerosene-archive-keyring.gpg` |
| Public keyring (armored, for `dnf`/`rpm`) | `docs/release-keys/kerosene-archive-keyring.asc` |
| OpenPGP key fingerprint | `E592B5CD9D60654D134E86DD26D3C75C3F5EB3F6` |
| SHA-256 of `kerosene-archive-keyring.gpg` | `56c329c3104415d1491f05cbab9a49584dee75f5b2e837a6ea60d7cd238b5427` |

Both public keyring files also ship as release assets and are listed in
`SHA256SUMS`, so they are covered by the Ed25519 + ML-DSA-65 + ML-DSA-87
signatures in `SHA256SUMS.sig`.

### Expiry and key changes

The repository key expires on 2028-12-14. Before then it is either extended or
replaced. Any change is announced in the release notes, and the new keyring
ships in a signed release, covered by `SHA256SUMS.sig` as above. A planned
replacement keeps both the old and the new key in the keyring for one release,
so existing installations keep updating.
