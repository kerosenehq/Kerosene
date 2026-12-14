#!/usr/bin/env bash
# Offline signing step for Kerosene .rpm packages and static apt/dnf repositories.
#
# Security model:
#   Uses the caller's existing GNUPGHOME and OpenPGP key KEY_ID. Never
#   generates keys and never touches the Kerosene release keyfile. Verifies
#   that KEY_ID matches the pinned public keyring before signing anything, and
#   verifies every RPM signature, InRelease, Release.gpg and repomd.xml.asc
#   before packing kerosene-apt-repo.tar.gz and kerosene-rpm-repo.tar.gz.
#
# Usage:
#   tools/sign_packages.sh OUT_DIR KEY_ID [--repo-key FILE]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

usage() {
  sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'
}

OUT_DIR=""
KEY_ID=""
REPO_KEY=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo-key)
      [[ $# -ge 2 ]] || { echo "error: --repo-key requires a file path" >&2; exit 2; }
      REPO_KEY="$2"; shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    -*)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2 ;;
    *)
      if [[ -z "$OUT_DIR" ]]; then
        OUT_DIR="$1"
      elif [[ -z "$KEY_ID" ]]; then
        KEY_ID="$1"
      else
        echo "error: unexpected argument: $1" >&2
        usage >&2
        exit 2
      fi
      shift ;;
  esac
done

[[ -n "$OUT_DIR" && -n "$KEY_ID" ]] || { usage >&2; exit 2; }
[[ -d "$OUT_DIR" ]] || { echo "error: OUT_DIR not found: $OUT_DIR" >&2; exit 1; }
OUT_DIR="$(realpath "$OUT_DIR")"

if [[ -z "$REPO_KEY" ]]; then
  if [[ -f "$OUT_DIR/kerosene-archive-keyring.gpg" ]]; then
    REPO_KEY="$OUT_DIR/kerosene-archive-keyring.gpg"
  elif [[ -f "$ROOT/docs/release-keys/kerosene-archive-keyring.gpg" ]]; then
    REPO_KEY="$ROOT/docs/release-keys/kerosene-archive-keyring.gpg"
  else
    echo "error: repository public keyring not found (expected docs/release-keys/kerosene-archive-keyring.gpg or --repo-key FILE)" >&2
    exit 1
  fi
fi
[[ -f "$REPO_KEY" ]] || { echo "error: --repo-key file not found: $REPO_KEY" >&2; exit 1; }

for tool in gpg gpgv rpmsign rpm apt-ftparchive createrepo_c sha256sum tar gzip; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "error: required tool not found on PATH: $tool" >&2
    exit 1
  }
done

shopt -s nullglob
DEBS=("$OUT_DIR"/kerosene_*.deb)
RPMS=("$OUT_DIR"/kerosene-*.rpm)
shopt -u nullglob
[[ "${#DEBS[@]}" -gt 0 ]] || { echo "error: no kerosene_*.deb files found in $OUT_DIR" >&2; exit 1; }
[[ "${#RPMS[@]}" -gt 0 ]] || { echo "error: no kerosene-*.rpm files found in $OUT_DIR" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Verify that KEY_ID's secret key matches the pinned public keyring.
SEC_FPR="$(gpg --batch --with-colons --list-secret-keys "$KEY_ID" 2>/dev/null \
  | awk -F: '$1 == "fpr" { print $10; exit }')"
[[ -n "$SEC_FPR" ]] || {
  echo "error: secret key '$KEY_ID' not found in GNUPGHOME (${GNUPGHOME:-$HOME/.gnupg})" >&2
  exit 1
}

PUB_FPR="$(gpg --batch --with-colons --show-keys "$REPO_KEY" 2>/dev/null \
  | awk -F: '$1 == "fpr" { print $10; exit }')"
[[ -n "$PUB_FPR" ]] || {
  echo "error: could not read OpenPGP key fingerprint from $REPO_KEY" >&2
  exit 1
}
if [[ "$SEC_FPR" != "$PUB_FPR" ]]; then
  echo "error: KEY_ID fingerprint ($SEC_FPR) does not match public keyring $REPO_KEY ($PUB_FPR)" >&2
  exit 1
fi
echo "== Verified OpenPGP signing key fingerprint: $SEC_FPR"

# Ship both binary (.gpg, for apt Signed-By) and ASCII-armored (.asc, for rpm/dnf gpgkey)
# public keyrings derived strictly from the pinned REPO_KEY.
if head -n 1 "$REPO_KEY" | grep -q '^-----BEGIN PGP PUBLIC KEY BLOCK-----'; then
  gpg --batch --yes --dearmor --output "$WORK/kerosene-archive-keyring.gpg" "$REPO_KEY"
  cp "$REPO_KEY" "$WORK/kerosene-archive-keyring.asc"
else
  cp "$REPO_KEY" "$WORK/kerosene-archive-keyring.gpg"
  gpg --batch --yes --enarmor < "$REPO_KEY" \
    | sed 's/BEGIN PGP ARMORED FILE/BEGIN PGP PUBLIC KEY BLOCK/; s/END PGP ARMORED FILE/END PGP PUBLIC KEY BLOCK/; /^Comment:/d' \
    > "$WORK/kerosene-archive-keyring.asc"
  # Re-verify armored key parses to the exact same fingerprint.
  ARM_FPR="$(gpg --batch --with-colons --show-keys "$WORK/kerosene-archive-keyring.asc" 2>/dev/null \
    | awk -F: '$1 == "fpr" { print $10; exit }')"
  if [[ "$ARM_FPR" != "$PUB_FPR" ]]; then
    # Fallback: export public key cleanly from a temp keyring holding only REPO_KEY.
    TMP_GPG="$WORK/pubgpg"
    mkdir -p "$TMP_GPG"
    chmod 0700 "$TMP_GPG"
    GNUPGHOME="$TMP_GPG" gpg --batch --quiet --import "$REPO_KEY"
    GNUPGHOME="$TMP_GPG" gpg --batch --armor --export "$PUB_FPR" > "$WORK/kerosene-archive-keyring.asc"
  fi
fi

install -m 0644 "$WORK/kerosene-archive-keyring.gpg" "$OUT_DIR/kerosene-archive-keyring.gpg"
install -m 0644 "$WORK/kerosene-archive-keyring.asc" "$OUT_DIR/kerosene-archive-keyring.asc"

# 1. Sign every .rpm in place and verify against a clean temporary RPM database.
echo "== Signing .rpm packages with OpenPGP key $SEC_FPR"
RPM_DB="$WORK/rpmdb"
mkdir -p "$RPM_DB"
rpm --dbpath "$RPM_DB" --import "$OUT_DIR/kerosene-archive-keyring.asc"

GPG_BIN="$(command -v gpg)"
for rpm_file in "${RPMS[@]}"; do
  echo "  signing $(basename "$rpm_file")"
  rpmsign \
    --define "_signature gpg" \
    --define "_gpg_name $SEC_FPR" \
    --define "_gpg_digest_algo sha256" \
    --define "__gpg $GPG_BIN" \
    --addsign "$rpm_file"
  check_out="$(rpm --dbpath "$RPM_DB" --checksig "$rpm_file")"
  echo "  $check_out"
  if ! grep -q 'digests signatures OK' <<< "$check_out"; then
    echo "error: RPM signature verification failed for $rpm_file" >&2
    exit 1
  fi
done

# 2. Build and sign the static apt repository tree.
echo "== Building and signing apt repository tree"
APT_STAGE="$WORK/site/apt"
mkdir -p \
  "$APT_STAGE/pool/main/k/kerosene" \
  "$APT_STAGE/dists/stable/main/binary-amd64" \
  "$APT_STAGE/dists/stable/main/binary-arm64"

for deb in "${DEBS[@]}"; do
  install -m 0644 "$deb" "$APT_STAGE/pool/main/k/kerosene/$(basename "$deb")"
done

(
  cd "$APT_STAGE"
  for arch in amd64 arm64; do
    apt-ftparchive --arch "$arch" packages pool/main/k/kerosene \
      > "dists/stable/main/binary-${arch}/Packages"
    gzip -9nc "dists/stable/main/binary-${arch}/Packages" \
      > "dists/stable/main/binary-${arch}/Packages.gz"
  done
)

(
  cd "$APT_STAGE/dists/stable"
  apt-ftparchive \
    -o APT::FTPArchive::Release::Origin="Kerosene" \
    -o APT::FTPArchive::Release::Label="Kerosene" \
    -o APT::FTPArchive::Release::Suite="stable" \
    -o APT::FTPArchive::Release::Codename="stable" \
    -o APT::FTPArchive::Release::Architectures="amd64 arm64" \
    -o APT::FTPArchive::Release::Components="main" \
    -o APT::FTPArchive::Release::Description="Kerosene signed apt repository" \
    release . > Release
)

gpg --yes --local-user "$SEC_FPR" --digest-algo SHA256 --armor --detach-sign \
  --output "$APT_STAGE/dists/stable/Release.gpg" \
  "$APT_STAGE/dists/stable/Release"
gpg --yes --local-user "$SEC_FPR" --digest-algo SHA256 --clearsign \
  --output "$APT_STAGE/dists/stable/InRelease" \
  "$APT_STAGE/dists/stable/Release"

gpgv --keyring "$OUT_DIR/kerosene-archive-keyring.gpg" \
  "$APT_STAGE/dists/stable/Release.gpg" "$APT_STAGE/dists/stable/Release"
gpgv --keyring "$OUT_DIR/kerosene-archive-keyring.gpg" \
  "$APT_STAGE/dists/stable/InRelease"

tar --owner=0 --group=0 --numeric-owner --sort=name \
  -C "$WORK/site" -czf "$OUT_DIR/kerosene-apt-repo.tar.gz" apt

# 3. Build and sign the static dnf repository tree (per-arch for baseurl=.../rpm/$basearch).
echo "== Building and signing dnf repository tree"
RPM_STAGE="$WORK/site/rpm"
for arch in x86_64 aarch64; do
  mkdir -p "$RPM_STAGE/$arch"
  shopt -s nullglob
  arch_rpms=("$OUT_DIR"/kerosene-*."${arch}".rpm)
  shopt -u nullglob
  for r in "${arch_rpms[@]}"; do
    install -m 0644 "$r" "$RPM_STAGE/$arch/$(basename "$r")"
  done
  createrepo_c --quiet "$RPM_STAGE/$arch"
  gpg --yes --local-user "$SEC_FPR" --digest-algo SHA256 --armor --detach-sign \
    --output "$RPM_STAGE/$arch/repodata/repomd.xml.asc" \
    "$RPM_STAGE/$arch/repodata/repomd.xml"
  gpgv --keyring "$OUT_DIR/kerosene-archive-keyring.gpg" \
    "$RPM_STAGE/$arch/repodata/repomd.xml.asc" \
    "$RPM_STAGE/$arch/repodata/repomd.xml"
done

tar --owner=0 --group=0 --numeric-owner --sort=name \
  -C "$WORK/site" -czf "$OUT_DIR/kerosene-rpm-repo.tar.gz" rpm

# 4. Regenerate SHA256SUMS over every release artifact (removing any stale .sig).
echo "== Regenerating $OUT_DIR/SHA256SUMS"
rm -f "$OUT_DIR/SHA256SUMS.sig"
(
  cd "$OUT_DIR"
  shopt -s nullglob
  files=(
    kerosene-*.tar.gz
    kerosene_*.deb
    kerosene-*.rpm
    kerosene-archive-keyring.gpg
    kerosene-archive-keyring.asc
    kerosene-verify-*.zip
    kerosene-verify-*.xpi
    kerosene-*.apk
  )
  # Deduplicate while preserving deterministic sorted order.
  mapfile -t uniq_files < <(printf '%s\n' "${files[@]}" | LC_ALL=C sort -u)
  sha256sum "${uniq_files[@]}" > SHA256SUMS
)

echo
echo "== Signed .rpms, built signed apt/dnf repository tarballs, and updated $OUT_DIR/SHA256SUMS"
cat "$OUT_DIR/SHA256SUMS"
