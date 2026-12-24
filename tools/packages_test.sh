#!/usr/bin/env bash
# End-to-end offline test for Kerosene .deb/.rpm packaging, throwaway OpenPGP
# signing (tools/sign_packages.sh), lintian/rpmlint, and the GitHub Pages
# staging/verification script (dist/packages-site/scripts/stage_release.sh).
#
# Never touches any real signing key: creates a throwaway Ed25519 OpenPGP key
# in a temporary GNUPGHOME and a throwaway kerosene-release keypair, and
# deletes both on exit.
#
# Usage:
#   tools/packages_test.sh [--x86-bin PATH] [--arm64-bin PATH] [--skip-lint]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
X86_BIN=""
ARM64_BIN=""
SKIP_LINT=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --x86-bin)   X86_BIN="$2"; shift 2 ;;
    --arm64-bin) ARM64_BIN="$2"; shift 2 ;;
    --skip-lint) SKIP_LINT=1; shift ;;
    -h|--help)
      sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *)
      echo "error: unknown option: $1" >&2
      exit 2 ;;
  esac
done

if [[ -z "$X86_BIN" ]]; then
  if [[ -x "$ROOT/target/release/kerosene" ]]; then
    X86_BIN="$ROOT/target/release/kerosene"
  elif [[ -x "$ROOT/target/debug/kerosene" ]]; then
    X86_BIN="$ROOT/target/debug/kerosene"
  else
    echo "error: kerosene binary not found; build it or pass --x86-bin PATH" >&2
    exit 1
  fi
fi
if [[ -z "$ARM64_BIN" ]]; then
  ARM64_BIN="$X86_BIN"
fi

# 1. Verify pinned keys in dist/packages-site/keys match docs/release-keys.
for k in ed25519.pem ml-dsa-65.pem ml-dsa-87.pem; do
  cmp -s "$ROOT/docs/release-keys/$k" "$ROOT/dist/packages-site/keys/$k" || {
    echo "FAIL: dist/packages-site/keys/$k differs from docs/release-keys/$k" >&2
    exit 1
  }
done
echo "== Verified dist/packages-site/keys matches docs/release-keys"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

OUT_DIR="$WORK/release-out"
mkdir -p "$OUT_DIR"

# 2. Build unsigned .deb and .rpm packages for amd64 and arm64.
echo "== Building unsigned .deb and .rpm packages"
"$ROOT/packaging/build_packages.sh" --version 1.3.0 --arch amd64 --binary "$X86_BIN" --out-dir "$OUT_DIR"
"$ROOT/packaging/build_packages.sh" --version 1.3.0 --arch arm64 --binary "$ARM64_BIN" --out-dir "$OUT_DIR"

# Verify packaged systemd units differ from dist/ ONLY in the binary path.
DEB_INSPECT="$WORK/deb-inspect"
dpkg-deb -R "$OUT_DIR/kerosene_1.3.0-1_amd64.deb" "$DEB_INSPECT"
diff -u <(sed 's|/usr/local/bin/kerosene|/usr/bin/kerosene|g' "$ROOT/dist/kerosene.service") \
  "$DEB_INSPECT/usr/lib/systemd/system/kerosene.service"
diff -u <(sed 's|/usr/local/bin/kerosene|/usr/bin/kerosene|g' "$ROOT/dist/kerosene-listen-check.service") \
  "$DEB_INSPECT/usr/lib/systemd/system/kerosene-listen-check.service"
diff -u "$ROOT/dist/kerosene-listen-check.timer" \
  "$DEB_INSPECT/usr/lib/systemd/system/kerosene-listen-check.timer"
cmp -s "$ROOT/dist/kerosene.sysusers" "$DEB_INSPECT/usr/lib/sysusers.d/kerosene.conf"
echo "== Verified packaged systemd units and sysusers.d match dist/"

# Verify .deb postrm and .rpm %postun keep /etc/kerosene/tls and print the removal hint.
grep -qF "sudo rm -rf /etc/kerosene/tls" "$DEB_INSPECT/DEBIAN/postrm"
# `set -e` ignores a failing `! command`, so these need an explicit exit.
if grep -E '^[[:space:]]*rm[[:space:]].*/etc/kerosene/tls' "$DEB_INSPECT/DEBIAN/postrm"; then
  echo "FAIL: .deb postrm removes /etc/kerosene/tls" >&2
  exit 1
fi
DEB_FILES="$(dpkg-deb -c "$OUT_DIR/kerosene_1.3.0-1_amd64.deb")"
if grep '/etc/kerosene/tls' <<< "$DEB_FILES"; then
  echo "FAIL: .deb ships /etc/kerosene/tls" >&2
  exit 1
fi
RPM_SCRIPTS="$(rpm -qp --scripts "$OUT_DIR/kerosene-1.3.0-1.x86_64.rpm")"
grep -qF "sudo rm -rf /etc/kerosene/tls" <<< "$RPM_SCRIPTS"
if grep -E '^[[:space:]]*rm[[:space:]].*/etc/kerosene/tls' <<< "$RPM_SCRIPTS"; then
  echo "FAIL: .rpm scripts remove /etc/kerosene/tls" >&2
  exit 1
fi
RPM_FILES="$(rpm -qpl "$OUT_DIR/kerosene-1.3.0-1.x86_64.rpm")"
if grep '/etc/kerosene/tls' <<< "$RPM_FILES"; then
  echo "FAIL: .rpm ships /etc/kerosene/tls" >&2
  exit 1
fi
echo "== Verified .deb and .rpm maintainer scripts keep /etc/kerosene/tls"

# 3. Optional lintian & rpmlint checks (when tools are present).
if [[ "$SKIP_LINT" -eq 0 ]]; then
  if command -v lintian >/dev/null 2>&1; then
    echo "== Running lintian on .deb packages"
    lintian --fail-on error,warning "$OUT_DIR/kerosene_1.3.0-1_amd64.deb" "$OUT_DIR/kerosene_1.3.0-1_arm64.deb"
  else
    echo "== Skipping lintian (not installed)"
  fi
  if command -v rpmlint >/dev/null 2>&1; then
    echo "== Running rpmlint on .rpm packages"
    rpmlint -c "$ROOT/packaging/rpmlint.toml" "$OUT_DIR/kerosene-1.3.0-1.x86_64.rpm" "$OUT_DIR/kerosene-1.3.0-1.aarch64.rpm"
  else
    echo "== Skipping rpmlint (not installed)"
  fi
fi

# 4. Generate throwaway Ed25519 OpenPGP key in a temporary GNUPGHOME.
echo "== Creating throwaway Ed25519 OpenPGP key in temporary GNUPGHOME"
export GNUPGHOME="$WORK/gnupg"
mkdir -p "$GNUPGHOME"
chmod 0700 "$GNUPGHOME"
gpg --batch --passphrase '' --quick-generate-key "Kerosene Test Key" ed25519 sign 2y
FPR="$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1 == "fpr" { print $10; exit }')"
[[ -n "$FPR" ]]
gpg --batch --export "$FPR" > "$WORK/throwaway-keyring.gpg"

# 5. Run tools/sign_packages.sh offline signing + repo generation.
echo "== Running tools/sign_packages.sh with throwaway key $FPR"
"$ROOT/tools/sign_packages.sh" "$OUT_DIR" "$FPR" --repo-key "$WORK/throwaway-keyring.gpg"

# 6. Sign SHA256SUMS with a throwaway 3-key kerosene-release keypair.
echo "== Signing SHA256SUMS with throwaway kerosene-release keypair"
RELEASE_BIN="$ROOT/target/release/kerosene-release"
if [[ ! -x "$RELEASE_BIN" ]]; then
  cargo build --release -q --manifest-path "$ROOT/Cargo.toml" -p kerosene-release
fi
"$RELEASE_BIN" keygen "$WORK/release.key" "$WORK/release-public.json" >/dev/null
"$RELEASE_BIN" sign-sums "$OUT_DIR/SHA256SUMS" "$WORK/release.key" >/dev/null
"$RELEASE_BIN" verify-sums "$OUT_DIR/SHA256SUMS" "$OUT_DIR/SHA256SUMS.sig" "$WORK/release-public.json"

# 7. Test dist/packages-site/scripts/stage_release.sh happy path + tamper rejections.
STAGE_SCRIPT="$ROOT/dist/packages-site/scripts/stage_release.sh"
echo "== Testing stage_release.sh happy path"
"$STAGE_SCRIPT" \
  --release-dir "$OUT_DIR" \
  --out-dir "$WORK/site-ok" \
  --verify-sums-bin "$RELEASE_BIN" \
  --verify-keys-json "$WORK/release-public.json"

test -f "$WORK/site-ok/apt/dists/stable/InRelease"
test -f "$WORK/site-ok/apt/dists/stable/Release.gpg"
test -f "$WORK/site-ok/apt/pool/main/k/kerosene/kerosene_1.3.0-1_amd64.deb"
test -f "$WORK/site-ok/rpm/x86_64/repodata/repomd.xml.asc"
test -f "$WORK/site-ok/rpm/aarch64/repodata/repomd.xml.asc"
test -f "$WORK/site-ok/kerosene-archive-keyring.gpg"
test -f "$WORK/site-ok/kerosene-archive-keyring.asc"
test -f "$WORK/site-ok/.nojekyll"
test -f "$WORK/site-ok/index.html"
[[ "$(cat "$WORK/site-ok/version")" == "1.3.0" ]]

echo "== Testing stage_release.sh downgrade guard (refuses older without --allow-older, allows with --allow-older)"
if "$STAGE_SCRIPT" \
    --release-dir "$OUT_DIR" \
    --current-version 1.4.0 \
    --out-dir "$WORK/site-downgrade-refused" \
    --verify-sums-bin "$RELEASE_BIN" \
    --verify-keys-json "$WORK/release-public.json" 2>/dev/null; then
  echo "FAIL: stage_release.sh allowed downgrade from 1.4.0 to 1.3.0 without --allow-older" >&2
  exit 1
fi
test ! -e "$WORK/site-downgrade-refused"

"$STAGE_SCRIPT" \
  --release-dir "$OUT_DIR" \
  --current-version 1.4.0 \
  --allow-older \
  --out-dir "$WORK/site-downgrade-allowed" \
  --verify-sums-bin "$RELEASE_BIN" \
  --verify-keys-json "$WORK/release-public.json"
[[ "$(cat "$WORK/site-downgrade-allowed/version")" == "1.3.0" ]]

"$STAGE_SCRIPT" \
  --release-dir "$OUT_DIR" \
  --current-version 1.2.0 \
  --out-dir "$WORK/site-upgrade-ok" \
  --verify-sums-bin "$RELEASE_BIN" \
  --verify-keys-json "$WORK/release-public.json"
[[ "$(cat "$WORK/site-upgrade-ok/version")" == "1.3.0" ]]

echo "== Testing stage_release.sh check_tar_safe with spaces in entry names"
SPACE_BAD="$WORK/space-bad"
cp -a "$OUT_DIR" "$SPACE_BAD"
mkdir -p "$WORK/unpack-space-bad"
tar -C "$WORK/unpack-space-bad" -xzf "$SPACE_BAD/kerosene-apt-repo.tar.gz"
# A path like "bad apt/evil" would have tricked `awk '{print $NF}'` into seeing "apt/evil".
mkdir -p "$WORK/unpack-space-bad/bad apt"
printf 'nope\n' > "$WORK/unpack-space-bad/bad apt/evil"
tar --owner=0 --group=0 --numeric-owner -C "$WORK/unpack-space-bad" \
  -czf "$SPACE_BAD/kerosene-apt-repo.tar.gz" apt "bad apt"
(cd "$SPACE_BAD" && sha256sum kerosene-*.tar.gz kerosene_*.deb kerosene-*.rpm kerosene-archive-keyring.* > SHA256SUMS)
"$RELEASE_BIN" sign-sums "$SPACE_BAD/SHA256SUMS" "$WORK/release.key" >/dev/null
if "$STAGE_SCRIPT" --release-dir "$SPACE_BAD" --out-dir "$WORK/site-space-bad" \
    --verify-sums-bin "$RELEASE_BIN" --verify-keys-json "$WORK/release-public.json" 2>/dev/null; then
  echo "FAIL: stage_release.sh accepted archive entry with space outside apt/ prefix" >&2
  exit 1
fi
test ! -e "$WORK/site-space-bad"

SPACE_OK="$WORK/space-ok"
cp -a "$OUT_DIR" "$SPACE_OK"
mkdir -p "$WORK/unpack-space-ok"
tar -C "$WORK/unpack-space-ok" -xzf "$SPACE_OK/kerosene-apt-repo.tar.gz"
printf 'ok\n' > "$WORK/unpack-space-ok/apt/note with space.txt"
tar --owner=0 --group=0 --numeric-owner -C "$WORK/unpack-space-ok" \
  -czf "$SPACE_OK/kerosene-apt-repo.tar.gz" apt
(cd "$SPACE_OK" && sha256sum kerosene-*.tar.gz kerosene_*.deb kerosene-*.rpm kerosene-archive-keyring.* > SHA256SUMS)
"$RELEASE_BIN" sign-sums "$SPACE_OK/SHA256SUMS" "$WORK/release.key" >/dev/null
"$STAGE_SCRIPT" --release-dir "$SPACE_OK" --out-dir "$WORK/site-space-ok" \
  --verify-sums-bin "$RELEASE_BIN" --verify-keys-json "$WORK/release-public.json"
test -f "$WORK/site-space-ok/apt/note with space.txt"

echo "== Testing stage_release.sh refuses untrusted version inputs"
for bad_ver in "../evil" "1.3.0;id" "v1.3.0/../../etc" "" "not-a-version"; do
  if "$STAGE_SCRIPT" --version "$bad_ver" --out-dir "$WORK/site-bad-ver" 2>/dev/null; then
    echo "FAIL: stage_release.sh accepted untrusted version '$bad_ver'" >&2
    exit 1
  fi
  test ! -e "$WORK/site-bad-ver"
done

echo "== Testing stage_release.sh refuses tampered SHA256SUMS.sig"
TAMPER_SIG="$WORK/tamper-sig"
cp -a "$OUT_DIR" "$TAMPER_SIG"
python3 -I - "$TAMPER_SIG/SHA256SUMS.sig" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
s = d["ml_dsa_65"]
d["ml_dsa_65"] = ("A" if s[0] != "A" else "B") + s[1:]
json.dump(d, open(p, "w"))
PY
if "$STAGE_SCRIPT" --release-dir "$TAMPER_SIG" --out-dir "$WORK/site-bad-sig" \
    --verify-sums-bin "$RELEASE_BIN" --verify-keys-json "$WORK/release-public.json" 2>/dev/null; then
  echo "FAIL: stage_release.sh accepted tampered SHA256SUMS.sig" >&2
  exit 1
fi
test ! -e "$WORK/site-bad-sig"

echo "== Testing stage_release.sh refuses tampered apt tarball (checksum mismatch)"
TAMPER_TAR="$WORK/tamper-tar"
cp -a "$OUT_DIR" "$TAMPER_TAR"
printf 'x' >> "$TAMPER_TAR/kerosene-apt-repo.tar.gz"
if "$STAGE_SCRIPT" --release-dir "$TAMPER_TAR" --out-dir "$WORK/site-bad-tar" \
    --verify-sums-bin "$RELEASE_BIN" --verify-keys-json "$WORK/release-public.json" 2>/dev/null; then
  echo "FAIL: stage_release.sh accepted tampered kerosene-apt-repo.tar.gz" >&2
  exit 1
fi
test ! -e "$WORK/site-bad-tar"

echo "== Testing stage_release.sh refuses forged Release inside re-signed sums (OpenPGP check)"
TAMPER_GPG="$WORK/tamper-gpg"
cp -a "$OUT_DIR" "$TAMPER_GPG"
mkdir -p "$WORK/unpack-gpg"
tar -C "$WORK/unpack-gpg" -xzf "$TAMPER_GPG/kerosene-apt-repo.tar.gz"
printf '\n# tampered\n' >> "$WORK/unpack-gpg/apt/dists/stable/Release"
tar --owner=0 --group=0 --numeric-owner -C "$WORK/unpack-gpg" -czf "$TAMPER_GPG/kerosene-apt-repo.tar.gz" apt
(cd "$TAMPER_GPG" && sha256sum kerosene-*.tar.gz kerosene_*.deb kerosene-*.rpm kerosene-archive-keyring.* > SHA256SUMS)
"$RELEASE_BIN" sign-sums "$TAMPER_GPG/SHA256SUMS" "$WORK/release.key" >/dev/null
if "$STAGE_SCRIPT" --release-dir "$TAMPER_GPG" --out-dir "$WORK/site-bad-gpg" \
    --verify-sums-bin "$RELEASE_BIN" --verify-keys-json "$WORK/release-public.json" 2>/dev/null; then
  echo "FAIL: stage_release.sh accepted apt repo with invalid OpenPGP signature" >&2
  exit 1
fi
test ! -e "$WORK/site-bad-gpg"

echo "packages_test: PASS"
