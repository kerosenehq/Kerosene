#!/usr/bin/env bash
# Builds portable Kerosene Linux release tarballs, .deb and .rpm packages
# (x86_64 + arm64, built on Ubuntu 22.04 for glibc 2.34+ / OpenSSL 3), browser
# extension zips, optional signed Android APK packaging, and SHA256SUMS.
#
# Security model:
#   This script NEVER touches a private release or repository signing key.
#   This script refuses to run unless web/dist/kerosene-manifest.json exists
#   and cryptographically verifies against extension/release-public.json, and
#   unless the OpenPGP repository public keyring exists (docs/release-keys/
#   kerosene-archive-keyring.gpg by default, or --repo-key FILE for tests).
#   It refuses to finish until SHA256SUMS.sig exists and verifies against it.
#
# Usage:
#   tools/build_release.sh [--out DIR] [--timeout SECS] [--verify-keys PUBLIC.json]
#                          [--repo-key KEYRING.gpg] [--android-apk FILE]
#                          [--firefox-xpi FILE] [--verify-only DIR]
#
# The builds run in containers (podman or docker; KEROSENE_CONTAINER_RT
# overrides the choice).
#
# Options:
#   --out DIR           Output directory (default: target/release-dist/v<version>).
#   --timeout SECS      Hard timeout for the two-arch build + test (default: 2400).
#   --verify-keys FILE  Public keys JSON to verify web/dist and SHA256SUMS.sig against
#                       (default: extension/release-public.json).
#   --repo-key FILE     Public OpenPGP keyring file to ship with the release
#                       (default: docs/release-keys/kerosene-archive-keyring.gpg).
#   --android-apk FILE  Signed release APK to copy as kerosene-v<version>-android.apk and include in SHA256SUMS.
#   --firefox-xpi FILE  Mozilla-signed Kerosene Verify .xpi (from AMO) to ship as kerosene-verify-firefox.xpi
#                       in place of the unsigned Firefox zip. It must be signed, carry the version and
#                       add-on ID of extension/manifest.json, and pin the same public keys as --verify-keys.
#   --skip-extensions   Skip building Kerosene Verify browser extension zips.
#   --verify-only DIR   Verify DIR/SHA256SUMS.sig (Ed25519 + ML-DSA-65 + ML-DSA-87) against --verify-keys
#                       and every file listed in DIR/SHA256SUMS, without rebuilding.
#   -h, --help          Show this help.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

OUT_DIR=""
VERIFY_ONLY_DIR=""
TIMEOUT_SECS="${KEROSENE_BUILD_TIMEOUT:-2400}"
VERIFY_KEYS="extension/release-public.json"
REPO_KEY="docs/release-keys/kerosene-archive-keyring.gpg"
ANDROID_APK=""
FIREFOX_XPI=""
SKIP_EXTENSIONS=0
IMAGE_TAG="kerosene-release-builder:ubuntu22.04"
RUNTIME_IMAGE="ubuntu:22.04"

usage() {
  sed -n '2,43p' "$0" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)
      [[ $# -ge 2 ]] || { echo "error: --out requires a directory" >&2; exit 2; }
      OUT_DIR="$2"; shift 2 ;;
    --timeout)
      [[ $# -ge 2 ]] || { echo "error: --timeout requires seconds" >&2; exit 2; }
      TIMEOUT_SECS="$2"; shift 2 ;;
    --verify-keys)
      [[ $# -ge 2 ]] || { echo "error: --verify-keys requires a path" >&2; exit 2; }
      VERIFY_KEYS="$2"; shift 2 ;;
    --repo-key)
      [[ $# -ge 2 ]] || { echo "error: --repo-key requires a path" >&2; exit 2; }
      REPO_KEY="$2"; shift 2 ;;
    --android-apk)
      [[ $# -ge 2 ]] || { echo "error: --android-apk requires a file path" >&2; exit 2; }
      ANDROID_APK="$2"; shift 2 ;;
    --firefox-xpi)
      [[ $# -ge 2 ]] || { echo "error: --firefox-xpi requires a file path" >&2; exit 2; }
      FIREFOX_XPI="$2"; shift 2 ;;
    --skip-extensions) SKIP_EXTENSIONS=1; shift ;;
    --verify-only)
      [[ $# -ge 2 ]] || { echo "error: --verify-only requires a directory" >&2; exit 2; }
      VERIFY_ONLY_DIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2 ;;
  esac
done

[[ "$TIMEOUT_SECS" =~ ^[0-9]+$ && "$TIMEOUT_SECS" -gt 0 ]] || {
  echo "error: --timeout must be a positive integer (got: $TIMEOUT_SECS)" >&2
  exit 2
}

verify_release_dir() {
  local dir="$1"
  [[ -d "$dir" ]] || { echo "error: release directory not found: $dir" >&2; return 1; }
  [[ -f "$dir/SHA256SUMS" ]] || { echo "error: $dir/SHA256SUMS not found" >&2; return 1; }
  [[ -f "$VERIFY_KEYS" ]] || { echo "error: verify keys not found: $VERIFY_KEYS" >&2; return 1; }
  if [[ ! -f "$dir/SHA256SUMS.sig" ]]; then
    echo "error: $dir/SHA256SUMS.sig not found; refusing to finish an unsigned release." >&2
    return 1
  fi
  echo "== Verifying $dir/SHA256SUMS.sig against $VERIFY_KEYS"
  cargo build --release -q -p kerosene-release
  ./target/release/kerosene-release verify-sums "$dir/SHA256SUMS" "$dir/SHA256SUMS.sig" "$VERIFY_KEYS"
  echo "== Checking every file in $dir/SHA256SUMS"
  (cd "$dir" && sha256sum -c --strict SHA256SUMS)
}

if [[ -n "$VERIFY_ONLY_DIR" ]]; then
  verify_release_dir "$VERIFY_ONLY_DIR"
  echo "== Release directory $VERIFY_ONLY_DIR is signed and verified."
  exit 0
fi

# 1. Hard gate: web/dist MUST already be built and validly signed offline.
MANIFEST="web/dist/kerosene-manifest.json"
if [[ ! -f "$MANIFEST" ]]; then
  echo "error: $MANIFEST not found." >&2
  exit 1
fi
[[ -f "$VERIFY_KEYS" ]] || { echo "error: verify keys not found: $VERIFY_KEYS" >&2; exit 1; }
if [[ ! -f "$REPO_KEY" ]]; then
  echo "error: OpenPGP repository public keyring not found: $REPO_KEY" >&2
  echo "Pass --repo-key FILE to use a different public keyring (for example, a throwaway key in a test build)." >&2
  exit 1
fi

if [[ -n "$ANDROID_APK" ]]; then
  [[ -f "$ANDROID_APK" ]] || { echo "error: Android APK not found: $ANDROID_APK" >&2; exit 1; }
  if [[ "$ANDROID_APK" == *-unsigned.apk ]]; then
    echo "error: refusing to package unsigned Android APK: $ANDROID_APK" >&2
    exit 1
  fi
  APKSIGNER="$(command -v apksigner 2>/dev/null || true)"
  if [[ -z "$APKSIGNER" ]]; then
    SDK_SIGNER="${ANDROID_HOME:-$HOME/Android/Sdk}/build-tools/35.0.0/apksigner"
    [[ -x "$SDK_SIGNER" ]] && APKSIGNER="$SDK_SIGNER"
  fi
  if [[ -n "$APKSIGNER" ]]; then
    echo "== Verifying Android APK signature ($ANDROID_APK)"
    "$APKSIGNER" verify --print-certs "$ANDROID_APK" | head -n 4
  else
    echo "warning: apksigner not found; skipping APK signature verification" >&2
  fi
fi

echo "== Verifying offline-signed web/dist against $VERIFY_KEYS"
cargo build --release -q -p kerosene-release
./target/release/kerosene-release verify web/dist "$VERIFY_KEYS"

VERSION="$(python3 -I - "$MANIFEST" <<'PY'
import base64, json, sys
env = json.load(open(sys.argv[1]))
body = json.loads(base64.b64decode(env["body"]))
v = body.get("version", "").strip()
assert v, "manifest version is empty"
print(v)
PY
)"
TAG="v${VERSION}"
if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="target/release-dist/${TAG}"
fi
OUT_DIR="$(realpath -m "$OUT_DIR")"

echo "== Verified signed web/dist for release ${TAG}"

# Check the signed add-on before the long build, so a wrong file fails fast.
if [[ -n "$FIREFOX_XPI" ]]; then
  [[ -f "$FIREFOX_XPI" ]] || { echo "error: Firefox add-on not found: $FIREFOX_XPI" >&2; exit 1; }
  echo "== Checking signed Firefox add-on ($FIREFOX_XPI)"
  python3 -I - "$FIREFOX_XPI" extension/manifest.json "$VERIFY_KEYS" <<'PY'
import json, sys, zipfile
xpi, src_manifest, keys = sys.argv[1:]
z = zipfile.ZipFile(xpi)
names = set(z.namelist())
missing = {"META-INF/cose.sig", "META-INF/mozilla.rsa"} - names
if missing:
    sys.exit(f"error: {xpi} is not Mozilla-signed (missing {', '.join(sorted(missing))})")
m = json.loads(z.read("manifest.json"))
src = json.load(open(src_manifest))
version = src["version"]
want_id = src["browser_specific_settings"]["gecko"]["id"]
got_id = m.get("browser_specific_settings", {}).get("gecko", {}).get("id")
if m.get("version") != version:
    sys.exit(f"error: add-on version {m.get('version')} is not extension/manifest.json's {version}")
if got_id != want_id:
    sys.exit(f"error: add-on ID {got_id} is not extension/manifest.json's {want_id}")
if z.read("keys.json") != open(keys, "rb").read():
    sys.exit(f"error: the add-on's keys.json differs from {keys}")
print(f"ok: signed, version {version}, ID {got_id}, keys match")
PY
fi

if [[ -n "${KEROSENE_CONTAINER_RT:-}" ]]; then
  RT="$KEROSENE_CONTAINER_RT"
elif command -v podman >/dev/null 2>&1; then
  RT="podman"
elif command -v docker >/dev/null 2>&1; then
  RT="docker"
else
  echo "error: neither podman nor docker found on PATH" >&2
  exit 1
fi
echo "== Container runtime: $RT"

# One deadline covers the build and the runtime checks. Killing the docker
# client does not stop its container, so each run is named and removed when
# time runs out.
DEADLINE=$((SECONDS + TIMEOUT_SECS))
run_limited() {
  local name="kerosene-release-$$-$1"
  shift
  local left=$((DEADLINE - SECONDS))
  if [[ "$left" -le 0 ]]; then
    echo "error: --timeout of ${TIMEOUT_SECS}s exceeded" >&2
    return 124
  fi
  local status=0
  timeout "$left" "$RT" run --name "$name" "$@" || status=$?
  if [[ "$status" -ne 0 ]]; then
    "$RT" rm -f "$name" >/dev/null 2>&1 || true
    [[ "$status" -eq 124 ]] && echo "error: --timeout of ${TIMEOUT_SECS}s exceeded" >&2
  fi
  return "$status"
}

RW_OPT=""
RO_OPT=":ro"
if [[ "$RT" == "podman" ]]; then
  # SELinux relabeling on Fedora hosts when running podman.
  RW_OPT=":Z"
  RO_OPT=":ro,Z"
fi

echo "== Building/updating Ubuntu 22.04 builder image ($IMAGE_TAG)"
"$RT" build -f tools/release-builder.Containerfile -t "$IMAGE_TAG" tools

mkdir -p target/release-container/out

JOBS="${CARGO_BUILD_JOBS:-$(nproc)}"
echo "== Compiling x86_64 and aarch64 binaries inside $IMAGE_TAG (jobs=$JOBS)"
run_limited build --rm \
  -v "$ROOT:/src${RO_OPT}" \
  -v "kerosene-release-cargo-registry:/usr/local/cargo/registry" \
  -v "kerosene-release-cargo-git:/usr/local/cargo/git" \
  -v "kerosene-release-target:/build-target" \
  -v "$ROOT/target/release-container/out:/out${RW_OPT}" \
  -w /src \
  -e CARGO_TARGET_DIR=/build-target \
  -e CARGO_INCREMENTAL=0 \
  -e CARGO_BUILD_JOBS="$JOBS" \
  -e RELEASE_VERSION="$VERSION" \
  -e HOST_UID="$(id -u)" \
  -e HOST_GID="$(id -g)" \
  "$IMAGE_TAG" \
  bash -euo pipefail -c '
    echo "-- Building x86_64-unknown-linux-gnu"
    cargo build --locked --release -p kerosene
    file /build-target/release/kerosene
    MAX_X86=$(objdump -T /build-target/release/kerosene | grep -oE "GLIBC_[0-9.]+" | sort -Vu | tail -n 1 || true)
    echo "x86_64 max GLIBC: $MAX_X86"
    ldd /build-target/release/kerosene

    echo "-- Cross-compiling aarch64-unknown-linux-gnu"
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
    export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
    export CXX_aarch64_unknown_linux_gnu=aarch64-linux-gnu-g++
    export AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar
    export PKG_CONFIG_ALLOW_CROSS=1
    export PKG_CONFIG_PATH=/usr/lib/aarch64-linux-gnu/pkgconfig
    export OPENSSL_LIB_DIR=/usr/lib/aarch64-linux-gnu
    export OPENSSL_INCLUDE_DIR=/usr/include
    cargo build --locked --release --target aarch64-unknown-linux-gnu -p kerosene
    file /build-target/aarch64-unknown-linux-gnu/release/kerosene
    MAX_ARM=$(aarch64-linux-gnu-objdump -T /build-target/aarch64-unknown-linux-gnu/release/kerosene | grep -oE "GLIBC_[0-9.]+" | sort -Vu | tail -n 1 || true)
    echo "arm64 max GLIBC: $MAX_ARM"

    install -m 0755 /build-target/release/kerosene /out/kerosene-x86_64
    install -m 0755 /build-target/aarch64-unknown-linux-gnu/release/kerosene /out/kerosene-arm64
    rm -rf /out/packages
    mkdir -p /out/packages
    /src/packaging/build_packages.sh --version "$RELEASE_VERSION" --arch amd64 --binary /out/kerosene-x86_64 --out-dir /out/packages
    /src/packaging/build_packages.sh --version "$RELEASE_VERSION" --arch arm64 --binary /out/kerosene-arm64 --out-dir /out/packages
    chown -R "$HOST_UID:$HOST_GID" /out/kerosene-x86_64 /out/kerosene-arm64 /out/packages
  '

X86_BIN="target/release-container/out/kerosene-x86_64"
ARM_BIN="target/release-container/out/kerosene-arm64"
[[ -x "$X86_BIN" && -x "$ARM_BIN" ]] || { echo "error: compiled binaries missing" >&2; exit 1; }

# Runtime verification helper:
#   - On both architectures (in stock ubuntu:22.04, including arm64 under qemu-user):
#     runs --version, init (Argon2id + SQLCipher/libcrypto.so.3 + TLS), tls show,
#     device init (hybrid X25519+ML-KEM-768 / Ed25519+ML-DSA-65), and verify.
#   - When the binary matches the host kernel architecture, also runs the full
#     18-check __sandbox-probe (Landlock + seccomp). qemu-user returns ENOSYS for
#     Landlock and cannot install cross-arch seccomp-BPF filters on an x86_64 kernel.
verify_runtime() {
  local arch="$1"
  local bin_rel="$2"
  local rt_arch="amd64"
  local arch_flags=()
  local host_arch
  host_arch="$(uname -m)"
  local is_native=0
  if [[ "$arch" == "arm64" ]]; then
    rt_arch="arm64"
  fi
  if [[ ( "$arch" == "x86_64" && "$host_arch" == "x86_64" ) || ( "$arch" == "arm64" && "$host_arch" == "aarch64" ) ]]; then
    is_native=1
  fi
  if [[ "$RT" == "podman" ]]; then
    arch_flags=(--arch "$rt_arch")
  else
    arch_flags=(--platform "linux/$rt_arch")
  fi

  local rt_tag="kerosene-runtime-ubuntu22.04:${rt_arch}"
  if ! "$RT" image inspect "$rt_tag" >/dev/null 2>&1; then
    "$RT" pull "${arch_flags[@]}" "$RUNTIME_IMAGE"
    "$RT" tag "$RUNTIME_IMAGE" "$rt_tag"
  fi

  echo "== Runtime verification: $arch (in $rt_tag, native=$is_native)"
  local run_out
  run_out="$(run_limited "verify-$arch" --rm "${arch_flags[@]}" \
    --security-opt seccomp=unconfined \
    -e IS_NATIVE="$is_native" \
    -v "$ROOT/$bin_rel:/usr/local/bin/kerosene${RO_OPT}" \
    "$rt_tag" \
    bash -euo pipefail -c '
      /usr/local/bin/kerosene --version
      mkdir -p /tmp/probe-data /tmp/probe-state
      PASS="correct-horse-battery-staple-kerosene-smoke-test"
      /usr/local/bin/kerosene --allow-unlocked-memory --data /tmp/probe-data --state-dir /tmp/probe-state \
        --password-fd 3 init 3<<< "$PASS" >/dev/null
      /usr/local/bin/kerosene --allow-unlocked-memory --data /tmp/probe-data --state-dir /tmp/probe-state \
        --password-fd 3 verify 3<<< "$PASS" >/dev/null
      /usr/local/bin/kerosene --data /tmp/probe-data tls show >/dev/null
      /usr/local/bin/kerosene --allow-unlocked-memory --data /tmp/probe-data --state-dir /tmp/probe-state \
        --password-fd 3 device init /tmp/dev.key --pub /tmp/dev.pub 3<<< "$PASS" >/dev/null
      echo "crypto_and_vault=ok"
      if [[ "$IS_NATIVE" -eq 1 ]]; then
        /usr/local/bin/kerosene --allow-unlocked-memory --data /tmp/probe-data __sandbox-probe 18731
      fi
    ')"
  echo "$run_out"

  python3 -I - "$arch" "$is_native" "$run_out" <<'PY'
import sys
arch, is_native, text = sys.argv[1], int(sys.argv[2]), sys.argv[3]
lines = text.splitlines()
assert lines and lines[0].startswith("kerosene "), f"{arch}: unexpected --version line: {lines[:1]}"
kv = dict(l.split("=", 1) for l in lines[1:] if "=" in l)
assert kv.get("crypto_and_vault") == "ok", f"{arch}: crypto/vault smoke test failed"
if is_native:
    expect = {
        "write_data": "ok",
        "remove_data": "ok",
        "write_drop": "ok",
        "write_tmp": "EACCES",
        "write_home": "EACCES",
        "read_etc": "EACCES",
        "read_home": "EACCES",
        "read_usr": "EACCES",
        "exec_self": "EPERM",
        "exec_other": "EPERM",
        "bind_allowed": "ok",
        "bind_other": "EACCES",
        "connect_tcp": "EACCES",
        "udp": "EPERM",
        "memfd": "EPERM",
        "fork": "EPERM",
        "thread": "ok",
        "ptrace": "EPERM",
    }
    failed = [(k, want, kv.get(k)) for k, want in expect.items() if kv.get(k) != want]
    if failed:
        for k, want, got in failed:
            print(f"FAIL [{arch}] {k}: want={want} got={got}", file=sys.stderr)
        sys.exit(1)
    print(f"OK [{arch}]: --version, crypto/vault smoke, and all {len(expect)} sandbox-probe checks passed")
else:
    print(f"OK [{arch}]: --version and crypto/vault smoke (init/verify/tls/PQ device) passed under qemu-user")
    print(f"NOTE [{arch}]: skipped __sandbox-probe under qemu-user (requires a native {arch} kernel for Landlock/seccomp)")
PY
}

verify_runtime "x86_64" "$X86_BIN"

# Ensure arm64 binfmt_misc handler is registered when running on an x86_64 host.
if [[ "$(uname -m)" != "aarch64" ]]; then
  if ! ls /proc/sys/fs/binfmt_misc/*aarch64* >/dev/null 2>&1; then
    echo "== Registering arm64 qemu-user binfmt_misc via tonistiigi/binfmt"
    "$RT" run --rm --privileged tonistiigi/binfmt --install arm64
  fi
fi

verify_runtime "arm64" "$ARM_BIN"

# Package tarballs + browser extensions + SHA256SUMS.
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

for pair in "x86_64:$X86_BIN" "arm64:$ARM_BIN"; do
  arch="${pair%%:*}"
  bin="${pair#*:}"
  pkg="kerosene-${TAG}-linux-${arch}"
  stage="$(mktemp -d)"
  mkdir -p "$stage/$pkg"
  install -m 0755 "$bin" "$stage/$pkg/kerosene"
  install -m 0644 dist/kerosene.service "$stage/$pkg/kerosene.service"
  install -m 0644 dist/kerosene-listen-check.service "$stage/$pkg/kerosene-listen-check.service"
  install -m 0644 dist/kerosene-listen-check.timer "$stage/$pkg/kerosene-listen-check.timer"
  install -m 0755 dist/install.sh "$stage/$pkg/install.sh"
  install -m 0644 LICENSE "$stage/$pkg/LICENSE"
  chmod 0755 "$stage/$pkg"
  # Don't record the builder's user and group names in the tarball.
  tar --owner=0 --group=0 --numeric-owner -C "$stage" -czf "$OUT_DIR/${pkg}.tar.gz" "$pkg"
  rm -rf "$stage"
done

# Copy unsigned .deb and .rpm packages built inside the Ubuntu 22.04 container,
# plus the pinned public OpenPGP repository keyring.
shopt -s nullglob
PKG_FILES=(target/release-container/out/packages/kerosene_*.deb target/release-container/out/packages/kerosene-*.rpm)
shopt -u nullglob
[[ "${#PKG_FILES[@]}" -eq 4 ]] || {
  echo "error: expected 4 packages (.deb/.rpm for amd64+arm64), found ${#PKG_FILES[@]}" >&2
  exit 1
}
for f in "${PKG_FILES[@]}"; do
  install -m 0644 "$f" "$OUT_DIR/$(basename "$f")"
done
install -m 0644 "$REPO_KEY" "$OUT_DIR/kerosene-archive-keyring.gpg"

if [[ "$SKIP_EXTENSIONS" -eq 0 ]]; then
  echo "== Building Kerosene Verify browser extension zips"
  ext_tmp="$(mktemp -d)"
  tools/build_extension.sh "$VERIFY_KEYS" "$ext_tmp"
  # A Mozilla-signed add-on replaces the unsigned Firefox zip.
  browsers=(chromium firefox)
  [[ -n "$FIREFOX_XPI" ]] && browsers=(chromium)
  python3 -I - "$ext_tmp" "$OUT_DIR" "${browsers[@]}" <<'PY'
import os, sys, zipfile
src_root, dst_root = sys.argv[1], sys.argv[2]
for b in sys.argv[3:]:
    src = os.path.join(src_root, b)
    out = os.path.join(dst_root, f"kerosene-verify-{b}.zip")
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for dirpath, _, filenames in os.walk(src):
            for fn in sorted(filenames):
                full = os.path.join(dirpath, fn)
                zf.write(full, os.path.relpath(full, src))
PY
  rm -rf "$ext_tmp"
fi

if [[ -n "$FIREFOX_XPI" ]]; then
  echo "== Packaging signed Firefox add-on"
  install -m 0644 "$FIREFOX_XPI" "$OUT_DIR/kerosene-verify-firefox.xpi"
fi

if [[ -n "$ANDROID_APK" ]]; then
  echo "== Packaging signed Android APK"
  install -m 0644 "$ANDROID_APK" "$OUT_DIR/kerosene-${TAG}-android.apk"
fi

(
  cd "$OUT_DIR"
  shopt -s nullglob
  files=(
    kerosene-*.tar.gz
    kerosene_*.deb
    kerosene-*.rpm
    kerosene-archive-keyring.gpg
    kerosene-verify-*.zip
    kerosene-verify-*.xpi
    kerosene-*.apk
  )
  mapfile -t uniq_files < <(printf '%s\n' "${files[@]}" | LC_ALL=C sort -u)
  sha256sum "${uniq_files[@]}" > SHA256SUMS
)

echo
echo "== Built release artifacts in $OUT_DIR"
ls -lh "$OUT_DIR"
echo
cat "$OUT_DIR/SHA256SUMS"
echo
verify_release_dir "$OUT_DIR"
