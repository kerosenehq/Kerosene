#!/usr/bin/env bash
# Verifies a signed Kerosene release and stages its static apt and dnf
# repositories into an output directory for GitHub Pages.
#
# Never rebuilds or re-signs any package or metadata. Refuses to stage
# anything unless:
#   1. The version string matches strict semver (when downloading).
#   2. SHA256SUMS.sig verifies against ALL THREE pinned release keys
#      (Ed25519, ML-DSA-65, and ML-DSA-87).
#   3. Every published file is listed in SHA256SUMS and matches its SHA-256.
#   4. The unpacked apt/dnf tarballs contain no traversal, absolute paths,
#      symlinks, or unexpected roots.
#   5. Every apt InRelease/Release.gpg, dnf repomd.xml.asc, and .rpm signature
#      verifies against the release's verified kerosene-archive-keyring.gpg.
#
# Usage:
#   stage_release.sh --version VER --out-dir DIR [--keys-dir DIR] [--base-url URL]
#   stage_release.sh --release-dir DIR --out-dir DIR [--keys-dir DIR]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
VERSION=""
RELEASE_DIR=""
OUT_DIR=""
KEYS_DIR="$(cd "$SCRIPT_DIR/../keys" && pwd)"
BASE_URL=""
VERIFY_SUMS_BIN=""
VERIFY_KEYS_JSON=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      [[ $# -ge 2 ]] || { echo "error: --version requires a value" >&2; exit 2; }
      VERSION="$2"; shift 2 ;;
    --release-dir)
      [[ $# -ge 2 ]] || { echo "error: --release-dir requires a directory" >&2; exit 2; }
      RELEASE_DIR="$2"; shift 2 ;;
    --out-dir)
      [[ $# -ge 2 ]] || { echo "error: --out-dir requires a directory" >&2; exit 2; }
      OUT_DIR="$2"; shift 2 ;;
    --keys-dir)
      [[ $# -ge 2 ]] || { echo "error: --keys-dir requires a directory" >&2; exit 2; }
      KEYS_DIR="$2"; shift 2 ;;
    --base-url)
      [[ $# -ge 2 ]] || { echo "error: --base-url requires a URL" >&2; exit 2; }
      BASE_URL="$2"; shift 2 ;;
    --verify-sums-bin)
      [[ $# -ge 2 ]] || { echo "error: --verify-sums-bin requires a binary path" >&2; exit 2; }
      VERIFY_SUMS_BIN="$2"; shift 2 ;;
    --verify-keys-json)
      [[ $# -ge 2 ]] || { echo "error: --verify-keys-json requires a file path" >&2; exit 2; }
      VERIFY_KEYS_JSON="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *)
      echo "error: unknown option: $1" >&2
      exit 2 ;;
  esac
done

[[ -n "$OUT_DIR" ]] || { echo "error: --out-dir is required" >&2; exit 2; }
if [[ -n "$VERSION" && -n "$RELEASE_DIR" ]]; then
  echo "error: pass either --version or --release-dir, not both" >&2
  exit 2
fi
if [[ -z "$VERSION" && -z "$RELEASE_DIR" ]]; then
  echo "error: one of --version or --release-dir is required" >&2
  exit 2
fi

if [[ -n "$VERSION" ]]; then
  VERSION="${VERSION#v}"
  if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
    echo "error: refusing untrusted version string: $VERSION" >&2
    exit 1
  fi
fi

for tool in sha256sum tar gpgv rpm base64 sed; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "error: required tool not found: $tool" >&2
    exit 1
  }
done

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

ASSETS=(
  SHA256SUMS
  SHA256SUMS.sig
  kerosene-apt-repo.tar.gz
  kerosene-rpm-repo.tar.gz
  kerosene-archive-keyring.gpg
  kerosene-archive-keyring.asc
)

FETCH_DIR="$WORK/release"
mkdir -p "$FETCH_DIR"

if [[ -n "$VERSION" ]]; then
  command -v curl >/dev/null 2>&1 || { echo "error: curl not found" >&2; exit 1; }
  if [[ -z "$BASE_URL" ]]; then
    BASE_URL="https://github.com/kerosenehq/Kerosene/releases/download/v${VERSION}"
  fi
  echo "== Downloading release v${VERSION} assets from ${BASE_URL}"
  for asset in "${ASSETS[@]}"; do
    curl -fsSL -o "$FETCH_DIR/$asset" "${BASE_URL}/${asset}"
  done
else
  [[ -d "$RELEASE_DIR" ]] || { echo "error: release directory not found: $RELEASE_DIR" >&2; exit 1; }
  for asset in "${ASSETS[@]}"; do
    [[ -f "$RELEASE_DIR/$asset" ]] || { echo "error: missing required release asset: $asset" >&2; exit 1; }
    cp "$RELEASE_DIR/$asset" "$FETCH_DIR/$asset"
  done
fi

# 1. Verify SHA256SUMS.sig against ALL THREE release keys (Ed25519 + ML-DSA-65 + ML-DSA-87).
echo "== Verifying SHA256SUMS.sig (Ed25519 + ML-DSA-65 + ML-DSA-87)"
if [[ -n "$VERIFY_SUMS_BIN" ]]; then
  [[ -x "$VERIFY_SUMS_BIN" ]] || { echo "error: --verify-sums-bin not executable: $VERIFY_SUMS_BIN" >&2; exit 1; }
  [[ -f "$VERIFY_KEYS_JSON" ]] || { echo "error: --verify-keys-json required with --verify-sums-bin" >&2; exit 1; }
  "$VERIFY_SUMS_BIN" verify-sums "$FETCH_DIR/SHA256SUMS" "$FETCH_DIR/SHA256SUMS.sig" "$VERIFY_KEYS_JSON"
else
  command -v openssl >/dev/null 2>&1 || { echo "error: openssl not found" >&2; exit 1; }
  for k in ed25519.pem ml-dsa-65.pem ml-dsa-87.pem; do
    [[ -f "$KEYS_DIR/$k" ]] || { echo "error: pinned key missing: $KEYS_DIR/$k" >&2; exit 1; }
  done
  { printf 'kerosene release checksums v1\0'; cat "$FETCH_DIR/SHA256SUMS"; } > "$WORK/SHA256SUMS.msg"
  for pair in "ed25519:ed25519.pem" "ml_dsa_65:ml-dsa-65.pem" "ml_dsa_87:ml-dsa-87.pem"; do
    field="${pair%%:*}"
    pem="${pair#*:}"
    sig_file="$WORK/${field}.sig"
    sed -n "s/.*\"${field}\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$FETCH_DIR/SHA256SUMS.sig" \
      | base64 -d > "$sig_file"
    if [[ ! -s "$sig_file" ]]; then
      echo "error: missing ${field} signature in SHA256SUMS.sig" >&2
      exit 1
    fi
    openssl pkeyutl -verify -pubin -inkey "$KEYS_DIR/$pem" -rawin \
      -in "$WORK/SHA256SUMS.msg" -sigfile "$sig_file"
  done
fi

# 2. Verify every asset we will publish is listed in SHA256SUMS and matches its digest.
echo "== Verifying SHA256SUMS for every published asset"
PUBLISH_ASSETS=(
  kerosene-apt-repo.tar.gz
  kerosene-rpm-repo.tar.gz
  kerosene-archive-keyring.gpg
  kerosene-archive-keyring.asc
)
for asset in "${PUBLISH_ASSETS[@]}"; do
  if ! grep -Eq "^[0-9a-f]{64}  ${asset}\$" "$FETCH_DIR/SHA256SUMS"; then
    echo "error: ${asset} is missing from SHA256SUMS" >&2
    exit 1
  fi
done
(
  cd "$FETCH_DIR"
  for asset in "${PUBLISH_ASSETS[@]}"; do
    grep -E "^[0-9a-f]{64}  ${asset}\$" SHA256SUMS | sha256sum -c --strict -
  done
)

# 3. Validate tar contents before extracting (no symlinks, hardlinks, absolute paths, or traversal).
check_tar_safe() {
  local archive="$1"
  local prefix="$2"
  local listing
  listing="$(tar -tzvf "$archive")"
  [[ -n "$listing" ]] || { echo "error: empty archive $archive" >&2; return 1; }
  while IFS= read -r line; do
    local mode="${line%% *}"
    local type_ch="${mode:0:1}"
    if [[ "$type_ch" != "-" && "$type_ch" != "d" ]]; then
      echo "error: refusing non-regular/non-dir entry in $archive: $line" >&2
      return 1
    fi
    local path
    path="$(printf '%s\n' "$line" | awk '{print $NF}')"
    case "$path" in
      /*|*".."*|*"/./"*|"./"*)
        echo "error: refusing unsafe path in $archive: $path" >&2
        return 1 ;;
      "${prefix}"|"${prefix}/"*)
        ;;
      *)
        echo "error: refusing unexpected root path in $archive (expected ${prefix}/): $path" >&2
        return 1 ;;
    esac
  done <<< "$listing"
}

echo "== Checking and extracting apt/dnf repository archives"
check_tar_safe "$FETCH_DIR/kerosene-apt-repo.tar.gz" "apt"
check_tar_safe "$FETCH_DIR/kerosene-rpm-repo.tar.gz" "rpm"

STAGE="$WORK/site"
mkdir -p "$STAGE"
tar --no-same-owner --no-same-permissions -C "$STAGE" -xzf "$FETCH_DIR/kerosene-apt-repo.tar.gz"
tar --no-same-owner --no-same-permissions -C "$STAGE" -xzf "$FETCH_DIR/kerosene-rpm-repo.tar.gz"
install -m 0644 "$FETCH_DIR/kerosene-archive-keyring.gpg" "$STAGE/kerosene-archive-keyring.gpg"
install -m 0644 "$FETCH_DIR/kerosene-archive-keyring.asc" "$STAGE/kerosene-archive-keyring.asc"

# 4. Verify OpenPGP signatures of the unpacked apt and dnf trees against the verified keyring.
echo "== Verifying OpenPGP signatures on apt and dnf metadata and .rpms"
gpgv --keyring "$STAGE/kerosene-archive-keyring.gpg" \
  "$STAGE/apt/dists/stable/Release.gpg" \
  "$STAGE/apt/dists/stable/Release"
gpgv --keyring "$STAGE/kerosene-archive-keyring.gpg" \
  "$STAGE/apt/dists/stable/InRelease"

RPM_DB="$WORK/rpmdb"
mkdir -p "$RPM_DB"
rpm --dbpath "$RPM_DB" --import "$STAGE/kerosene-archive-keyring.asc"

for arch in x86_64 aarch64; do
  gpgv --keyring "$STAGE/kerosene-archive-keyring.gpg" \
    "$STAGE/rpm/${arch}/repodata/repomd.xml.asc" \
    "$STAGE/rpm/${arch}/repodata/repomd.xml"
  shopt -s nullglob
  rpms=("$STAGE/rpm/${arch}"/*.rpm)
  shopt -u nullglob
  [[ "${#rpms[@]}" -gt 0 ]] || { echo "error: no .rpm files in rpm/${arch}" >&2; exit 1; }
  for r in "${rpms[@]}"; do
    out="$(rpm --dbpath "$RPM_DB" --checksig "$r")"
    if ! grep -q 'digests signatures OK' <<< "$out"; then
      echo "error: RPM OpenPGP verification failed for $r: $out" >&2
      exit 1
    fi
  done
done

# 5. Add minimal static landing page and .nojekyll, then commit into OUT_DIR.
touch "$STAGE/.nojekyll"
cat > "$STAGE/index.html" <<'EOF'
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Kerosene Packages</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 48rem; margin: 2rem auto; padding: 0 1rem; line-height: 1.5; }
    pre { background: #f4f4f6; padding: 0.75rem 1rem; overflow-x: auto; border-radius: 6px; }
  </style>
</head>
<body>
  <h1>Kerosene apt and dnf repositories</h1>
  <p>Signed Linux packages for <a href="https://github.com/kerosenehq/kerosene">Kerosene</a>.</p>
  <h2>Debian / Ubuntu (apt)</h2>
  <pre>curl -fsSL https://kerosenehq.github.io/packages/kerosene-archive-keyring.gpg | sudo tee /usr/share/keyrings/kerosene-archive-keyring.gpg &gt;/dev/null
echo "deb [signed-by=/usr/share/keyrings/kerosene-archive-keyring.gpg] https://kerosenehq.github.io/packages/apt stable main" | sudo tee /etc/apt/sources.list.d/kerosene.list
sudo apt update &amp;&amp; sudo apt install kerosene
sudo kerosene setup</pre>
  <h2>Fedora / RHEL / Rocky (dnf)</h2>
  <pre>sudo tee /etc/yum.repos.d/kerosene.repo &lt;&lt;'REPO'
[kerosene]
name=Kerosene
baseurl=https://kerosenehq.github.io/packages/rpm/$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://kerosenehq.github.io/packages/kerosene-archive-keyring.asc
REPO
sudo dnf install kerosene
sudo kerosene setup</pre>
  <p>Verify the repository key fingerprint against <a href="https://github.com/kerosenehq/kerosene/blob/main/docs/release-keys/README.md">docs/release-keys/README.md</a> before trusting it.</p>
</body>
</html>
EOF

rm -rf "$OUT_DIR"
mkdir -p "$(dirname "$OUT_DIR")"
mv "$STAGE" "$OUT_DIR"
echo "== Staged verified apt and dnf repositories into $OUT_DIR"
