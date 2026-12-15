#!/usr/bin/env bash
# Verifies a signed Kerosene release and stages its static apt and dnf
# repositories into an output directory for GitHub Pages.
#
# Never rebuilds or re-signs any package or metadata. Refuses to stage
# anything unless:
#   1. The version string matches strict semver (when downloading).
#   2. The target version is not older than the currently published version
#      (unless --allow-older is passed explicitly).
#   3. SHA256SUMS.sig verifies against ALL THREE pinned release keys
#      (Ed25519, ML-DSA-65, and ML-DSA-87).
#   4. Every published file is listed in SHA256SUMS and matches its SHA-256.
#   5. The unpacked apt/dnf tarballs contain no traversal, absolute paths,
#      symlinks, or unexpected roots.
#   6. Every apt InRelease/Release.gpg, dnf repomd.xml.asc, and .rpm signature
#      verifies against the release's verified kerosene-archive-keyring.gpg.
#
# Usage:
#   stage_release.sh --version VER --out-dir DIR [--keys-dir DIR] [--base-url URL]
#                    [--current-version VER | --current-version-url URL] [--allow-older]
#   stage_release.sh --release-dir DIR --out-dir DIR [--keys-dir DIR]
#                    [--release-version VER] [--current-version VER | --current-version-url URL]
#                    [--allow-older]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
VERSION=""
RELEASE_DIR=""
RELEASE_VERSION=""
OUT_DIR=""
KEYS_DIR="$(cd "$SCRIPT_DIR/../keys" && pwd)"
BASE_URL=""
CURRENT_VERSION=""
CURRENT_VERSION_URL=""
ALLOW_OLDER=0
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
    --release-version)
      [[ $# -ge 2 ]] || { echo "error: --release-version requires a value" >&2; exit 2; }
      RELEASE_VERSION="$2"; shift 2 ;;
    --out-dir)
      [[ $# -ge 2 ]] || { echo "error: --out-dir requires a directory" >&2; exit 2; }
      OUT_DIR="$2"; shift 2 ;;
    --keys-dir)
      [[ $# -ge 2 ]] || { echo "error: --keys-dir requires a directory" >&2; exit 2; }
      KEYS_DIR="$2"; shift 2 ;;
    --base-url)
      [[ $# -ge 2 ]] || { echo "error: --base-url requires a URL" >&2; exit 2; }
      BASE_URL="$2"; shift 2 ;;
    --current-version)
      [[ $# -ge 2 ]] || { echo "error: --current-version requires a value" >&2; exit 2; }
      CURRENT_VERSION="$2"; shift 2 ;;
    --current-version-url)
      [[ $# -ge 2 ]] || { echo "error: --current-version-url requires a URL" >&2; exit 2; }
      CURRENT_VERSION_URL="$2"; shift 2 ;;
    --allow-older)
      ALLOW_OLDER=1; shift ;;
    --verify-sums-bin)
      [[ $# -ge 2 ]] || { echo "error: --verify-sums-bin requires a binary path" >&2; exit 2; }
      VERIFY_SUMS_BIN="$2"; shift 2 ;;
    --verify-keys-json)
      [[ $# -ge 2 ]] || { echo "error: --verify-keys-json requires a file path" >&2; exit 2; }
      VERIFY_KEYS_JSON="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'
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
if [[ -n "$CURRENT_VERSION" && -n "$CURRENT_VERSION_URL" ]]; then
  echo "error: pass either --current-version or --current-version-url, not both" >&2
  exit 2
fi

valid_semver() {
  [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]
}

# Returns 0 if version $1 is strictly lower than $2 using `sort -V`.
# Pre-release '-' is mapped to '~' so 1.3.0-rc.1 sorts before 1.3.0.
version_is_older() {
  local a="${1//-/\~}"
  local b="${2//-/\~}"
  [[ "$a" != "$b" ]] && [[ "$(printf '%s\n%s\n' "$a" "$b" | sort -V | head -n 1)" == "$a" ]]
}

check_not_downgrade() {
  local target="$1"
  local current="$2"
  [[ -n "$current" ]] || return 0
  if ! valid_semver "$current"; then
    echo "error: invalid currently published version: $current" >&2
    return 1
  fi
  if version_is_older "$target" "$current"; then
    if [[ "$ALLOW_OLDER" -eq 1 ]]; then
      echo "== Allowing downgrade from $current to $target (--allow-older)"
    else
      echo "error: refusing to publish version $target lower than currently published version $current (pass --allow-older to override)" >&2
      return 1
    fi
  fi
}

if [[ -n "$VERSION" ]]; then
  VERSION="${VERSION#v}"
  if ! valid_semver "$VERSION"; then
    echo "error: refusing untrusted version string: $VERSION" >&2
    exit 1
  fi
fi
if [[ -n "$RELEASE_VERSION" ]]; then
  RELEASE_VERSION="${RELEASE_VERSION#v}"
  if ! valid_semver "$RELEASE_VERSION"; then
    echo "error: refusing untrusted --release-version string: $RELEASE_VERSION" >&2
    exit 1
  fi
fi

for tool in sha256sum tar gpgv rpm base64 sed sort; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "error: required tool not found: $tool" >&2
    exit 1
  }
done

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [[ -n "$CURRENT_VERSION_URL" ]]; then
  command -v curl >/dev/null 2>&1 || { echo "error: curl not found" >&2; exit 1; }
  echo "== Checking currently published version at $CURRENT_VERSION_URL"
  VER_BODY="$WORK/current-version"
  HTTP_CODE="$(curl -sSL -o "$VER_BODY" -w '%{http_code}' "$CURRENT_VERSION_URL")"
  if [[ "$HTTP_CODE" == "404" ]]; then
    echo "== No published version yet (HTTP 404); initial publish allowed"
    CURRENT_VERSION=""
  elif [[ "$HTTP_CODE" == "200" ]]; then
    CURRENT_VERSION="$(tr -d '[:space:]' < "$VER_BODY")"
    echo "== Currently published version: ${CURRENT_VERSION:-<empty>}"
  else
    echo "error: failed to fetch current published version from $CURRENT_VERSION_URL (HTTP $HTTP_CODE)" >&2
    exit 1
  fi
fi

# Early downgrade check before downloading release assets when target version is already known.
EARLY_VER="${VERSION:-$RELEASE_VERSION}"
if [[ -n "$EARLY_VER" && -n "$CURRENT_VERSION" ]]; then
  check_not_downgrade "$EARLY_VER" "$CURRENT_VERSION"
fi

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

# 3. Validate tar contents before extracting: names come directly from `tar -tzf`
#    (one exact path per line, safe with spaces), and entry types come from a
#    separate `tar -tzvf` pass.
check_tar_safe() {
  local archive="$1"
  local prefix="$2"
  local names_file="$WORK/tar-names.$$"
  local verbose_file="$WORK/tar-verbose.$$"
  tar -tzf "$archive" > "$names_file"
  tar -tzvf "$archive" > "$verbose_file"

  local name_count verbose_count
  name_count="$(wc -l < "$names_file")"
  verbose_count="$(wc -l < "$verbose_file")"
  if [[ "$name_count" -eq 0 ]]; then
    echo "error: empty archive $archive" >&2
    rm -f "$names_file" "$verbose_file"
    return 1
  fi
  if [[ "$name_count" -ne "$verbose_count" ]]; then
    echo "error: refusing archive with embedded newlines in entry names: $archive" >&2
    rm -f "$names_file" "$verbose_file"
    return 1
  fi

  local line type_ch
  while IFS= read -r line; do
    type_ch="${line:0:1}"
    if [[ "$type_ch" != "-" && "$type_ch" != "d" ]]; then
      echo "error: refusing non-regular/non-dir entry in $archive: $line" >&2
      rm -f "$names_file" "$verbose_file"
      return 1
    fi
  done < "$verbose_file"

  local path
  while IFS= read -r path; do
    case "$path" in
      ""|/*|..|../*|*/..|*/../*|.|./*|*/.|*/./*)
        echo "error: refusing unsafe path in $archive: $path" >&2
        rm -f "$names_file" "$verbose_file"
        return 1 ;;
      "${prefix}"|"${prefix}/"*)
        ;;
      *)
        echo "error: refusing unexpected root path in $archive (expected ${prefix}/): $path" >&2
        rm -f "$names_file" "$verbose_file"
        return 1 ;;
    esac
  done < "$names_file"

  rm -f "$names_file" "$verbose_file"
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

# 4. Determine and verify the packaged version, and enforce the downgrade guard.
shopt -s nullglob
STAGED_DEBS=("$STAGE/apt/pool/main/k/kerosene"/kerosene_*.deb)
shopt -u nullglob
[[ "${#STAGED_DEBS[@]}" -gt 0 ]] || { echo "error: no .deb files found in apt/pool/main/k/kerosene" >&2; exit 1; }
PKG_VER_RAW="$(basename "${STAGED_DEBS[0]}" | sed -n 's/^kerosene_\([^_]*\)-[0-9]*_[^_]*\.deb$/\1/p')"
PKG_VER="${PKG_VER_RAW//\~/-}"
if ! valid_semver "$PKG_VER"; then
  echo "error: could not parse valid version from staged package $(basename "${STAGED_DEBS[0]}")" >&2
  exit 1
fi
TARGET_VERSION="${EARLY_VER:-$PKG_VER}"
if [[ -n "$EARLY_VER" && "$EARLY_VER" != "$PKG_VER" ]]; then
  echo "error: requested version $EARLY_VER does not match staged package version $PKG_VER" >&2
  exit 1
fi
check_not_downgrade "$TARGET_VERSION" "$CURRENT_VERSION"

# 5. Verify OpenPGP signatures of the unpacked apt and dnf trees against the verified keyring.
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

# 6. Write published version marker, .nojekyll, and minimal landing page, then commit into OUT_DIR.
printf '%s\n' "$TARGET_VERSION" > "$STAGE/version"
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
echo "== Staged verified apt and dnf repositories (version $TARGET_VERSION) into $OUT_DIR"
