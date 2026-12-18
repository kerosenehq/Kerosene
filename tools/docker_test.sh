#!/usr/bin/env bash
# End-to-end test for Dockerfile and the hardened Docker runtime:
#   1. Packages target/release/kerosene into a release tarball + SHA256SUMS.
#   2. Builds the Docker image via Dockerfile (exercising SHA256SUMS verification).
#   3. Initializes a vault in a volume using the same hardened flags as compose.yaml
#      (non-root, cap-drop ALL, read-only root, no-new-privileges, memlock -1,
#      default Docker seccomp profile).
#   4. Starts `kerosene serve` on 127.0.0.1 and checks TLS /api/status + sandbox log.
#   5. Runs `kerosene verify` against the vault in the volume.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

BIN="${1:-$ROOT/target/release/kerosene}"
if [[ ! -x "$BIN" ]]; then
  echo "error: release binary not found at $BIN (build with: cargo build --release -p kerosene)" >&2
  exit 1
fi

case "$(uname -m)" in
  x86_64) ARCH="x86_64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) echo "error: unsupported host architecture: $(uname -m)" >&2; exit 1 ;;
esac

VERSION="1.3.1-test"
TAG="kerosene-docker-test:$$"
VOL="kerosene-docker-test-vol-$$"
VOL_SETUP="kerosene-docker-test-setup-vol-$$"
CTR="kerosene-docker-test-ctr-$$"
CTR_SETUP="kerosene-docker-test-setup-ctr-$$"
TMP="$(mktemp -d)"
HTTP_PID=""

cleanup() {
  docker rm -f "$CTR" "$CTR_SETUP" >/dev/null 2>&1 || true
  docker volume rm -f "$VOL" "$VOL_SETUP" >/dev/null 2>&1 || true
  docker rmi -f "$TAG" >/dev/null 2>&1 || true
  if [[ -n "$HTTP_PID" ]]; then
    kill "$HTTP_PID" >/dev/null 2>&1 || true
    wait "$HTTP_PID" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

echo "== Packaging local tarball, SHA256SUMS and ephemeral SHA256SUMS.sig"
PKG="kerosene-v${VERSION}-linux-${ARCH}"
mkdir -p "$TMP/dist/$PKG" "$TMP/serve" "$TMP/ctx/docs/release-keys"
install -m 0755 "$BIN" "$TMP/dist/$PKG/kerosene"
tar --owner=0 --group=0 --numeric-owner -C "$TMP/dist" -czf "$TMP/serve/${PKG}.tar.gz" "$PKG"
(cd "$TMP/serve" && sha256sum "${PKG}.tar.gz" > SHA256SUMS)

# Generate ephemeral Ed25519 + ML-DSA-65 + ML-DSA-87 keys and sign SHA256SUMS
# inside debian:trixie-slim (OpenSSL 3.5), so this test needs neither the real
# release key nor a host Rust/OpenSSL 3.5 toolchain.
docker run --rm \
  -v "$TMP/serve:/serve" \
  -v "$TMP/ctx/docs/release-keys:/keys" \
  debian:trixie-slim sh -eu -c '
    apt-get update -qq >/dev/null
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssl >/dev/null
    openssl genpkey -algorithm ED25519 -out /tmp/ed.key
    openssl genpkey -algorithm ML-DSA-65 -out /tmp/ml65.key
    openssl genpkey -algorithm ML-DSA-87 -out /tmp/ml87.key
    openssl pkey -in /tmp/ed.key -pubout -out /keys/ed25519.pem
    openssl pkey -in /tmp/ml65.key -pubout -out /keys/ml-dsa-65.pem
    openssl pkey -in /tmp/ml87.key -pubout -out /keys/ml-dsa-87.pem
    { printf "kerosene release checksums v1\0"; cat /serve/SHA256SUMS; } > /tmp/msg
    openssl pkeyutl -sign -inkey /tmp/ed.key -rawin -in /tmp/msg -out /tmp/ed.sig
    openssl pkeyutl -sign -inkey /tmp/ml65.key -rawin -in /tmp/msg -out /tmp/ml65.sig
    openssl pkeyutl -sign -inkey /tmp/ml87.key -rawin -in /tmp/msg -out /tmp/ml87.sig
    ed_b64="$(base64 -w0 /tmp/ed.sig)"
    ml65_b64="$(base64 -w0 /tmp/ml65.sig)"
    ml87_b64="$(base64 -w0 /tmp/ml87.sig)"
    printf "{\n  \"kerosene_checksums\": 1,\n  \"ed25519\": \"%s\",\n  \"ml_dsa_65\": \"%s\",\n  \"ml_dsa_87\": \"%s\"\n}\n" \
      "$ed_b64" "$ml65_b64" "$ml87_b64" > /serve/SHA256SUMS.sig
  '

cp "$ROOT/Dockerfile" "$ROOT/.dockerignore" "$TMP/ctx/"

HTTP_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
TLS_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"

python3 -m http.server "$HTTP_PORT" --bind 127.0.0.1 --directory "$TMP/serve" >/dev/null 2>&1 &
HTTP_PID=$!
for _ in $(seq 1 30); do
  curl -fsS "http://127.0.0.1:${HTTP_PORT}/SHA256SUMS.sig" >/dev/null 2>&1 && break
  sleep 0.1
done

echo "== Building Docker image from Dockerfile"
docker build \
  --network=host \
  --build-arg "KEROSENE_VERSION=${VERSION}" \
  --build-arg "KEROSENE_RELEASE_URL=http://127.0.0.1:${HTTP_PORT}" \
  -t "$TAG" \
  "$TMP/ctx"

DOCKER_HARDENED=(
  --network=host
  --ulimit memlock=-1:-1
  --ulimit core=0
  --security-opt no-new-privileges:true
  --cap-drop ALL
  --read-only
  -v "${VOL}:/var/lib/kerosene"
)

PASS="correct-horse-battery-staple-docker-test"

echo "== Testing setup mode on an empty volume (default Docker flow)"
SETUP_HARDENED=(
  --network=host
  --ulimit memlock=-1:-1
  --ulimit core=0
  --security-opt no-new-privileges:true
  --cap-drop ALL
  --read-only
  -v "${VOL_SETUP}:/var/lib/kerosene"
)
docker run -d --name "$CTR_SETUP" "${SETUP_HARDENED[@]}" "$TAG" serve --listen "127.0.0.1:${TLS_PORT}" >/dev/null

SETUP_STATUS=""
for _ in $(seq 1 60); do
  if SETUP_STATUS="$(curl -kfsS "https://127.0.0.1:${TLS_PORT}/api/status" 2>/dev/null)"; then
    break
  fi
  sleep 0.2
done
[[ -n "$SETUP_STATUS" ]] || { echo "error: setup-mode server did not answer" >&2; docker logs "$CTR_SETUP" >&2 || true; exit 1; }
python3 -I - "$SETUP_STATUS" <<'PY'
import json, sys
s = json.loads(sys.argv[1])
assert s.get("setup") is True, s
assert s.get("unlocked") is False, s
PY
SETUP_CODE_OUT="$(docker run --rm "${SETUP_HARDENED[@]}" -e "KEROSENE_LISTEN=127.0.0.1:${TLS_PORT}" "$TAG" setup-code)"
SETUP_CODE_VAL="$(printf '%s\n' "$SETUP_CODE_OUT" | awk '$1 == "Setup" && $2 == "code:" { print $3; exit }')"
[[ -n "$SETUP_CODE_VAL" ]] || { echo "error: setup-code did not print a code" >&2; exit 1; }
grep -q "#fp=.*&code=${SETUP_CODE_VAL}" <<< "$SETUP_CODE_OUT"
SETUP_LOGS="$(docker logs "$CTR_SETUP" 2>&1)"
echo "$SETUP_LOGS" | grep -q '^setup mode:'
if grep -qF "$SETUP_CODE_VAL" <<< "$SETUP_LOGS"; then
  echo "error: setup code leaked into container logs!" >&2
  exit 1
fi
docker rm -f "$CTR_SETUP" >/dev/null

echo "== Initializing vault in container"
printf '%s\n' "$PASS" | docker run --rm -i "${DOCKER_HARDENED[@]}" "$TAG" --password-fd 0 init >/dev/null

echo "== Verifying vault in container"
printf '%s\n' "$PASS" | docker run --rm -i "${DOCKER_HARDENED[@]}" "$TAG" --password-fd 0 verify

echo "== Starting server in container on 127.0.0.1:${TLS_PORT}"
docker run -d --name "$CTR" "${DOCKER_HARDENED[@]}" "$TAG" serve --listen "127.0.0.1:${TLS_PORT}" >/dev/null

STATUS=""
for _ in $(seq 1 60); do
  if STATUS="$(curl -kfsS "https://127.0.0.1:${TLS_PORT}/api/status" 2>/dev/null)"; then
    break
  fi
  sleep 0.2
done

if [[ -z "$STATUS" ]]; then
  echo "error: server did not answer over TLS on 127.0.0.1:${TLS_PORT}" >&2
  docker logs "$CTR" >&2 || true
  exit 1
fi
echo "TLS /api/status: $STATUS"

LOGS="$(docker logs "$CTR" 2>&1)"
echo "== Container sandbox log line"
echo "$LOGS" | grep -E '^sandbox:' || {
  echo "error: missing sandbox line in container logs:" >&2
  echo "$LOGS" >&2
  exit 1
}

if ! echo "$LOGS" | grep -Eq '^sandbox: landlock (FullyEnforced|PartiallyEnforced), seccomp denies [1-9][0-9]* system calls'; then
  echo "error: sandbox is not enforced in container logs:" >&2
  echo "$LOGS" >&2
  exit 1
fi

echo "== Running kerosene doctor inside container"
DOC_JSON="$(docker run --rm "${DOCKER_HARDENED[@]}" "$TAG" doctor --url "https://127.0.0.1:${TLS_PORT}" --json)"
echo "$DOC_JSON"
python3 -I - "$DOC_JSON" <<'PY'
import json, sys
r = json.loads(sys.argv[1])
assert r["ok"] is True, r
assert r["docker"] is True, r
ids = {c["id"]: c["status"] for c in r["checks"]}
assert "service" not in ids and "unit_file" not in ids, f"systemd checks should be skipped in Docker: {ids}"
assert ids["version"] == "OK", ids
# The test server listens on loopback only, which doctor must warn about.
addresses = next(c for c in r["checks"] if c["id"] == "addresses")
assert addresses["status"] == "WARN" and "loopback only" in addresses["message"], addresses
assert ids["cert_expiry"] == "OK", ids
assert ids["memlock"] == "OK", ids
assert ids["landlock"] in ("OK", "WARN"), ids
assert ids["disk_space"] in ("OK", "WARN"), ids
assert ids["backups"] in ("OK", "WARN"), ids
PY

echo "== Docker test passed"
