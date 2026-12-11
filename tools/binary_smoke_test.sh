#!/usr/bin/env bash
# Runs a built kerosene binary end to end, as a fresh install would:
#   1. init a vault (24-word recovery phrase), with memory locked as in production
#   2. import a file and a folder, export them, compare byte for byte
#   3. verify the vault
#   4. serve on 127.0.0.1, check TLS /api/status, the embedded web app and the
#      sandbox log line (Landlock + seccomp enforced)
# CI runs it on real ARM64 hardware for the cross-compiled binary and the
# release tarball; it works on any architecture.
#
# Usage: tools/binary_smoke_test.sh BIN
# Needs an unlimited memlock limit, like LimitMEMLOCK=infinity in the unit
# (CI raises it with `sudo prlimit --pid $$ --memlock=unlimited:unlimited`).
set -euo pipefail

BIN="${1:?usage: tools/binary_smoke_test.sh BIN}"
BIN="$(realpath "$BIN")"
[[ -x "$BIN" ]] || { echo "error: $BIN is not executable" >&2; exit 1; }
if [[ "$(ulimit -l)" != unlimited ]]; then
  echo "error: memlock limit is $(ulimit -l) KiB; run with an unlimited memlock limit" >&2
  exit 1
fi

W="$(mktemp -d)"
DATA="$W/data"
SERVER_PID=""
cleanup() {
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$W"
}
trap cleanup EXIT

PASS="binary smoke test password"
k() { "$BIN" --data "$DATA" --state-dir "$W/seen" "$@"; }
line() { printf '%s\n' "$1"; }

echo "== $("$BIN" --version) on $(uname -m)"

echo "- init"
k --password-fd 3 init 3< <(line "$PASS") > "$W/init.txt" 2>&1
words=$(grep -oE '[0-9]+\. [a-z]+' "$W/init.txt" | wc -l)
[[ "$words" -eq 24 ]] || { echo "FAIL: expected 24 recovery words, got $words" >&2; exit 1; }

echo "- import, export, compare"
mkdir -p "$W/src/folder"
head -c 3145728 /dev/urandom > "$W/src/random.bin"
printf 'hello from %s\n' "$(uname -m)" > "$W/src/folder/note.txt"
k --password-fd 3 import "$W/src/random.bin" "$W/src/folder" --into /Docs 3< <(line "$PASS") > /dev/null
k --password-fd 3 export "$W/out" 3< <(line "$PASS") > /dev/null
cmp "$W/src/random.bin" "$W/out/Files/Docs/random.bin"
cmp "$W/src/folder/note.txt" "$W/out/Files/Docs/folder/note.txt"

echo "- verify"
k --password-fd 3 verify 3< <(line "$PASS") > /dev/null

echo "- serve"
PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
URL="https://127.0.0.1:$PORT"
"$BIN" --data "$DATA" serve --listen "127.0.0.1:$PORT" > "$W/serve.log" 2>&1 &
SERVER_PID=$!
status=""
for _ in $(seq 1 100); do
  status="$(curl -fsS --cacert "$DATA/tls/ca.crt" "$URL/api/status" 2>/dev/null)" && break
  kill -0 "$SERVER_PID" 2>/dev/null || break
  sleep 0.1
done
if [[ -z "$status" ]]; then
  echo "FAIL: server did not answer on $URL" >&2
  cat "$W/serve.log" >&2
  exit 1
fi
echo "  /api/status: $status"
curl -fsS --cacert "$DATA/tls/ca.crt" "$URL/" | grep -qi '<!doctype html' \
  || { echo "FAIL: / did not serve the web app" >&2; exit 1; }
grep -E '^sandbox:' "$W/serve.log" | sed 's/^/  /'
grep -Eq '^sandbox: landlock (FullyEnforced|PartiallyEnforced), seccomp denies [1-9][0-9]* system calls' "$W/serve.log" \
  || { echo "FAIL: sandbox not enforced" >&2; cat "$W/serve.log" >&2; exit 1; }

echo "== binary smoke test passed"
