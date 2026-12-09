#!/usr/bin/env bash
# End-to-end CLI test for recovery phrase rotation:
#   - offline rotation with password (--password-fd)
#   - offline rotation with --device (PQ device keyfile)
#   - offline rotation refused with helpful message while server is running
#   - online rotation with --url against a live server
# Verifies at every step that the old phrase fails and the new phrase opens
# the vault and runs `change-password --recovery`.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release -q -p kerosene
BIN="$PWD/target/release/kerosene"
W="$PWD/target/recovery-cli-test"
rm -rf "$W"
mkdir -p "$W"
DATA="$W/data"
STATE="$W/seen"
PIDFILE="$W/server.pid"
PASS="recovery cli test password"
PASS2="recovery cli test password 2"
DPASS="device key test password"

cleanup() {
  if [[ -f "$PIDFILE" ]]; then
    local pid
    pid=$(cat "$PIDFILE" 2>/dev/null || true)
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  fi
}
trap cleanup EXIT

k() { "$BIN" --data "$DATA" --state-dir "$STATE" --allow-unlocked-memory "$@"; }
line() { printf '%s\n' "$1"; }
extract_phrase() {
  grep -oE '[0-9]+\. [a-z]+' "$1" | awk '{ print $2 }' | tr '\n' ' ' | sed 's/ $//'
}
check_24_words() {
  local n
  n=$(wc -w <<<"$1")
  if [[ "$n" -ne 24 ]]; then
    echo "FAIL: expected 24 recovery words, got $n" >&2
    exit 1
  fi
}

echo "- init vault"
k --password-fd 3 init 3< <(line "$PASS") > "$W/rec1.txt" 2>/dev/null
P1=$(extract_phrase "$W/rec1.txt")
check_24_words "$P1"

echo "- offline rotate with password"
k --password-fd 3 recovery rotate 3< <(line "$PASS") > "$W/rec2.txt" 2>/dev/null
P2=$(extract_phrase "$W/rec2.txt")
check_24_words "$P2"
[[ "$P1" != "$P2" ]] || { echo "FAIL: recovery phrase did not change"; exit 1; }

if k --password-fd 3 --new-password-fd 4 change-password --recovery 3< <(line "$P1") 4< <(line "$PASS2") > /dev/null 2>&1; then
  echo "FAIL: old recovery phrase P1 still opened vault" >&2
  exit 1
fi
k --password-fd 3 --new-password-fd 4 change-password --recovery 3< <(line "$P2") 4< <(line "$PASS2") > /dev/null 2>&1
k --password-fd 3 verify --quick 3< <(line "$PASS2") > /dev/null

echo "- offline rotate with --device"
k --password-fd 3 device init "$W/dev.key" --pub "$W/dev.pub" 3< <(line "$DPASS") > /dev/null 2>&1
k --password-fd 3 device enroll "$W/dev.pub" --name "cli-dev" 3< <(line "$PASS2") > /dev/null 2>&1
k --device "$W/dev.key" --password-fd 3 recovery rotate 3< <(line "$DPASS") > "$W/rec3.txt" 2>/dev/null
P3=$(extract_phrase "$W/rec3.txt")
check_24_words "$P3"
[[ "$P2" != "$P3" ]] || { echo "FAIL: --device rotate did not change phrase"; exit 1; }

if k --password-fd 3 --new-password-fd 4 change-password --recovery 3< <(line "$P2") 4< <(line "$PASS") > /dev/null 2>&1; then
  echo "FAIL: old recovery phrase P2 still opened vault after --device rotate" >&2
  exit 1
fi
k --password-fd 3 --new-password-fd 4 change-password --recovery 3< <(line "$P3") 4< <(line "$PASS") > /dev/null 2>&1

echo "- start server: offline rotate must report busy with --url hint, --url rotate must succeed"
PORT=18495
URL="https://localhost:$PORT"
"$BIN" --data "$DATA" --allow-unlocked-memory serve --listen 127.0.0.1:$PORT > "$W/serve.log" 2>&1 &
echo $! > "$PIDFILE"
for _ in $(seq 1 80); do
  curl -s --cacert "$DATA/tls/ca.crt" "$URL/api/status" > /dev/null && break
  sleep 0.1
done

# Unlock the server first so it holds vault.lock (while locked, the server holds no lock).
"$BIN" --data "$DATA" --state-dir "$W/seen-dev" --allow-unlocked-memory --device "$W/dev.key" --password-fd 3 \
  device list --url "$URL" --ca "$DATA/tls/ca.crt" 3< <(line "$DPASS") 2>/dev/null | grep -qF "cli-dev" \
  || { echo "FAIL: initial device unlock against server failed" >&2; exit 1; }

busy_out=$(k --password-fd 3 recovery rotate 3< <(line "$PASS") 2>&1 || true)
grep -q -- "--url" <<<"$busy_out" || { echo "FAIL: busy message missing --url hint: $busy_out" >&2; exit 1; }
grep -qi "web app" <<<"$busy_out" || { echo "FAIL: busy message missing web app hint: $busy_out" >&2; exit 1; }

k --password-fd 3 recovery rotate --url "$URL" --ca "$DATA/tls/ca.crt" 3< <(line "$PASS") > "$W/rec4.txt" 2>/dev/null
P4=$(extract_phrase "$W/rec4.txt")
check_24_words "$P4"
[[ "$P3" != "$P4" ]] || { echo "FAIL: remote --url rotate did not change phrase"; exit 1; }

# Verify enrolled device still works after remote recovery rotation!
"$BIN" --data "$DATA" --state-dir "$W/seen-dev" --allow-unlocked-memory --device "$W/dev.key" --password-fd 3 \
  device list --url "$URL" --ca "$DATA/tls/ca.crt" 3< <(line "$DPASS") 2>/dev/null | grep -qF "cli-dev" \
  || { echo "FAIL: enrolled device lost after remote recovery rotation" >&2; exit 1; }

kill "$(cat "$PIDFILE")" 2>/dev/null || true
wait "$(cat "$PIDFILE")" 2>/dev/null || true
rm -f "$PIDFILE"

if k --password-fd 3 --new-password-fd 4 change-password --recovery 3< <(line "$P3") 4< <(line "$PASS2") > /dev/null 2>&1; then
  echo "FAIL: old recovery phrase P3 still opened vault after --url rotate" >&2
  exit 1
fi
k --password-fd 3 --new-password-fd 4 change-password --recovery 3< <(line "$P4") 4< <(line "$PASS2") > /dev/null 2>&1
k --password-fd 3 verify --quick 3< <(line "$PASS2") > /dev/null

rm -rf "$W"
echo "PASS: CLI recovery rotation (offline, --device, busy, --url)"
