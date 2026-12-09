#!/usr/bin/env bash
# End-to-end CLI test for the drop box and activity log (FORMAT.md 16):
#   - offline `kerosene log` shows client events (recovery rotated, device enrolled)
#   - wrong guesses against a locked server are sealed into drop/ (no marker,
#     no password in the files) and `kerosene log --url` ingests them with a warning
#   - offline `kerosene log` is refused with a --url hint while the server is unlocked
#   - `panic --local` (SIGUSR1) and a signed device panic with --block lock
#     the server; the blocked device is refused until `device keep`
#   - after the server stops, offline `kerosene log` shows the server's events
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release -q -p kerosene
BIN="$PWD/target/release/kerosene"
W="$PWD/target/log-cli-test"
rm -rf "$W"
mkdir -p "$W"
DATA="$W/data"
STATE="$W/seen"
PIDFILE="$W/server.pid"
PASS="log cli test password"
DPASS="log cli device password"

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
fail() { echo "FAIL: $*" >&2; exit 1; }

echo "- init, rotate the recovery phrase, enroll a device: offline log"
k --password-fd 3 init 3< <(line "$PASS") > /dev/null 2>&1
k --password-fd 3 recovery rotate 3< <(line "$PASS") > /dev/null 2>&1
k --password-fd 3 device init "$W/dev.key" --pub "$W/dev.pub" 3< <(line "$DPASS") > /dev/null 2>&1
k --password-fd 3 device enroll "$W/dev.pub" --name "log-dev" 3< <(line "$PASS") > /dev/null 2>&1
out=$(k --password-fd 3 log 3< <(line "$PASS"))
grep -q "device enrolled (log-dev)" <<<"$out" || fail "offline log lacks the enrollment: $out"
grep -q "recovery phrase rotated" <<<"$out" || fail "offline log lacks the rotation: $out"
[[ $(head -1 <<<"$out") == *"device enrolled"* ]] || fail "offline log not newest first: $out"

echo "- locked server: two wrong guesses are sealed into drop/"
PORT=18489
URL="https://localhost:$PORT"
"$BIN" --data "$DATA" --allow-unlocked-memory serve --listen 127.0.0.1:$PORT > "$W/serve.log" 2>&1 &
echo $! > "$PIDFILE"
for _ in $(seq 1 80); do
  curl -s --cacert "$DATA/tls/ca.crt" "$URL/api/status" > /dev/null && break
  sleep 0.1
done
for i in 1 2; do
  code=$(head -c 32 /dev/urandom | curl -s -o /dev/null -w '%{http_code}' --cacert "$DATA/tls/ca.crt" \
    -H 'x-kerosene: 1' -H 'content-type: application/octet-stream' --data-binary @- \
    "$URL/api/unlock/proof?target=password")
  [[ "$code" == 401 ]] || fail "wrong guess $i answered $code"
  sleep $((i * 2))
done
n=$(find "$DATA/drop" -type f | wc -l)
[[ "$n" -ge 1 && "$n" -le 2 ]] || fail "expected 1-2 drop files while locked, found $n"
if grep -rqa -e "$PASS" -e "log-dev" -e "log cli" "$DATA/drop"; then
  fail "plaintext in drop/"
fi

echo "- kerosene log --url ingests them"
out=$(k --password-fd 3 log --url "$URL" --ca "$DATA/tls/ca.crt" 3< <(line "$PASS") 2> "$W/log-url.err")
grep -q "Warning: 2 failed unlock attempts since your last unlock" "$W/log-url.err" \
  || fail "no failed-unlock warning: $(cat "$W/log-url.err")"
grep -q "2 failed unlock attempts" <<<"$out" || fail "--url log lacks the failures as one entry: $out"
grep -q "server started" <<<"$out" || fail "--url log lacks the server start: $out"
[[ $(head -1 <<<"$out") == *"unlocked with password"* ]] || fail "--url log not newest first: $out"
n=$(find "$DATA/drop" -type f | wc -l)
[[ "$n" -eq 0 ]] || fail "drop/ not emptied after ingest ($n left)"

echo "- offline log while the server holds the vault: refused with a --url hint"
busy=$(k --password-fd 3 log 3< <(line "$PASS") 2>&1 || true)
grep -q -- "--url" <<<"$busy" || fail "busy message lacks the --url hint: $busy"

echo "- panic --local (SIGUSR1 via the pid file) locks the unlocked server"
[[ -f "$DATA/kerosene.pid" ]] || fail "server wrote no pid file"
unlocked() { curl -s --cacert "$DATA/tls/ca.crt" "$URL/api/status" | grep -o '"unlocked":[a-z]*'; }
[[ $(unlocked) == '"unlocked":true' ]] || fail "server not unlocked before panic: $(unlocked)"
k panic --local > /dev/null || fail "panic --local failed"
for _ in $(seq 1 30); do [[ $(unlocked) == '"unlocked":false' ]] && break; sleep 0.1; done
[[ $(unlocked) == '"unlocked":false' ]] || fail "server still unlocked after panic --local"
out=$(k --password-fd 3 log --url "$URL" --ca "$DATA/tls/ca.crt" --limit 4 3< <(line "$PASS") 2>/dev/null)
grep -q "panic lock" <<<"$out" || fail "--url log lacks the panic: $out"
grep -q "vault locked (panic)" <<<"$out" || fail "--url log lacks the panic lock reason: $out"

echo "- a signed device panic blocks a device; device list marks it; keep lifts it"
k --password-fd 3 device init "$W/dev2.key" --pub "$W/dev2.pub" 3< <(line "$DPASS") > "$W/dev2.txt" 2>&1
k --password-fd 3 device enroll "$W/dev2.pub" --name "lost-dev" --url "$URL" --ca "$DATA/tls/ca.crt" 3< <(line "$PASS") > /dev/null 2>&1
DEV2=$(sed -n 's/^device ID: *//p' "$W/dev2.txt")
k --device-key "$W/dev.key" --password-fd 3 panic --url "$URL" --ca "$DATA/tls/ca.crt" --block "$DEV2" 3< <(line "$DPASS") > /dev/null \
  || fail "device panic failed"
[[ $(unlocked) == '"unlocked":false' ]] || fail "server unlocked after device panic"
blocked=$(k --device-key "$W/dev2.key" --password-fd 3 log --url "$URL" --ca "$DATA/tls/ca.crt" 3< <(line "$DPASS") 2>&1 || true)
grep -q "wrong password or recovery key" <<<"$blocked" || fail "blocked device was not refused: $blocked"
sleep 2 # the refusal starts the unlock back-off
out=$(k --password-fd 3 device list --url "$URL" --ca "$DATA/tls/ca.crt" 3< <(line "$PASS"))
grep "lost-dev" <<<"$out" | grep -q "BLOCKED" || fail "device list does not mark the block: $out"
k --password-fd 3 device keep "$DEV2" --url "$URL" --ca "$DATA/tls/ca.crt" 3< <(line "$PASS") > /dev/null || fail "device keep failed"
out=$(k --password-fd 3 device list --url "$URL" --ca "$DATA/tls/ca.crt" 3< <(line "$PASS"))
grep -q "BLOCKED" <<<"$out" && fail "block not lifted: $out"
k --device-key "$W/dev2.key" --password-fd 3 log --url "$URL" --ca "$DATA/tls/ca.crt" 3< <(line "$DPASS") > /dev/null 2>&1 \
  || fail "kept device still cannot unlock"

echo "- server stopped: its lock is in the log"
kill "$(cat "$PIDFILE")"
wait "$(cat "$PIDFILE")" 2>/dev/null || true
rm -f "$PIDFILE"
out=$(k --password-fd 3 log --limit 3 3< <(line "$PASS"))
[[ $(wc -l <<<"$out") -eq 3 ]] || fail "--limit 3 printed: $out"
grep -q "vault locked" <<<"$out" || fail "offline log lacks the server's lock: $out"

rm -rf "$W"
echo "PASS: CLI activity log (offline, --url, busy, drop box) and panic (--local, --block, keep)"
