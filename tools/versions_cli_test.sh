#!/usr/bin/env bash
# End-to-end CLI test for file versions (FORMAT.md 15.4):
#   - import --replace keeps the old content as a version; without it, a
#     changed file is a conflict and nothing changes
#   - kerosene versions lists newest first, --restore N swaps (and is
#     undoable), --delete N removes one, --settings shows and changes limits
#   - export leaves versions out unless --versions, which writes them beside
#     the file under "name (version ...).ext" with the old bytes
#   - the same through a running server with --url; verify stays clean
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release -q -p kerosene
BIN="$PWD/target/release/kerosene"
W="$PWD/target/versions-cli-test"
rm -rf "$W"
mkdir -p "$W/src"
DATA="$W/data"
STATE="$W/seen"
PIDFILE="$W/server.pid"
PASS="versions cli test password"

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
pw() { k --password-fd 3 "$@" 3< <(line "$PASS"); }

echo "- import, change the file, import without and with --replace"
k --password-fd 3 init 3< <(line "$PASS") > /dev/null 2>&1
printf 'one\n' > "$W/src/doc.txt"
touch -d '2026-01-01 10:00:00' "$W/src/doc.txt"
pw import "$W/src" --into /D > /dev/null
printf 'two, longer\n' > "$W/src/doc.txt"
touch -d '2026-01-02 10:00:00' "$W/src/doc.txt"
out=$(pw import "$W/src" --into /D)
grep -q "name conflicts: 1" <<<"$out" || fail "a changed file without --replace is not a conflict: $out"
out=$(pw versions /D/src/doc.txt)
grep -q "no earlier versions" <<<"$out" || fail "a conflict made a version: $out"
out=$(pw import "$W/src" --into /D --replace)
grep -q "replaced (old content kept as a version): 1" <<<"$out" || fail "--replace did not replace: $out"
printf 'three\n' > "$W/src/doc.txt"
touch -d '2026-01-03 10:00:00' "$W/src/doc.txt"
pw import "$W/src" --into /D --replace > /dev/null

echo "- versions: list newest first, restore, delete"
out=$(pw versions /D/src/doc.txt)
[[ $(wc -l <<<"$out") -eq 2 ]] || fail "expected two versions: $out"
[[ $(head -1 <<<"$out") == *"12 B"* ]] || fail "newest version is not 'two, longer': $out"
[[ $(sed -n 2p <<<"$out") == *"4 B"* ]] || fail "oldest version is not 'one': $out"
pw versions /D/src/doc.txt --restore 2 > /dev/null
pw export "$W/now.txt" --from /D/src/doc.txt > /dev/null 2>&1
[[ $(cat "$W/now.txt") == "one" ]] || fail "restore did not bring back 'one': $(cat "$W/now.txt")"
out=$(pw versions /D/src/doc.txt)
[[ $(wc -l <<<"$out") -eq 2 ]] || fail "restore did not keep the replaced content: $out"
[[ $(head -1 <<<"$out") == *"6 B"* ]] || fail "the content restore replaced is not version 1: $out"
pw versions /D/src/doc.txt --delete 2 > /dev/null
out=$(pw versions /D/src/doc.txt)
[[ $(wc -l <<<"$out") -eq 1 ]] || fail "delete left: $out"
out=$(pw versions /D/src/doc.txt --restore 9 2>&1 || true)
grep -q "no version 9" <<<"$out" || fail "a missing version was not refused: $out"

echo "- export: no versions by default, --versions writes them"
pw export "$W/out1" > /dev/null 2>&1
[[ $(find "$W/out1" -type f | wc -l) -eq 1 ]] || fail "plain export wrote versions: $(find "$W/out1" -type f)"
pw export "$W/out2" --versions > /dev/null 2>&1
v=$(find "$W/out2/Files/D/src" -name 'doc (version *).txt')
[[ -n "$v" && $(cat "$v") == "three" ]] || fail "--versions did not write 'three' beside the file: $(ls "$W/out2/Files/D/src")"

echo "- through a running server (--url)"
PORT=18487
URL="https://localhost:$PORT"
"$BIN" --data "$DATA" --allow-unlocked-memory serve --listen 127.0.0.1:$PORT > "$W/serve.log" 2>&1 &
echo $! > "$PIDFILE"
for _ in $(seq 1 80); do
  curl -s --cacert "$DATA/tls/ca.crt" "$URL/api/status" > /dev/null && break
  sleep 0.1
done
R=(--url "$URL" --ca "$DATA/tls/ca.crt")
out=$(pw versions /D/src/doc.txt "${R[@]}")
[[ $(wc -l <<<"$out") -eq 1 && $out == *"6 B"* ]] || fail "--url list: $out"
pw versions /D/src/doc.txt --restore 1 "${R[@]}" > /dev/null
out=$(pw versions /D/src/doc.txt "${R[@]}")
[[ $(wc -l <<<"$out") -eq 1 && $out == *"4 B"* ]] || fail "--url restore did not swap: $out"
busy=$(pw versions /D/src/doc.txt 2>&1 || true)
grep -qi "in use\|busy\|lock" <<<"$busy" || fail "offline versions while serving was not refused: $busy"
kill "$(cat "$PIDFILE")"
wait "$(cat "$PIDFILE")" 2>/dev/null || true
rm -f "$PIDFILE"

echo "- settings: defaults, then stricter limits prune"
out=$(pw versions --settings)
grep -q "newest 10 versions" <<<"$out" || fail "default settings: $out"
grep -q "1 version(s), 4 B" <<<"$out" || fail "space line: $out"
out=$(pw versions --settings --keep 0 --days 0)
grep -q "pruned 1 version(s)" <<<"$out" || fail "stricter limits did not prune: $out"
pw versions --settings --keep 10 --days 30 > /dev/null

out=$(pw verify 2>&1) || fail "verify after versions: $out"

rm -rf "$W"
echo "PASS: CLI versions (import --replace, list, restore, delete, settings, export --versions, --url)"
