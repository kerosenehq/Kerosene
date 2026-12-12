#!/usr/bin/env bash
# Canary test for hard rule 1: user data never reaches disk unencrypted.
#
# Plants random markers in file contents, file names, vault folder names and
# the password, exercises every command, kills an import with SIGKILL, and
# scans the vault, the backup, temp directories and swap for the markers.
# One hit fails.
#
#   tools/canary.sh                    as a normal user (swap is skipped if unreadable)
#   sudo -E CANARY_REQUIRE_SWAP=1 tools/canary.sh    as in CI: swap must be scanned
#   CANARY_REQUIRE_LOCKED=1   fail unless Kerosene runs with all memory locked
#                             (root, or a memlock limit of at least 1 GiB)
#   CANARY_REQUIRE_MEMORY=1   fail unless the running server's memory could be
#                             scanned (root, or ptrace rights over it)
#   CANARY_PYTHON=/path/python3   the interpreter for tools/e2ee_client.py; it
#                             needs `cryptography` 44 or newer (Argon2id)
#   CANARY_PLANT=1 tools/canary.sh     self-test: plants plaintext, must FAIL
#
# As root the canary runs itself in a scope with swap disabled
# (MemorySwapMax=0): its own shell and helpers hold the markers, and on a
# machine short of memory the kernel could otherwise swap them out and the
# swap scan would find the canary instead of Kerosene. Kerosene locks all
# of its memory and needs no such help.
#
# The script never prints a marker: tool output that ends up in a temp
# directory would otherwise be a false hit.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ $(id -u) == 0 && -z "${CANARY_IN_SCOPE:-}" ]] && command -v systemd-run > /dev/null; then
  exec systemd-run --scope --quiet -p MemorySwapMax=0 \
    env CANARY_IN_SCOPE=1 "$PWD/tools/canary.sh" "$@"
fi
PY="${CANARY_PYTHON:-python3}"
if ! "$PY" -I -c 'from cryptography.hazmat.primitives.kdf.argon2 import Argon2id' 2> /dev/null; then
  echo "canary: $PY has no Argon2id (cryptography 44 or newer); set CANARY_PYTHON to one that does"
  exit 1
fi

# Under sudo, root has no cargo on its PATH, and building as root would
# leave root-owned files in target/: build as the user who ran sudo.
cargo() {
  if [[ $(id -u) == 0 && -n "${SUDO_USER:-}" ]]; then
    local home
    home=$(getent passwd "$SUDO_USER" | cut -d: -f6)
    sudo -u "$SUDO_USER" -H env PATH="$home/.cargo/bin:$PATH" cargo "$@"
  else
    command cargo "$@"
  fi
}
BIN="${KEROSENE_BIN:-}"
if [[ -z "$BIN" ]]; then
  cargo build --release -q -p kerosene
  BIN="$PWD/target/release/kerosene"
fi
DROP_CANARY_BIN="${KEROSENE_DROP_CANARY_BIN:-}"
if [[ -z "$DROP_CANARY_BIN" ]]; then
  cargo build --release -q -p kerosene --example drop_canary
  DROP_CANARY_BIN="$PWD/target/release/examples/drop_canary"
fi
SETUP_CANARY_BIN="${KEROSENE_SETUP_CANARY_BIN:-}"
if [[ -z "$SETUP_CANARY_BIN" ]]; then
  cargo build --release -q -p kerosene --example setup_canary
  SETUP_CANARY_BIN="$PWD/target/release/examples/setup_canary"
fi
WORK="$PWD/target/canary"
DATA="$WORK/data"
SETUP_DATA="$WORK/setup-data"
BACKUP="$WORK/backup"
SRC="$WORK/src"          # plaintext inputs, not scanned
EXPORT="$WORK/export"    # deliberate plaintext export, not scanned
rm -rf "$WORK"
mkdir -p "$SRC" "$EXPORT"
# On any exit: stop a server this run started (a failed run once left one
# holding the port), and hand a failed root run's files back to the user
# who ran sudo so the next run as that user can remove them.
SERVER=""
cleanup() {
  if [[ -n "$SERVER" ]] && kill -0 "$SERVER" 2>/dev/null; then
    kill "$SERVER" 2>/dev/null || true
    wait "$SERVER" 2>/dev/null || true
  fi
  if [[ $(id -u) == 0 && -n "${SUDO_USER:-}" ]]; then
    chown -R "$SUDO_USER:" "$WORK" 2>/dev/null || true
  fi
}
trap cleanup EXIT

rand() { od -An -N12 -tx1 /dev/urandom | tr -d ' \n'; }
MARK="KCANARY$(rand)"
PMARK="KPASSWD$(rand)"
SMARK="KSETUPW$(rand)"
DMARK="KDEVKEY$(rand)"
PASS="pw-$PMARK-ğüş"
SETUP_PASS="setup-$SMARK-ğüş"
NEWPASS="new-$PMARK-2"
DPASS="dev-$DMARK-ğ"
ROTATED_PHRASE=""
SETUP_CODE=""
FAILED=0

step() { printf '\n== %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*"; FAILED=1; }
# The full sandbox locks all memory; that needs root or a 1 GiB memlock
# limit. Elsewhere run without it and say so.
LOCK=(--allow-unlocked-memory)
LIMIT=$(ulimit -l)
if [[ $(id -u) == 0 || "$LIMIT" == unlimited || "$LIMIT" -ge 1048576 ]]; then
  LOCK=()
  LOCK_STATUS="all memory locked"
else
  LOCK_STATUS="memory NOT locked (memlock limit ${LIMIT} KiB; needs root or 1 GiB)"
fi
if [[ "${CANARY_REQUIRE_LOCKED:-0}" == 1 && ${#LOCK[@]} -gt 0 ]]; then
  echo "canary: FAILED: $LOCK_STATUS but CANARY_REQUIRE_LOCKED=1"; exit 1
fi
echo "canary: $LOCK_STATUS"
# The CLI remembers each vault's newest state; keep that inside this run.
k() { "$BIN" --data "$1" --state-dir "$WORK/seen" "${LOCK[@]}" "${@:2}"; }
line() { printf '%s\n' "$1"; }
fill() { yes "$1" | head -c "$2" > "$3" || true; } # yes dies of SIGPIPE by design

scan() { # scan LABEL: grep every scanned location for all markers and rotated recovery words
  local label="$1" hits=0 d
  local -a grep_args=(-e "$MARK" -e "$PMARK" -e "$SMARK" -e "$DMARK")
  if [[ -n "$SETUP_CODE" ]]; then
    grep_args+=(-e "$SETUP_CODE")
  fi
  if [[ -n "$ROTATED_PHRASE" ]]; then
    local -a rwords
    read -r -a rwords <<<"$ROTATED_PHRASE"
    local i
    for ((i = 0; i < ${#rwords[@]} - 1; i++)); do
      grep_args+=(-e "${rwords[i]} ${rwords[i+1]}" -e "\"${rwords[i]}\",\"${rwords[i+1]}\"")
    done
    for ((i = 0; i < ${#rwords[@]}; i++)); do
      grep_args+=(-e "$((i + 1)). ${rwords[i]}")
    done
  fi
  for d in "$DATA" "$SETUP_DATA" "$BACKUP" /tmp /var/tmp /dev/shm "${TMPDIR:-/tmp}" "${XDG_RUNTIME_DIR:-/tmp}"; do
    [[ -d "$d" ]] || continue
    local found
    found=$(grep -rlaF -D skip "${grep_args[@]}" "$d" 2>/dev/null | grep -v "^$SRC/" | grep -v "^$EXPORT/" || true)
    if [[ -n "$found" ]]; then
      hits=$((hits + $(wc -l <<<"$found")))
      printf 'HIT in %s:\n%s\n' "$d" "$found"
    fi
    # Names too: a marker in a file or directory name.
    found=$(find "$d" \( -name "*$MARK*" -o -name "*$PMARK*" -o -name "*$DMARK*" \) -print 2>/dev/null | grep -v "^$SRC" | grep -v "^$EXPORT" || true)
    if [[ -n "$found" ]]; then
      hits=$((hits + $(wc -l <<<"$found")))
      printf 'NAME HIT in %s:\n%s\n' "$d" "$found"
    fi
  done
  local swaps
  swaps=$(awk 'NR > 1 { print $1 }' /proc/swaps)
  for s in $swaps; do
    if [[ -r "$s" ]]; then
      local at
      at=$(grep -boaF "${grep_args[@]}" "$s" 2>/dev/null | cut -d: -f1 | head -5 | tr '\n' ' ' || true)
      if [[ -n "$at" ]]; then
        hits=$((hits + 1))
        printf 'HIT in swap %s at byte offsets %s(first 5)\n' "$s" "$at"
      fi
      SWAP_STATUS="scanned"
    else
      SWAP_STATUS="skipped (not readable; run as root)"
    fi
  done
  [[ -z "$swaps" ]] && SWAP_STATUS="none configured"
  if ((hits > 0)); then
    fail "$label: $hits location(s) hold plaintext"
  else
    printf 'scan %s: clean (swap: %s)\n' "$label" "$SWAP_STATUS"
  fi
}

step "prepare inputs with markers in contents and names"
mkdir -p "$SRC/tree-$MARK/sub-$MARK/çiçek-$MARK"
for i in $(seq 1 60); do
  fill "$MARK $i" $(( (i * 7919) % 300000 )) "$SRC/tree-$MARK/sub-$MARK/file-$MARK-$i.txt"
done
fill "$MARK" 70000 "$SRC/tree-$MARK/sub-$MARK/çiçek-$MARK/ğüş-$MARK.txt"
: > "$SRC/tree-$MARK/empty-$MARK"
fill "$MARK medium" 64M "$SRC/tree-$MARK/medium-$MARK.bin"
fill "$MARK huge" 1536M "$SRC/huge-$MARK.bin"
# Positive control: the scan must find the markers where they are.
grep -qaF "$MARK" "$SRC/huge-$MARK.bin" || { echo "scan self-test failed"; exit 1; }

step "init"
k "$DATA" --password-fd 3 init 3< <(line "$PASS") > "$WORK/recovery.txt" 2>/dev/null
grep -qE '^ +1\. [a-z]+' "$WORK/recovery.txt" || fail "no recovery phrase printed"

step "import a tree"
k "$DATA" --password-fd 3 import "$SRC/tree-$MARK" --into "/in-$MARK/deep" 3< <(line "$PASS")

step "kill -9 in the middle of a large import"
# The binary itself, not the k() wrapper: $! must be kerosene's PID.
"$BIN" --data "$DATA" --state-dir "$WORK/seen" "${LOCK[@]}" --password-fd 3 import "$SRC/huge-$MARK.bin" 3< <(line "$PASS") > /dev/null &
PID=$!
for _ in $(seq 1 600); do
  big=$(find "$DATA/staging" -name '*.part' -size +100M 2>/dev/null | head -1)
  [[ -n "$big" ]] && break
  sleep 0.05
done
kill -9 "$PID" 2>/dev/null || true
wait "$PID" 2>/dev/null || true
if kill -0 "$PID" 2>/dev/null; then fail "import still running after kill -9"; fi
if [[ -z "$(ls -A "$DATA/staging")" ]]; then
  fail "import finished before it could be killed; nothing was interrupted"
else
  echo "killed with $(du -sh "$DATA/staging" | cut -f1) in staging"
fi
scan "after kill -9"

step "resume the import"
out=$(k "$DATA" --password-fd 3 import "$SRC/huge-$MARK.bin" 3< <(line "$PASS") 2>&1) || { echo "$out"; fail "resume failed"; }
grep -q "recovered from an interrupted write" <<<"$out" || fail "no recovery after kill"
grep -q "imported 1 files" <<<"$out" || fail "resumed import did not import the file"

step "verify (full)"
k "$DATA" --password-fd 3 verify 3< <(line "$PASS") | tail -2

step "export and compare"
k "$DATA" --password-fd 3 export "$EXPORT/tree" --from "/in-$MARK/deep/tree-$MARK" 3< <(line "$PASS") 2>/dev/null
diff -r "$SRC/tree-$MARK" "$EXPORT/tree" > /dev/null || fail "exported tree differs"
k "$DATA" --password-fd 3 export "$EXPORT/huge.bin" --from "/huge-$MARK.bin" 3< <(line "$PASS") 2>/dev/null
cmp -s "$SRC/huge-$MARK.bin" "$EXPORT/huge.bin" || fail "exported large file differs"
rm -rf "$EXPORT"/*

step "change password, then recover with the phrase"
k "$DATA" --password-fd 3 --new-password-fd 4 change-password 3< <(line "$PASS") 4< <(line "$NEWPASS") 2>/dev/null
if k "$DATA" --password-fd 3 verify --quick 3< <(line "$PASS") > /dev/null 2>&1; then fail "old password still opens"; fi
PHRASE=$(grep -oE '[0-9]+\. [a-z]+' "$WORK/recovery.txt" | awk '{ print $2 }' | tr '\n' ' ')
k "$DATA" --password-fd 3 --new-password-fd 4 change-password --recovery 3< <(line "$PHRASE") 4< <(line "$PASS") 2>/dev/null
k "$DATA" --password-fd 3 verify --quick 3< <(line "$PASS") > /dev/null || fail "password set via recovery does not open"

step "backup, and verify the backup"
k "$DATA" --password-fd 3 backup "$BACKUP" 3< <(line "$PASS")
k "$DATA" --password-fd 3 backup verify "$BACKUP" --deep 3< <(line "$PASS") | tail -1

step "server: an E2EE client uploads sealed parts; kill -9 the server mid-upload; resume"
# The server holds K_server and ciphertext only. The client is
# tools/e2ee_client.py, a second implementation of FORMAT.md section 11.
PORT=18445
URL="https://localhost:$PORT"
# The server log stays in the scanned area: logs must never carry names or
# contents, and a marker in it fails the run like anywhere else.
LOG="$WORK/serve.log"
serve() {
  if (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null; then
    fail "port $PORT is already in use (a server left from an earlier run?)"; exit 1
  fi
  "$BIN" --data "$DATA" "${LOCK[@]}" serve --listen 127.0.0.1:$PORT >> "$LOG" 2>&1 &
  SERVER=$!
  for _ in $(seq 1 100); do curl -s --cacert "$DATA/tls/ca.crt" "$URL/api/status" > /dev/null && return; sleep 0.1; done
  tail -5 "$LOG" >&2
  fail "server did not start"; exit 1
}
client() {
  "$PY" -I tools/e2ee_client.py --url "$URL" --ca "$DATA/tls/ca.crt" --state "$WORK/client.json" \
    --password-fd 3 "$@" 3< <(line "$PASS")
}
UPSRC="$SRC/upload-$MARK.bin"
fill "$MARK via server" 600M "$UPSRC"
serve
(client start "$UPSRC" "server-$MARK.bin" > /dev/null 2>&1 || true) &
CLIENT_PID=$!
for _ in $(seq 1 1200); do
  big=$(find "$DATA/staging" -name 'upload-*.part' -size +150M 2>/dev/null | head -1)
  [[ -n "$big" ]] && break
  sleep 0.1
done
[[ -n "$big" ]] || fail "the upload never reached 150 MB"
kill -9 "$SERVER"; wait "$SERVER" 2>/dev/null || true
wait "$CLIENT_PID" 2>/dev/null || true
scan "after kill -9 of the server"
serve
client resume 2>&1 | grep -q "resuming at" || fail "the upload did not resume"
client get "server-$MARK.bin" "$EXPORT/server.bin" || fail "download"
cmp -s "$UPSRC" "$EXPORT/server.bin" || fail "downloaded file differs"
client range "server-$MARK.bin" 123456789 123500000 "$EXPORT/range.bin" || fail "range download"
cmp -s "$EXPORT/range.bin" <(tail -c +123456790 "$UPSRC" | head -c 43212) || fail "range download differs"
client check | grep -q '^ok:' || fail "the records do not match the sealed state"

step "post-quantum device keys: init, enroll, device unlock, anchor, revoke"
# The device name carries $MARK (must stay hidden inside vault.roster) and its
# keyfile passphrase carries $DMARK (must never appear on disk or in server RAM).
k "$DATA" --password-fd 3 device init "$WORK/dev.key" --pub "$WORK/dev.pub" 3< <(line "$DPASS") > /dev/null 2>&1
if grep -qaF -e "$DMARK" -e "$MARK" "$WORK/dev.key"; then fail "device.key holds plaintext marker"; fi
ANCHOR=$(k "$DATA" --password-fd 3 device enroll "$WORK/dev.pub" --name "dev-$MARK" --url "$URL" --ca "$DATA/tls/ca.crt" 3< <(line "$PASS") 2>/dev/null | grep -oE 'kero-anchor:v1:[^ ]+')
[[ -n "$ANCHOR" ]] || fail "enroll printed no first-contact anchor"
"$BIN" --data "$DATA" --state-dir "$WORK/seen-dev" "${LOCK[@]}" device anchor "$ANCHOR" > /dev/null
"$BIN" --data "$DATA" --state-dir "$WORK/seen-dev" "${LOCK[@]}" --device-key "$WORK/dev.key" --password-fd 3 \
  device list --url "$URL" --ca "$DATA/tls/ca.crt" 3< <(line "$DPASS") 2>/dev/null | grep -qF "dev-$MARK" || fail "PQ device unlock failed"
k "$DATA" --password-fd 3 device revoke "dev-$MARK" --url "$URL" --ca "$DATA/tls/ca.crt" 3< <(line "$PASS") > /dev/null 2>&1
if "$BIN" --data "$DATA" --state-dir "$WORK/seen-dev" "${LOCK[@]}" --device-key "$WORK/dev.key" --password-fd 3 \
  device list --url "$URL" --ca "$DATA/tls/ca.crt" 3< <(line "$DPASS") > /dev/null 2>&1; then
  fail "revoked device still unlocked"
fi
rm -f "$WORK/dev.key" "$WORK/dev.pub"

step "rotate recovery phrase against the running server (words must never reach the server)"
# The revoked device's refused unlock above started the server's back-off
# (one second after the first failure); let it pass so the rotation is not
# turned away with "too many attempts".
sleep 2
ROT_ERR="$WORK/rotate.err"
ROT_OUT=$(k "$DATA" --password-fd 3 recovery rotate --url "$URL" --ca "$DATA/tls/ca.crt" 3< <(line "$PASS") 2> "$ROT_ERR") ||
  { cat "$ROT_ERR" >&2; fail "remote recovery rotate failed"; }
rm -f "$ROT_ERR"
ROTATED_PHRASE=$(grep -oE '[0-9]+\. [a-z]+' <<<"$ROT_OUT" | awk '{ print $2 }' | tr '\n' ' ' | sed 's/ $//')
unset ROT_OUT
if [[ $(wc -w <<<"$ROTATED_PHRASE") -ne 24 ]]; then fail "rotated recovery phrase did not have 24 words"; fi
if [[ "$ROTATED_PHRASE" == "$(sed 's/ $//' <<<"$PHRASE")" ]]; then fail "rotated recovery phrase did not change"; fi

step "drop box: wrong guesses at the locked server are sealed; kerosene log --url ingests them"
# FORMAT.md 16: the locked server seals events under slot 7's public key and
# never holds the drop private key. The wrong proofs carry password marker
# bytes, which must not reach drop/.
kill "$SERVER"; wait "$SERVER" 2>/dev/null || true   # SIGTERM locks the vault
serve
GUESS="$(printf '%s%s' "$PMARK" "$PMARK" | head -c 32)"
for i in 1 2 3; do
  code=$(printf '%s' "$GUESS" | curl -s -o /dev/null -w '%{http_code}' --cacert "$DATA/tls/ca.crt" \
    -H 'x-kerosene: 1' -H 'content-type: application/octet-stream' --data-binary @- \
    "$URL/api/unlock/proof?target=password")
  [[ "$code" == 401 ]] || fail "wrong guess $i answered $code"
  sleep "$((1 << (i - 1))).4"
done
[[ -n "$(find "$DATA/drop" -type f 2>/dev/null)" ]] || fail "the locked server sealed nothing into drop/"
if grep -rqaF -e "$GUESS" -e "$PMARK" -e "$MARK" "$DATA/drop"; then fail "drop/ holds a guess or a marker"; fi
scan "drop box while locked"
LOG_OUT=$(k "$DATA" --password-fd 3 log --url "$URL" --ca "$DATA/tls/ca.crt" 3< <(line "$PASS") 2> "$WORK/log.err") \
  || fail "kerosene log --url failed"
grep -qE '[0-9]+ failed unlock attempts' <<<"$LOG_OUT" || fail "kerosene log --url shows no failed attempts"
grep -q "Warning: .* failed unlock attempts since your last unlock" "$WORK/log.err" || fail "kerosene log --url gave no warning"
grep -q "unlocked with password" <<<"$LOG_OUT" || fail "kerosene log --url shows no unlock"
[[ -z "$(find "$DATA/drop" -type f 2>/dev/null)" ]] || fail "drop/ not emptied by kerosene log --url"
unset LOG_OUT
DROP_SECRETS=$(client drop-secret 2>/dev/null) || fail "could not derive the drop key for the memory scan"
[[ $(wc -w <<<"$DROP_SECRETS") -eq 3 ]] || fail "drop-secret printed no keys"

step "locked background drop upload: drop/blobs/ and locked server RAM hold no marker or file key"
k "$DATA" --password-fd 3 device init "$WORK/uploader.key" --pub "$WORK/uploader.pub" 3< <(line "$DPASS") > /dev/null 2>&1
k "$DATA" --password-fd 3 device enroll "$WORK/uploader.pub" --role uploader --name "up-$MARK" \
  --url "$URL" --ca "$DATA/tls/ca.crt" 3< <(line "$PASS") > /dev/null 2>&1 || fail "uploader enroll failed"
kill "$SERVER"; wait "$SERVER" 2>/dev/null || true   # SIGTERM locks the vault
serve
DROP_FILE_KEYS=$("$DROP_CANARY_BIN" --url "$URL" --ca "$DATA/tls/ca.crt" \
  --header "$DATA/vault.header" --keyfile "$WORK/uploader.key" \
  --passphrase-fd 3 --marker "$MARK" 3< <(line "$DPASS")) || fail "locked drop upload failed"
[[ $(wc -w <<<"$DROP_FILE_KEYS") -eq 2 ]] || fail "drop_canary did not print 2 file keys"
[[ -n "$(find "$DATA/drop" -maxdepth 1 -type f 2>/dev/null)" ]] || fail "no kind-2 item stored in drop/"
[[ "$(find "$DATA/drop/blobs" -type f 2>/dev/null | wc -l)" -eq 2 ]] || fail "expected 2 encrypted blobs in drop/blobs/"
scan "locked drop upload (drop/ and drop/blobs/)"
set +e
locked_memout=$(MARKERS="$MARK $PMARK $DMARK" PHRASE_WORDS="$ROTATED_PHRASE" HEX_MARKERS="$DROP_FILE_KEYS $DROP_SECRETS" "$PY" -I tools/memscan.py "$SERVER")
locked_memrc=$?
set -e
echo "locked server: $locked_memout"
case $locked_memrc in
  0) LOCKED_MEM_STATUS="scanned" ;;
  1) fail "the locked server's memory holds a marker or file key" ; LOCKED_MEM_STATUS="scanned" ;;
  *) LOCKED_MEM_STATUS="skipped (not permitted; run as root)" ;;
esac
LOG_UP=$(k "$DATA" --password-fd 3 log --url "$URL" --ca "$DATA/tls/ca.crt" 3< <(line "$PASS") 2>/dev/null) \
  || fail "kerosene log --url failed to ingest background upload"
grep -q "ingested 1 locked upload" <<<"$LOG_UP" || fail "log did not report ingested locked upload"
[[ -z "$(find "$DATA/drop" -maxdepth 1 -type f 2>/dev/null)" ]] || fail "drop/ not emptied after kind-2 ingest"
[[ -z "$(find "$DATA/drop/blobs" -type f 2>/dev/null)" ]] || fail "drop/blobs/ not emptied after kind-2 ingest"
unset LOG_UP
k "$DATA" --password-fd 3 device revoke "up-$MARK" --url "$URL" --ca "$DATA/tls/ca.crt" 3< <(line "$PASS") > /dev/null 2>&1 || fail "uploader revoke failed"
rm -f "$WORK/uploader.key" "$WORK/uploader.pub"

step "the running, unlocked server's memory: no contents, names, password, recovery words, drop key or file keys"
# The server never holds plaintext, a name, the password or any
# rotated recovery words, even while unlocked and serving: its whole address
# space is searched.
set +e
# HEX_MARKERS: the drop key's X25519 secret and ML-KEM seed, the master
# key (FORMAT.md 16.1), and the background upload's FileKeys.
memout=$(MARKERS="$MARK $PMARK $DMARK" PHRASE_WORDS="$ROTATED_PHRASE" HEX_MARKERS="$DROP_FILE_KEYS $DROP_SECRETS" "$PY" -I tools/memscan.py "$SERVER")
memrc=$?
set -e
echo "$memout"
case $memrc in
  0) MEMORY_STATUS="scanned" ;;
  1) fail "the server's memory holds a marker" ; MEMORY_STATUS="scanned" ;;
  *) MEMORY_STATUS="skipped (not permitted; run as root)" ;;
esac
if [[ "${CANARY_PLANT:-0}" == 1 && $memrc == 0 ]]; then
  # Self-test: the scanner must find a marker in a process that holds one.
  bash -c 'held="$1"; while :; do sleep 1; done' _ "$MARK" & PLANTED=$!
  sleep 0.2
  MARKERS="$MARK" "$PY" -I tools/memscan.py "$PLANTED" > /dev/null && fail "memscan missed a planted marker" || true
  kill "$PLANTED" 2>/dev/null || true
fi
rm -f "$EXPORT"/* "$WORK/client.json"
kill "$SERVER"; wait "$SERVER" 2>/dev/null || true   # SIGTERM locks the vault

step "browser setup mode: setup code and password never leak to logs, disk, server RAM or swap"
SETUP_PORT=18446
SETUP_URL="https://localhost:$SETUP_PORT"
SETUP_LOG="$WORK/setup-serve.log"
"$BIN" --data "$SETUP_DATA" "${LOCK[@]}" serve --listen 127.0.0.1:$SETUP_PORT > "$SETUP_LOG" 2>&1 &
SERVER=$!
for _ in $(seq 1 100); do
  curl -s --cacert "$SETUP_DATA/tls/ca.crt" "$SETUP_URL/api/status" > /dev/null 2>&1 && break
  sleep 0.1
done
SETUP_CODE=$(k "$SETUP_DATA" setup-code --url "$SETUP_URL" 2>/dev/null | awk '$1 == "Setup" && $2 == "code:" { print $3; exit }')
[[ -n "$SETUP_CODE" ]] || fail "setup-code printed no code"
if grep -qaF "$SETUP_CODE" "$SETUP_LOG"; then fail "setup code leaked into server log"; fi
SETUP_HTTP=$("$SETUP_CANARY_BIN" --code-fd 3 --password-fd 4 3< <(line "$SETUP_CODE") 4< <(line "$SETUP_PASS") \
  | curl -s -o /dev/null -w '%{http_code}' --cacert "$SETUP_DATA/tls/ca.crt" \
      -H 'x-kerosene: 1' -H 'content-type: application/octet-stream' --data-binary @- "$SETUP_URL/api/setup")
[[ "$SETUP_HTTP" == 200 ]] || fail "POST /api/setup answered $SETUP_HTTP"
[[ ! -e "$SETUP_DATA/setup-code" ]] || fail "setup-code file was not removed after setup"
AFTER_HTTP=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$SETUP_DATA/tls/ca.crt" \
  -H 'x-kerosene: 1' -H 'content-type: application/octet-stream' --data-binary '0123456789abcdef' "$SETUP_URL/api/setup/check")
[[ "$AFTER_HTTP" == 404 ]] || fail "POST /api/setup/check after setup answered $AFTER_HTTP (expected 404)"
set +e
setup_memout=$(MARKERS="$SMARK $SETUP_CODE" "$PY" -I tools/memscan.py "$SERVER")
setup_memrc=$?
set -e
echo "setup server: $setup_memout"
if [[ $setup_memrc -eq 1 ]]; then
  fail "the server's memory holds the setup password or setup code after setup"
fi
kill "$SERVER"; wait "$SERVER" 2>/dev/null || true
SERVER=""
if grep -qaF -e "$SETUP_CODE" -e "$SMARK" "$SETUP_LOG"; then fail "setup server log holds code or password"; fi
k "$SETUP_DATA" --password-fd 3 verify --quick 3< <(line "$SETUP_PASS") | tail -1 | grep -q OK || fail "CLI verify failed on browser-setup vault"
scan "after browser setup"

step "final scan"
if [[ "${CANARY_PLANT:-0}" == 1 ]]; then
  # Self-test of the scanner: this run must FAIL.
  printf '%s' "$MARK" > "$DATA/blobs/planted"
fi
scan "final"
rm -f "$WORK/recovery.txt"
# Verify old recovery phrase no longer works and the rotated one does.
if k "$DATA" --password-fd 3 --new-password-fd 4 change-password --recovery 3< <(line "$PHRASE") 4< <(line "$NEWPASS") > /dev/null 2>&1; then
  fail "old recovery phrase still opened vault after rotation"
fi
k "$DATA" --password-fd 3 --new-password-fd 4 change-password --recovery 3< <(line "$ROTATED_PHRASE") 4< <(line "$PASS") > /dev/null 2>&1 || fail "rotated recovery phrase failed to open vault"
# The canary vault also verifies through the CLI after the server's writes.
k "$DATA" --password-fd 3 verify --quick 3< <(line "$PASS") | tail -1 | grep -q OK || fail "verify after the server steps"

if ((FAILED)); then
  echo; echo "canary: FAILED (inputs kept in $WORK)"
  exit 1
fi
if [[ "${CANARY_REQUIRE_MEMORY:-0}" == 1 && ( "$MEMORY_STATUS" != scanned || "$LOCKED_MEM_STATUS" != scanned ) ]]; then
  echo; echo "canary: FAILED: the server's memory must be scanned (CANARY_REQUIRE_MEMORY=1) but was unlocked=$MEMORY_STATUS locked=$LOCKED_MEM_STATUS"
  exit 1
fi
if [[ "${CANARY_REQUIRE_SWAP:-0}" == 1 && "$SWAP_STATUS" != scanned ]]; then
  echo; echo "canary: FAILED: swap must be scanned (CANARY_REQUIRE_SWAP=1) but was $SWAP_STATUS"
  exit 1
fi
rm -rf "$WORK"
echo; echo "canary: PASS (locked server memory: $LOCKED_MEM_STATUS; unlocked server memory: $MEMORY_STATUS)"
