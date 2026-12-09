#!/usr/bin/env bash
# End-to-end CLI test for signed online backups (FORMAT.md section 17):
#   - offline `kerosene backup DEST` writes a signed generation under DEST/snapshots/N
#   - `kerosene backup verify DEST` and `--deep` pass
#   - tampering is caught: changed manifest, half-valid signature (Ed25519 or ML-DSA),
#     swapped header, missing blob, truncated blob, corrupted blob chunk (--deep),
#     and older generation passed off as newest (rollback)
#   - running server with --backup-dir / --backup-every:
#     * backup during a concurrent upload is consistent
#     * scheduled backup writes unsigned manifest, unlock signs it
#     * `kerosene backup DEST --url URL` pulls a signed backup over HTTPS
#     * `kerosene restore DEST/snapshots/N NEWDIR` refuses older without --allow-older,
#       restores with --allow-older, verifies, and serves cleanly
#     * activity log records backup taken & signed
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release -q -p kerosene
BIN="$PWD/target/release/kerosene"
W="$PWD/target/backup-cli-test"
rm -rf "$W"
mkdir -p "$W/src" "$W/src2" "$W/big"
DATA="$W/data"
STATE="$W/seen"
BKP="$W/bkp"
PIDFILE="$W/server.pid"
PIDFILE2="$W/server2.pid"
PASS="backup cli test password"

cleanup() {
  for pf in "$PIDFILE" "$PIDFILE2"; do
    if [[ -f "$pf" ]]; then
      local pid
      pid=$(cat "$pf" 2>/dev/null || true)
      if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
      fi
    fi
  done
}
trap cleanup EXIT

k() { "$BIN" --data "$DATA" --state-dir "$STATE" --allow-unlocked-memory "$@"; }
line() { printf '%s\n' "$1"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
pw() { k --password-fd 3 "$@" 3< <(line "$PASS"); }

echo "- init vault, import files, offline signed backup + verify (--deep)"
k --password-fd 3 init 3< <(line "$PASS") > /dev/null 2>&1
printf 'alpha file contents\n' > "$W/src/alpha.txt"
dd if=/dev/urandom of="$W/src/blob.bin" bs=1024 count=200 status=none
pw import "$W/src" --into /Docs > /dev/null

out=$(pw backup "$BKP")
grep -q "signed" <<<"$out" || fail "offline backup did not report signed: $out"
GEN1=$(ls "$BKP/snapshots" | sort -n | tail -1)
[[ -n "$GEN1" && -f "$BKP/snapshots/$GEN1/manifest" && -f "$BKP/snapshots/$GEN1/manifest.sig" ]] || fail "missing snapshot files in $BKP/snapshots"

out=$(pw backup verify "$BKP")
grep -q "newest #$GEN1" <<<"$out" || fail "backup verify failed: $out"
out=$(pw backup verify "$BKP" --deep)
grep -q "authenticated (deep)" <<<"$out" || fail "backup verify --deep failed: $out"

echo "- second generation after change, then tampering checks"
printf 'beta second generation\n' > "$W/src2/beta.txt"
pw import "$W/src2" --into /Docs > /dev/null
pw backup "$BKP" > /dev/null
GEN2=$(ls "$BKP/snapshots" | sort -n | tail -1)
[[ "$GEN2" -gt "$GEN1" ]] || fail "expected GEN2 ($GEN2) > GEN1 ($GEN1)"
pw backup verify "$BKP" --deep > /dev/null

# Helper to verify a tampered copy must fail
must_fail() {
  local label="$1"
  shift
  if out=$(pw backup verify "$@" 2>&1); then
    fail "$label unexpectedly succeeded: $out"
  fi
}

# 1. Changed manifest byte
cp -a "$BKP" "$W/t-manifest"
python3 - "$W/t-manifest/snapshots/$GEN2/manifest" <<'PY'
import sys
p = sys.argv[1]
b = bytearray(open(p, 'rb').read())
b[20] ^= 0x01
open(p, 'wb').write(b)
PY
must_fail "changed manifest" "$W/t-manifest"

# 2. Half-valid signature: Ed25519 flipped (byte 0)
cp -a "$BKP" "$W/t-sig-ed"
python3 - "$W/t-sig-ed/snapshots/$GEN2/manifest.sig" <<'PY'
import sys
p = sys.argv[1]
b = bytearray(open(p, 'rb').read())
b[0] ^= 0x01
open(p, 'wb').write(b)
PY
must_fail "half-valid signature (Ed25519 flipped)" "$W/t-sig-ed"

# 3. Half-valid signature: ML-DSA flipped (byte 64)
cp -a "$BKP" "$W/t-sig-mldsa"
python3 - "$W/t-sig-mldsa/snapshots/$GEN2/manifest.sig" <<'PY'
import sys
p = sys.argv[1]
b = bytearray(open(p, 'rb').read())
b[64] ^= 0x01
open(p, 'wb').write(b)
PY
must_fail "half-valid signature (ML-DSA flipped)" "$W/t-sig-mldsa"

# 4. Swapped header from another vault
"$BIN" --data "$W/other-vault" --state-dir "$W/seen-other" --allow-unlocked-memory --password-fd 3 init 3< <(line "$PASS") > /dev/null 2>&1
cp -a "$BKP" "$W/t-header"
cp "$W/other-vault/vault.header" "$W/t-header/snapshots/$GEN2/vault.header"
must_fail "swapped header" "$W/t-header"

# 5. Missing blob
cp -a "$BKP" "$W/t-missing"
FIRST_BLOB=$(find "$W/t-missing/blobs" -type f | head -1)
rm -f "$FIRST_BLOB"
must_fail "missing blob" "$W/t-missing"

# 6. Truncated blob
cp -a "$BKP" "$W/t-trunc"
FIRST_BLOB=$(find "$W/t-trunc/blobs" -type f | head -1)
truncate -s -10 "$FIRST_BLOB"
must_fail "truncated blob" "$W/t-trunc"

# 7. Corrupted blob chunk (same length, caught by --deep)
cp -a "$BKP" "$W/t-corrupt"
FIRST_BLOB=$(find "$W/t-corrupt/blobs" -type f | head -1)
python3 - "$FIRST_BLOB" <<'PY'
import sys
p = sys.argv[1]
b = bytearray(open(p, 'rb').read())
b[-1] ^= 0x80
open(p, 'wb').write(b)
PY
must_fail "corrupted blob chunk (--deep)" "$W/t-corrupt" --deep

# 8. Older generation passed off as newest (rollback caught via seen.rs)
cp -a "$BKP" "$W/t-rollback"
rm -rf "$W/t-rollback/snapshots/$GEN2"
must_fail "older generation passed off as newest" "$W/t-rollback"
# With --allow-older, the older generation still verifies cleanly
pw backup verify "$W/t-rollback" --allow-older > /dev/null

echo "- restore: refuses older counter without --allow-older, succeeds with --allow-older"
if out=$(pw restore "$BKP/snapshots/$GEN1" "$W/restored-refused" 2>&1); then
  fail "restore of older generation without --allow-older succeeded: $out"
fi
pw restore "$BKP/snapshots/$GEN1" "$W/restored-old" --allow-older --deep > /dev/null
"$BIN" --data "$W/restored-old" --state-dir "$W/seen-restored" --allow-unlocked-memory --password-fd 3 verify --accept-older-state 3< <(line "$PASS") > /dev/null
"$BIN" --data "$W/restored-old" --state-dir "$W/seen-restored" --allow-unlocked-memory --password-fd 3 export "$W/exported-old" 3< <(line "$PASS") > /dev/null 2>&1
[[ -f "$W/exported-old/Files/Docs/src/alpha.txt" ]] || fail "restored older gen missing alpha.txt"
[[ ! -f "$W/exported-old/Files/Docs/src2/beta.txt" ]] || fail "restored older gen unexpectedly has beta.txt"

echo "- running server: concurrent upload + online backup, scheduled backup -> sign, remote pull, restore & serve"
PORT=18485
URL="https://localhost:$PORT"
SRV_BKP="$W/srv-bkp"
mkdir -p "$SRV_BKP"
"$BIN" --data "$DATA" --allow-unlocked-memory serve \
  --listen 127.0.0.1:$PORT \
  --backup-dir "$SRV_BKP" \
  --backup-every 2s \
  --backup-keep 5 > "$W/serve.log" 2>&1 &
echo $! > "$PIDFILE"
for _ in $(seq 1 80); do
  curl -s --cacert "$DATA/tls/ca.crt" "$URL/api/status" > /dev/null && break
  sleep 0.1
done
R=(--url "$URL" --ca "$DATA/tls/ca.crt")

# Concurrent upload + online backup (upload a 4 MB file while snapshot runs)
dd if=/dev/urandom of="$W/big/f1.bin" bs=1024 count=4096 status=none
e2ee() {
  local url="$1" ca="$2" st="$3"; shift 3
  python3 -I tools/e2ee_client.py --url "$url" --ca "$ca" --state "$st" --password-fd 3 "$@" 3< <(line "$PASS")
}
e2ee "$URL" "$DATA/tls/ca.crt" "$W/up1.json" start "$W/big/f1.bin" f1.bin &
IMP_PID=$!
sleep 0.1
pw backup "${R[@]}" > /dev/null
wait "$IMP_PID"
e2ee "$URL" "$DATA/tls/ca.crt" "$W/up1.json" resume > /dev/null 2>&1
BEFORE_SCHED=$(ls "$SRV_BKP/snapshots" | sort -n | tail -1)

# Make one more write so the scheduled backup creates a brand-new generation,
# then wait for the 2s scheduler to take an unsigned snapshot while unlocked.
printf 'trigger scheduled backup\n' > "$W/sched.txt"
e2ee "$URL" "$DATA/tls/ca.crt" "$W/up2.json" start "$W/sched.txt" sched.txt > /dev/null 2>&1
e2ee "$URL" "$DATA/tls/ca.crt" "$W/up2.json" resume > /dev/null 2>&1
NEWEST=""
for _ in $(seq 1 50); do
  cand=$(ls "$SRV_BKP/snapshots" 2>/dev/null | sort -n | tail -1 || true)
  if [[ -n "$cand" && "$cand" -gt "${BEFORE_SCHED:-0}" && -f "$SRV_BKP/snapshots/$cand/manifest" ]]; then
    NEWEST="$cand"
    break
  fi
  sleep 0.2
done
[[ -n "$NEWEST" ]] || fail "scheduled backup did not create a new snapshot after $BEFORE_SCHED"
[[ ! -f "$SRV_BKP/snapshots/$NEWEST/manifest.sig" ]] || fail "scheduled snapshot was unexpectedly already signed"
# Running `kerosene backup --url` verifies and signs the pending scheduled manifest
out=$(pw backup "${R[@]}")
[[ -f "$SRV_BKP/snapshots/$NEWEST/manifest.sig" ]] || fail "scheduled snapshot was not signed: $out"
pw backup verify "$SRV_BKP" --deep > /dev/null

# Activity log records backup events (ingests drop items, advancing seq)
log_out=$(pw log "${R[@]}" --limit 50)
grep -qi "backup snapshot" <<<"$log_out" || fail "activity log missing backup events: $log_out"

# Remote pull into a fresh local destination at the newest state
PULL="$W/pull-bkp"
out=$(pw backup "$PULL" "${R[@]}")
grep -q "signed" <<<"$out" || fail "remote pull backup did not sign: $out"
pw backup verify "$PULL" --deep > /dev/null
PULL_NEWEST=$(ls "$PULL/snapshots" | sort -n | tail -1)

# Stop primary server, restore newest snapshot (without --allow-older!) into a new dir and serve it
kill "$(cat "$PIDFILE")"
wait "$(cat "$PIDFILE")" 2>/dev/null || true
rm -f "$PIDFILE"

RESTORED="$W/restored-new"
pw restore "$PULL/snapshots/$PULL_NEWEST" "$RESTORED" --deep > /dev/null
PORT2=18486
"$BIN" --data "$RESTORED" --allow-unlocked-memory serve --listen 127.0.0.1:$PORT2 > "$W/serve2.log" 2>&1 &
echo $! > "$PIDFILE2"
for _ in $(seq 1 80); do
  curl -s --cacert "$RESTORED/tls/ca.crt" "https://localhost:$PORT2/api/status" > /dev/null && break
  sleep 0.1
done
e2ee "https://localhost:$PORT2" "$RESTORED/tls/ca.crt" "$W/restored-check.json" get sched.txt "$W/got-sched.txt"
cmp -s "$W/sched.txt" "$W/got-sched.txt" || fail "restored server returned wrong bytes for sched.txt"
printf 'post-restore write\n' > "$W/after.txt"
e2ee "https://localhost:$PORT2" "$RESTORED/tls/ca.crt" "$W/up3.json" start "$W/after.txt" after.txt > /dev/null 2>&1
e2ee "https://localhost:$PORT2" "$RESTORED/tls/ca.crt" "$W/up3.json" resume > /dev/null 2>&1

cleanup
rm -rf "$W"
echo "PASS: CLI backups (offline, tampering, concurrent, scheduled+sign, pull, restore+serve)"
