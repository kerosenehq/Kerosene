#!/usr/bin/env bash
# Crash-recovery stress test: import ~100 GB, kill -9 mid-import, resume, verify.
#
# Few machines have room for 100 GB of source plus a 100 GB vault, so most
# of the source is sparse files: they read back as zeros without using
# disk, while every byte written to the vault is real ciphertext. 2 GiB of
# real random data and 20,000 small random files sit alongside them.
# Everything is deleted at the end.
set -euo pipefail
cd "$(dirname "$0")/.."

SPARSE_GIB="${SPARSE_GIB:-92}"
KILL_AT_GB="${KILL_AT_GB:-50}"
cargo build --release -q -p kerosene
BIN="$PWD/target/release/kerosene"
W="$PWD/target/big"
rm -rf "$W"
mkdir -p "$W/src/sparse" "$W/src/random" "$W/src/small"
PASS="big import test password"
k() { "$BIN" --data "$W/data" --allow-unlocked-memory --password-fd 3 "$@" 3< <(printf '%s\n' "$PASS"); }
gb() { awk -v b="$1" 'BEGIN { printf "%.2f", b / 1e9 }'; }
ts() { date +%s.%N; }
since() { awk -v a="$1" -v b="$(ts)" 'BEGIN { printf "%.1f", b - a }'; }

echo "== source"
for i in $(seq -w 1 "$SPARSE_GIB"); do truncate -s 1G "$W/src/sparse/part-$i.bin"; done
head -c 1G /dev/urandom > "$W/src/random/r1.bin"
head -c 1G /dev/urandom > "$W/src/random/r2.bin"
python3 -I - "$W/src/small" <<'PY'
import os, sys, random
root = sys.argv[1]
rnd = random.Random(1)
for d in range(200):
    os.makedirs(f"{root}/d{d:03}", exist_ok=True)
    for f in range(100):
        with open(f"{root}/d{d:03}/f{f:03}.bin", "wb") as fh:
            fh.write(os.urandom(rnd.randint(0, 100_000)))
PY
SRC_BYTES=$(du -sb --apparent-size "$W/src" | cut -f1)
SRC_FILES=$(find "$W/src" -type f | wc -l)
echo "source: $SRC_FILES files, $(gb "$SRC_BYTES") GB apparent, $(du -sh "$W/src" | cut -f1) on disk"

echo "== init"
k init > /dev/null 2>&1

echo "== import, killed with SIGKILL once the vault passes $KILL_AT_GB GB"
t0=$(ts)
"$BIN" --data "$W/data" --allow-unlocked-memory --password-fd 3 import "$W/src" 3< <(printf '%s\n' "$PASS") > "$W/import1.log" 2>&1 &
PID=$!
while kill -0 "$PID" 2>/dev/null; do
  used=$(du -sb "$W/data/blobs" | cut -f1)
  ((used >= KILL_AT_GB * 1000000000)) && break
  sleep 2
done
kill -9 "$PID" 2>/dev/null || true
wait "$PID" 2>/dev/null || true
t_kill=$(since "$t0")
stag=$(du -sb "$W/data/staging" | cut -f1)
echo "killed after ${t_kill} s with $(gb "$(du -sb "$W/data/blobs" | cut -f1)") GB in blobs/, $(gb "$stag") GB in staging/"

echo "== resume"
t1=$(ts)
k import "$W/src" 2>&1 | tee "$W/import2.log"
t_resume=$(since "$t1")

echo "== verify (full: every chunk of every file decrypted and authenticated)"
t2=$(ts)
k verify 2>&1 | tee "$W/verify.log"
t_verify=$(since "$t2")

echo "== summary"
VAULT_BYTES=$(du -sb "$W/data" | cut -f1)
echo "source:  $SRC_FILES files, $(gb "$SRC_BYTES") GB"
echo "vault:   $(gb "$VAULT_BYTES") GB on disk, $(find "$W/data/blobs" -type f | wc -l) blobs"
echo "import:  ${t_kill} s until kill, ${t_resume} s to resume and finish"
echo "verify:  ${t_verify} s"
grep -q '^OK$' "$W/verify.log" && echo "RESULT: verify passed" || { echo "RESULT: verify FAILED"; exit 1; }

if [[ "${KEEP:-0}" != 1 ]]; then rm -rf "$W"; echo "(deleted $W)"; fi
