#!/usr/bin/env bash
# Builds Kerosene Verify for Firefox from source: compiles the verifier
# WebAssembly, builds the extension folder, and packs it into a zip with
# fixed file timestamps, so the same sources give the same zip contents.
#   tools/build_firefox_addon.sh [OUT_DIR]     (default: target/firefox-addon)
# Needs bash, python3, clang with the wasm32 target, and rustc (its bundled
# rust-lld links the wasm). Tested with clang 23.1.5 and rustc 1.99.1; other
# versions may give different wasm bytes.
set -euo pipefail
cd "$(dirname "$0")/.."

OUT="$(realpath -m "${1:-target/firefox-addon}")"
rm -rf "$OUT"
mkdir -p "$OUT"

tools/build_extension.sh extension/release-public.json "$OUT/ext" > /dev/null
python3 -I - "$OUT/ext/firefox" "$OUT/kerosene-verify-firefox.zip" <<'PY'
import os, sys, zipfile
src, out = sys.argv[1:]
files = []
for dirpath, _, names in os.walk(src):
    for name in names:
        full = os.path.join(dirpath, name)
        files.append((os.path.relpath(full, src), full))
with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for rel, full in sorted(files):
        info = zipfile.ZipInfo(rel, date_time=(1980, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        with open(full, "rb") as f:
            zf.writestr(info, f.read())
PY
echo "wasm: $(sha256sum "$OUT/ext/firefox/mldsa_verify.wasm" | cut -c1-64)"
echo "zip:  $OUT/kerosene-verify-firefox.zip"
