#!/usr/bin/env bash
# Builds mldsa_verify.wasm (ML-DSA-65 + ML-DSA-87) from the vendored
# mldsa-native with clang and rustc's own lld. Output: $1 (default: this dir).
set -euo pipefail
out="$(realpath -m "${1:-$(dirname "$0")}")/mldsa_verify.wasm"
cd "$(dirname "$0")"
lld=$(ls "$(rustc --print sysroot)"/lib/rustlib/*/bin/rust-lld | head -1)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
clang --target=wasm32-unknown-unknown -O2 -ffreestanding -nostdlib -fno-builtin-memcpy -fno-builtin-memset \
  -fvisibility=hidden -DMLD_CONFIG_FILE='"kerosene_mldsa_config.h"' -I. -I../../vendor -Iinclude -Wall -Werror -c verify.c -o "$tmp/verify.o"
"$lld" -flavor wasm --no-entry --strip-all --export-dynamic -z stack-size=262144 --initial-memory=4194304 \
  "$tmp/verify.o" -o "$out"
echo "$out: $(stat -c %s "$out") bytes"
