#!/usr/bin/env bash
# Full verification suite. Fails on the first error.
#   tools/check.sh          tests, lints, wasm build, vectors, advisories
#   tools/check.sh --fuzz   also fuzz each target for FUZZ_SECONDS (default 60)
#   --no-canary             skip the canary (CI runs it separately, as root)
#   --ui                    also run the end-to-end UI tours and the browser
#                           tampered-server test in headless Chromium, and
#                           kerosene media against a live server
set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf '\n== %s\n' "$*"; }

step "web UI: install, key worker WebAssembly, type-check, build (embedded by kerosene-server)"
npm --prefix web ci --no-audit --no-fund
npm --prefix web run check
npm --prefix web run build
python3 -I tools/npm_audit.py

step "format"
cargo fmt --all --check

step "clippy"
cargo clippy --workspace --all-targets -- -D warnings

step "tests"
cargo test --workspace

step "wasm32 build of kerosene-crypto"
cargo build -p kerosene-crypto --target wasm32-unknown-unknown --release

step "wasm32 build of kerosene-wasm (shipped and self-test features)"
cargo build -p kerosene-wasm --target wasm32-unknown-unknown --release
cargo build -p kerosene-wasm --target wasm32-unknown-unknown --release --features selftest
cargo clippy -p kerosene-wasm --target wasm32-unknown-unknown --features selftest -- -D warnings
step "wasm32 build of kerosene-probe (the media worker's parsers)"
cargo build -p kerosene-probe --target wasm32-unknown-unknown --release
cargo clippy -p kerosene-probe --target wasm32-unknown-unknown -- -D warnings
step "the extension's ML-DSA-65 / ML-DSA-87 verifier (mldsa-native, WebAssembly) against AWS-LC"
cargo build --release -q -p kerosene-release
extension/verifier/build.sh target > /dev/null
node tools/ext_verifier_test.mjs target/mldsa_verify.wasm target/release/kerosene-release target/ext-verifier-test
step "mutated media through the shipped kerosene-probe WebAssembly"
node tools/probe_fuzz.mjs 20000

step "independent check of test vectors against docs/FORMAT.md"
python3 -I tools/verify_vectors.py
node tools/drop_wasm_vectors.mjs
node tools/backup_wasm_vectors.mjs

step "CLI recovery phrase rotation (offline, --device, busy, --url)"
tools/recovery_cli_test.sh

step "CLI activity log and drop box (offline, --url, busy)"
tools/log_cli_test.sh

step "CLI file versions (import --replace, restore, delete, settings, export --versions, --url)"
tools/versions_cli_test.sh

step "CLI signed online backups (offline, tampering, scheduled, restore)"
tools/backup_cli_test.sh

step "installer script (LAN detection, startup wait, output parsing)"
tools/install_sh_test.sh

step "the canary's memory scanner"
python3 -I tools/memscan_test.py

step "advisories"
cargo audit -q
cargo audit -q --file crates/kerosene-crypto/fuzz/Cargo.lock
cargo audit -q --file crates/kerosene-media/fuzz/Cargo.lock
cargo audit -q --file crates/kerosene-probe/fuzz/Cargo.lock

if [[ " $* " != *" --no-canary "* ]]; then
  step "canary: no plaintext on disk"
  tools/canary.sh
fi

if [[ " $* " == *" --ui "* ]]; then
  step "end-to-end UI tour"
  tools/ui/run.sh
  step "kerosene media against a live server"
  tools/media_test.sh
fi

if [[ " $* " == *" --fuzz "* ]]; then
  step "fuzz every target for ${FUZZ_SECONDS:-60}s"
  tools/fuzz.sh
fi

step "all checks passed"
