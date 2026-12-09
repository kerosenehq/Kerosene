#!/usr/bin/env bash
# Runs every fuzz target of kerosene-crypto, kerosene-media and kerosene-probe
# for FUZZ_SECONDS (default 60) each, FUZZ_JOBS (default: one per CPU) at a time.
# Each crate's targets are built once, then the binaries run side by side.
# Corpora grow in crates/*/fuzz/corpus/<target>; a crash fails the run and
# prints that target's log. Needs a nightly toolchain and cargo-fuzz.
set -euo pipefail
cd "$(dirname "$0")/.."

secs="${FUZZ_SECONDS:-60}"
jobs="${FUZZ_JOBS:-$(nproc)}"
# Build for this machine's own target: a prebuilt cargo-fuzz (a musl binary
# in CI) would otherwise default to its own triple.
host=$(rustc +nightly -vV | sed -n 's/^host: //p')
logs="$PWD/target/fuzz-logs"
rm -rf "$logs"
mkdir -p "$logs"

runs=()
for crate in kerosene-crypto kerosene-media kerosene-probe; do
  dir="$PWD/crates/$crate/fuzz"
  echo "== build $crate fuzz targets"
  (cd "crates/$crate" && cargo +nightly fuzz build --target "$host")
  for t in $(cd "crates/$crate" && cargo +nightly fuzz list); do
    mkdir -p "$dir/corpus/$t"
    runs+=("$crate $dir $t")
  done
done

run_one() {
  local crate=$1 dir=$2 t=$3 secs=$4 host=$5 logs=$6
  local seeds=()
  [[ -d "$dir/seeds/$t" ]] && seeds=("$dir/seeds/$t")
  local log="$logs/$crate-$t.log"
  if (cd "$dir" && "target/$host/release/$t" "corpus/$t" "${seeds[@]}" \
      -max_total_time="$secs" -max_len=200000 -artifact_prefix="artifacts/$t/" > "$log" 2>&1); then
    echo "ok   $crate/$t ($(grep -o 'cov: [0-9]*' "$log" | tail -1))"
  else
    echo "FAIL $crate/$t"
    cat "$log"
    return 1
  fi
}
export -f run_one

echo "== fuzz ${#runs[@]} targets for ${secs}s each, $jobs at a time"
for r in "${runs[@]}"; do
  read -r crate dir t <<< "$r"
  mkdir -p "$dir/artifacts/$t"
  printf '%s\0%s\0%s\0' "$crate" "$dir" "$t"
done | xargs -0 -n 3 -P "$jobs" bash -c 'run_one "$0" "$1" "$2" '"$secs $host '$logs'"
