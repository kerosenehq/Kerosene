#!/usr/bin/env bash
# 100,000-photo timeline stress test: generated JPEGs imported into
# Photos by the CLI, thumbnails made by `kerosene media` against the
# running server, then tools/ui/photos_scroll.mjs in headless Chromium.
#   tools/photos_big.sh populate   build target/photos-big (keeps it)
#   tools/photos_big.sh scroll N   serve it and run the scroll N times
# Heavy: populate uses MEDIA_WORKERS (default 2) worker processes. The
# scroll needs an idle machine to mean anything.
set -euo pipefail
cd "$(dirname "$0")/.."
W="$PWD/target/photos-big"
B="$PWD/target/release/kerosene"
PASS="big photos password"
COUNT="${COUNT:-100000}"
PORT=18498
k() { "$B" --data "$W/v" --allow-unlocked-memory --state-dir "$W/state" --password-fd 3 "$@" 3< <(printf '%s\n' "$PASS"); }
serve() {
  "$B" --data "$W/v" --allow-unlocked-memory serve --listen "127.0.0.1:$PORT" --idle-lock 600 > "$W/serve.log" 2>&1 &
  echo $! > "$W/server.pid"
  trap 'kill "$(cat "$W/server.pid")" 2>/dev/null || true' EXIT
  for _ in $(seq 1 100); do curl -sk "https://localhost:$PORT/api/status" > /dev/null && return; sleep 0.1; done
  echo "server did not start"; exit 1
}
case "${1:-}" in
  populate)
    cargo build --release -q -p kerosene
    cargo build --release -q -p kerosene-media --features heif,video,raw --bin kerosene-media-worker
    cargo build --release -q -p kerosene-media --example sample_jpeg
    rm -rf "$W"
    mkdir -p "$W"
    t=$(date +%s)
    target/release/examples/sample_jpeg --many "$W/src" "$COUNT" 480 360
    echo "generated $COUNT JPEGs in $(( $(date +%s) - t )) s, $(du -sh "$W/src" | cut -f1)"
    k init > /dev/null 2>&1
    t=$(date +%s)
    k import --photos "$W/src" | tail -3
    echo "import: $(( $(date +%s) - t )) s"
    rm -rf "$W/src"
    serve
    t=$(date +%s)
    k media --url "https://localhost:$PORT" --worker target/release/kerosene-media-worker --workers "${MEDIA_WORKERS:-2}"
    echo "kerosene media: $(( $(date +%s) - t )) s; vault $(du -sh "$W/v" | cut -f1)"
    ;;
  scroll)
    serve
    for i in $(seq 1 "${2:-1}"); do
      node tools/ui/photos_scroll.mjs "https://localhost:$PORT" "$PASS" "$W/scroll-$i.png"
    done
    ;;
  *)
    echo "usage: $0 populate | scroll [runs]"
    exit 2
    ;;
esac
