#!/usr/bin/env bash
# kerosene media against a live server: photos and videos imported by the
# CLI wait for thumbnails; `kerosene media` (a client with the password,
# decoding in the sandboxed kerosene-media-worker) makes them; a second run
# finds nothing left; verify passes with the server stopped.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --release -q -p kerosene
cargo build --release -q -p kerosene-media --features heif,video,raw --bin kerosene-media-worker
cargo build --release -q -p kerosene-media --example sample_jpeg --example sample_dng
H264=libopenh264
# grep -q would close the pipe early, which pipefail calls a failure.
encoders=$(ffmpeg -hide_banner -encoders 2>/dev/null || true)
grep -q libx264 <<<"$encoders" && H264=libx264
W="$PWD/target/media-test"
rm -rf "$W"
mkdir -p "$W/in"
B="$PWD/target/release/kerosene"
PASS="media test password"
target/release/examples/sample_jpeg "$W/in/IMG_1.jpg" "2024:05:01 12:00:00" 2400 1600 6 1
target/release/examples/sample_dng "$W/in/DSC_2.dng" "2023:02:03 04:05:06" Kerosene
ffmpeg -loglevel error -f lavfi -i testsrc2=size=1280x720 -frames:v 1 "$W/in/screen.png"
ffmpeg -loglevel error -f lavfi -i testsrc=size=900x1200 -frames:v 1 "$W/in/scan.tiff"
ffmpeg -loglevel error -f lavfi -i testsrc=duration=3:size=640x360:rate=15 -pix_fmt yuv420p -c:v "$H264" \
  -metadata creation_time=2022-08-09T10:11:12Z "$W/in/clip.mp4"
# A codec Chromium cannot play (MPEG-4 Part 2): only kerosene media can.
ffmpeg -loglevel error -f lavfi -i testsrc=duration=2:size=320x240:rate=15 -c:v mpeg4 "$W/in/old.mp4"
"$B" --data "$W/v" --allow-unlocked-memory --password-fd 3 init 3< <(printf '%s\n' "$PASS") > /dev/null 2>&1
"$B" --data "$W/v" --allow-unlocked-memory --password-fd 3 import --photos "$W/in" 3< <(printf '%s\n' "$PASS") > /dev/null
"$B" --data "$W/v" --allow-unlocked-memory serve --listen 127.0.0.1:18496 > "$W/serve.log" 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null || true; wait $SERVER 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do curl -sk https://localhost:18496/api/status > /dev/null && break; sleep 0.1; done
run() {
  "$B" --data "$W/v" --allow-unlocked-memory --state-dir "$W/state" --password-fd 3 \
    media --url https://localhost:18496 --worker target/release/kerosene-media-worker 3< <(printf '%s\n' "$PASS")
}
first=$(run)
echo "first run:  $first"
grep -q '^6 waiting: 6 made, 0 not decodable here, 0 failed' <<< "$first"
second=$(run)
echo "second run: $second"
grep -q '^0 waiting' <<< "$second"
kill $SERVER
wait $SERVER 2>/dev/null || true
"$B" --data "$W/v" --allow-unlocked-memory --state-dir "$W/state" --password-fd 3 verify 3< <(printf '%s\n' "$PASS")
echo ok
