#!/usr/bin/env bash
# The albums tour (tools/ui/albums.mjs) on its own throwaway vault: photos
# imported by the CLI (the open tab makes their thumbnails), then filters,
# selection, favorites and albums in Chromium. Expects web/dist and the
# release binaries built (run.sh builds them; so does `check.sh --ui`).
# CHROMIUM=/path overrides /usr/bin/chromium-browser.
set -euo pipefail
cd "$(dirname "$0")/../.."
W="$PWD/target/ui-albums"
rm -rf "$W"
mkdir -p "$W/photos" "$W/shots"
B="$PWD/target/release/kerosene"
J=target/release/examples/sample_jpeg
PASS="albums tour password"
H264=libopenh264
encoders=$(ffmpeg -hide_banner -encoders 2>/dev/null || true)
grep -q libx264 <<<"$encoders" && H264=libx264
# Three months or more, one day with two photos, and one of each filter.
"$J" "$W/photos/IMG_0001.jpg" "2024:07:14 18:30:00" 1600 1200 1 1
"$J" "$W/photos/IMG_0002.jpg" "2024:07:02 09:10:00" 1200 1600 1 2
"$J" "$W/photos/IMG_0003.jpg" "2024:07:02 11:40:00" 1600 1200 1 3
"$J" "$W/photos/IMG_0004.jpg" "2024:03:21 12:00:00" 1600 1200 6 4
"$J" "$W/photos/IMG_0005.jpg" "2023:12:25 20:00:00" 1600 900 1 5
"$J" "$W/photos/IMG_0006.jpg" "2023:12:24 21:15:00" 900 1600 1 6
"$J" "$W/photos/PANO_0007.jpg" "2023:11:05 15:00:00" 4000 1000 1 7
target/release/examples/sample_dng "$W/photos/DSC_0008.dng" "2022:01:15 10:00:00" Kerosene
ffmpeg -loglevel error -f lavfi -i testsrc2=size=1080x2340 -frames:v 1 "$W/photos/Screenshot_20240301-101010.png"
touch -d 2024-03-01T10:10:10 "$W/photos/Screenshot_20240301-101010.png"
ffmpeg -loglevel error -f lavfi -i testsrc=duration=2:size=640x360:rate=15 -pix_fmt yuv420p -c:v "$H264" \
  -movflags +faststart -metadata creation_time=2024-07-20T10:00:00Z "$W/photos/clip.mp4"
N=$(ls "$W/photos" | wc -l)
"$B" --data "$W/v" --allow-unlocked-memory --password-fd 3 init 3< <(printf '%s\n' "$PASS") > /dev/null 2>&1
"$B" --data "$W/v" --allow-unlocked-memory --password-fd 3 import --photos "$W/photos" 3< <(printf '%s\n' "$PASS") > /dev/null
"$B" --data "$W/v" --allow-unlocked-memory serve --listen 127.0.0.1:18496 > "$W/serve.log" 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null || true; wait $SERVER 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do curl -sk https://localhost:18496/api/status > /dev/null && break; sleep 0.1; done
timeout 600 node tools/ui/albums.mjs https://localhost:18496 "$PASS" "$W/shots" "$N" "$W/photos/IMG_0001.jpg" "$W/photos"
# The vault the browser wrote passes the CLI's full check (rules included).
kill $SERVER; wait $SERVER 2>/dev/null || true
"$B" --data "$W/v" --allow-unlocked-memory --password-fd 3 verify 3< <(printf '%s\n' "$PASS")
