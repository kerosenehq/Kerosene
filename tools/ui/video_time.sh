#!/usr/bin/env bash
# The video date test (tools/ui/video_time.mjs) on its own throwaway vault.
# MP4 files store their creation time in UTC while Photos shows local time,
# so every video here is from 22:30 UTC and both the import and the browser
# run in Istanbul (UTC+3): a time taken as is lands on the day before.
# Expects web/dist and the kerosene binary built (run.sh builds them; so does
# `check.sh --ui`). KEROSENE=/path overrides target/release/kerosene, and
# CHROMIUM=/path overrides /usr/bin/chromium-browser.
set -euo pipefail
cd "$(dirname "$0")/../.."
W="$PWD/target/ui-video-time"
rm -rf "$W"
Y="$W/Takeout/Google Photos/Photos from 2024"
mkdir -p "$Y" "$W/upload"
B="${KEROSENE:-$PWD/target/release/kerosene}"
PASS="video time password"
export TZ=Europe/Istanbul
H264=libopenh264
encoders=$(ffmpeg -hide_banner -encoders 2>/dev/null || true)
grep -q libx264 <<<"$encoders" && H264=libx264
# video PATH CREATION_TIME PATTERN
video() {
  ffmpeg -loglevel error -f lavfi -i "$3=duration=1:size=480x270:rate=15" -pix_fmt yuv420p -c:v "$H264" \
    -movflags +faststart -metadata creation_time="$2" "$1"
}
# sidecar PATH UTC_TIME
sidecar() {
  printf '{"title":"%s","photoTakenTime":{"timestamp":"%s"}}\n' "$(basename "$1")" "$(date -d "$2" +%s)" \
    > "$1.supplemental-metadata.json"
}
# Google's time and the file's own are the same instant.
video "$Y/same.mp4" 2024-07-20T22:30:00Z testsrc
sidecar "$Y/same.mp4" 2024-07-20T22:30:00Z
# A date corrected in Google Photos: the file still holds the old one.
video "$Y/corrected.mp4" 2024-05-05T22:30:00Z testsrc2
sidecar "$Y/corrected.mp4" 2023-03-10T22:30:00Z
# An ordinary upload, with nothing but the file's own time.
video "$W/upload/phone.mp4" 2022-01-15T22:30:00Z smptebars
"$B" --data "$W/v" --allow-unlocked-memory --password-fd 3 init 3< <(printf '%s\n' "$PASS") > /dev/null 2>&1
"$B" --data "$W/v" --allow-unlocked-memory --password-fd 3 import --photos "$W/Takeout" 3< <(printf '%s\n' "$PASS") > /dev/null
"$B" --data "$W/v" --allow-unlocked-memory serve --listen 127.0.0.1:18488 > "$W/serve.log" 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null || true; wait $SERVER 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do curl -sk https://localhost:18488/api/status > /dev/null && break; sleep 0.1; done
timeout 300 node tools/ui/video_time.mjs https://localhost:18488 "$PASS" "$W/upload/phone.mp4"
