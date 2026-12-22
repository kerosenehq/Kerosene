#!/usr/bin/env bash
# Runs the end-to-end UI tours (tools/ui/files.mjs with Kerosene Verify
# checking the served app, then the Photos tour tools/ui/photos.mjs without it,
# on the same vault), the tampered-server test (tools/ui/tamper.mjs), the
# verified-app test (tools/ui/verify.mjs), the activity log test
# (tools/ui/activity.mjs), the panic test (tools/ui/panic.mjs), the versions
# test (tools/ui/versions.mjs), the albums tour
# (tools/ui/albums.sh) and the video date test (tools/ui/video_time.sh)
# against throwaway vaults.
# The app in web/dist is signed with a throwaway key first (a release
# signs it again with the release key).
# Needs Chromium (CHROMIUM=/path to override /usr/bin/chromium-browser).
set -euo pipefail
cd "$(dirname "$0")/../.."
W="$PWD/target/ui-tour"
rm -rf "$W"
mkdir -p "$W"
cargo build --release -q -p kerosene-release
R=target/release/kerosene-release
"$R" keygen "$W/test-signing.key" "$W/test-public.json" > /dev/null
"$R" sign web/dist "$W/test-signing.key" 1.0.0-test > /dev/null
tools/build_extension.sh "$W/test-public.json" "$W/extension" > /dev/null
# Firefox is driven over WebDriver BiDi, which cannot reach an extension's
# settings: that build protects the test proxy's origin from install.
tools/build_extension.sh "$W/test-public.json" "$W/extension-ff" --protect https://localhost:18497 > /dev/null
# The same app as an older release, for the downgrade check.
cp -r web/dist "$W/older-dist"
"$R" sign "$W/older-dist" "$W/test-signing.key" 0.9.0 > /dev/null
cp "$W/older-dist/kerosene-manifest.json" "$W/older-manifest.json"
rm -rf "$W/older-dist"
cargo build --release -q -p kerosene
cargo build --release -q -p kerosene-media --example sample_jpeg
cargo build --release -q -p kerosene-media --example sample_dng
# Chromium plays H.264, not ffmpeg-free's default MPEG-4 Part 2.
H264=libopenh264
# grep -q would close the pipe early, which pipefail calls a failure.
encoders=$(ffmpeg -hide_banner -encoders 2>/dev/null || true)
grep -q libx264 <<<"$encoders" && H264=libx264
npm --prefix tools/ui ci --no-audit --no-fund > /dev/null
B="$PWD/target/release/kerosene"
PASS="ui tour password"
python3 -I tools/ui/fixtures.py "$W/fixtures"
# Photos with EXIF dates across months and an EXIF rotation.
mkdir -p "$W/photos"
J=target/release/examples/sample_jpeg
"$J" "$W/photos/IMG_0001.jpg" "2024:07:14 18:30:00" 1600 1200 1 1
"$J" "$W/photos/IMG_0002.jpg" "2024:07:02 09:10:00" 1200 1600 1 2
"$J" "$W/photos/IMG_0003.jpg" "2024:03:21 12:00:00" 1600 1200 6 3
"$J" "$W/photos/IMG_0004.jpg" "2023:12:25 20:00:00" 1600 900 1 4
"$J" "$W/photos/IMG_0005.jpg" "2023:12:24 21:15:00" 900 1600 1 5
"$J" "$W/photos/IMG_0006.jpg" "2021:05:01 07:45:00" 2000 1500 1 6
# A short video with a capture date, for the timeline.
ffmpeg -loglevel error -f lavfi -i testsrc=duration=2:size=640x360:rate=15 -pix_fmt yuv420p -c:v "$H264" \
  -movflags +faststart -metadata creation_time=2024-07-20T10:00:00Z "$W/photos/clip.mp4"
# PNG and TIFF (no EXIF: dated by the file), and a camera RAW (DNG) whose
# embedded JPEG preview is what the browser shows.
ffmpeg -loglevel error -f lavfi -i testsrc2=size=1280x720 -frames:v 1 "$W/photos/screen.png"
ffmpeg -loglevel error -f lavfi -i testsrc=size=1600x1000 -frames:v 1 "$W/photos/scan.tiff"
target/release/examples/sample_dng "$W/photos/DSC_0007.dng" "2022:01:15 10:00:00" Kerosene
# An HEVC HEIC, as iPhones write: decoded by libheif in WebAssembly.
cp tools/ui/data/example.heic "$W/photos/IMG_0008.heic"
# Imported by the CLI before the server starts: no thumbnails until the
# open tab's backfill makes them.
mkdir -p "$W/cli-photos"
"$J" "$W/cli-photos/IMG_0200.jpg" "2020:06:01 08:00:00" 1600 1200 1 8
ffmpeg -loglevel error -f lavfi -i testsrc=duration=2:size=480x270:rate=15 -pix_fmt yuv420p -c:v "$H264" \
  -metadata creation_time=2020-06-02T09:00:00Z "$W/cli-photos/old.mp4"
# A photo that goes into Files first, then moves to Photos.
mkdir -p "$W/files-photo"
"$J" "$W/files-photo/IMG_0100.jpg" "2022:08:10 16:00:00" 1600 1200 1 7
"$B" --data "$W/v" --allow-unlocked-memory --password-fd 3 init 3< <(printf '%s\n' "$PASS") > "$W/v-recovery.txt" 2>/dev/null
V_RECOVERY=$(grep -oE '[0-9]+\. [a-z]+' "$W/v-recovery.txt" | awk '{ print $2 }' | tr '\n' ' ' | sed 's/ $//')
"$B" --data "$W/v" --allow-unlocked-memory --password-fd 3 import --photos "$W/cli-photos" 3< <(printf '%s\n' "$PASS") > /dev/null
"$B" --data "$W/v" --allow-unlocked-memory serve --listen 127.0.0.1:18490 > "$W/serve.log" 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null || true; wait $SERVER 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do curl -sk https://localhost:18490/api/status > /dev/null && break; sleep 0.1; done
EXTENSION="$W/extension/chromium" node tools/ui/files.mjs https://localhost:18490 "$PASS" "$W/shots" "$W/fixtures" "$W/photos/clip.mp4" "$V_RECOVERY"
node tools/ui/photos.mjs https://localhost:18490 "$PASS" "$W/shots" "$W/photos" "$W/fixtures/guide.pdf" "$W/files-photo/IMG_0100.jpg" "$W/cli-photos"
"$B" --data "$W/t" --allow-unlocked-memory --password-fd 3 init 3< <(printf '%s\n' "$PASS") > /dev/null 2>&1
"$B" --data "$W/t" --allow-unlocked-memory serve --listen 127.0.0.1:18492 > "$W/serve-tamper.log" 2>&1 &
TAMPER=$!
trap 'kill $SERVER $TAMPER 2>/dev/null || true; wait $SERVER $TAMPER 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do curl -sk https://localhost:18492/api/status > /dev/null && break; sleep 0.1; done
node tools/ui/tamper.mjs https://localhost:18492 "$PASS" "$W/tamper"
node tools/ui/verify_firefox.mjs https://localhost:18492 "$W/verify-ff" "$W/extension-ff/firefox" 18497
node tools/ui/verify.mjs https://localhost:18492 "$PASS" "$W/verify" "$W/extension/chromium" "$W/older-manifest.json" "$W/photos/IMG_0001.jpg"
# Hardware 2FA (WebAuthn PRF) + recovery rotation on a vault of its own.
"$B" --data "$W/hw" --allow-unlocked-memory --password-fd 3 init 3< <(printf '%s\n' "$PASS") > "$W/hw-recovery.txt" 2>/dev/null
HW_RECOVERY=$(grep -oE '[0-9]+\. [a-z]+' "$W/hw-recovery.txt" | awk '{ print $2 }' | tr '\n' ' ' | sed 's/ $//')
"$B" --data "$W/hw" --allow-unlocked-memory serve --listen 127.0.0.1:18494 > "$W/serve-hw.log" 2>&1 &
HWSRV=$!
trap 'kill $SERVER $TAMPER $HWSRV 2>/dev/null || true; wait $SERVER $TAMPER $HWSRV 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do curl -sk https://localhost:18494/api/status > /dev/null && break; sleep 0.1; done
node tools/ui/webauthn_2fa.mjs https://localhost:18494 "$PASS" "$W/hw2fa" "$HW_RECOVERY"
# Drop box and activity log: failed-unlock banner, Settings > Activity, two tabs.
"$B" --data "$W/act" --allow-unlocked-memory --password-fd 3 init 3< <(printf '%s\n' "$PASS") > /dev/null 2>&1
# Two enrolled devices for the panic test: A panics, B gets blocked.
DPASS="panic test device passphrase"
for d in A B; do
  "$B" --allow-unlocked-memory --password-fd 3 device init "$W/dev$d.key" --pub "$W/dev$d.pub" 3< <(printf '%s\n' "$DPASS") > "$W/dev$d.txt" 2>/dev/null
done
"$B" --data "$W/act" --allow-unlocked-memory --password-fd 3 device enroll "$W/devA.pub" --name "Phone" 3< <(printf '%s\n' "$PASS") > /dev/null 2>&1
"$B" --data "$W/act" --allow-unlocked-memory --password-fd 3 device enroll "$W/devB.pub" --name "Lost laptop" 3< <(printf '%s\n' "$PASS") > /dev/null 2>&1
DEVB=$(sed -n 's/^device ID: *//p' "$W/devB.txt")
"$B" --data "$W/act" --allow-unlocked-memory serve --listen 127.0.0.1:18491 > "$W/serve-activity.log" 2>&1 &
ACT=$!
trap 'kill $SERVER $TAMPER $HWSRV $ACT 2>/dev/null || true; wait $SERVER $TAMPER $HWSRV $ACT 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do curl -sk https://localhost:18491/api/status > /dev/null && break; sleep 0.1; done
node tools/ui/activity.mjs https://localhost:18491 "$PASS" "$W/activity"
# Panic: Lock everything now, a CLI device panic that blocks B, Keep, Revoke.
node tools/ui/panic.mjs https://localhost:18491 "$PASS" "$W/panic" "$B" "$W/act" "$W/devA.key" "$DEVB" "$DPASS"
# Versions: upload conflicts, the details list, download, restore, delete, settings.
node tools/ui/versions.mjs https://localhost:18491 "$PASS" "$W/versions"
kill $ACT 2>/dev/null || true
wait $ACT 2>/dev/null || true
# Albums, favorites, filters and selection, on a vault of their own.
kill $SERVER $TAMPER $HWSRV 2>/dev/null || true
wait $SERVER $TAMPER $HWSRV 2>/dev/null || true
# Signed online backups: 7-day stale banner, Back up now, delete+backup,
# scheduled snapshot -> browser signing on unlock, verify --deep, restore + serve.
node tools/ui/backups.mjs "$B" "$W/backups" "$PASS"
# Browser vault setup: setup mode, setup-code, /setup -> /, recovery phrase check,
# upload, lock, unlock, and CLI `kerosene verify`.
node tools/ui/browser_setup.mjs "$B" "$W/browser-setup" "$PASS"
tools/ui/albums.sh
# Video dates: UTC in the file, local time in Photos.
tools/ui/video_time.sh
echo "screenshots in $W/shots and target/ui-albums/shots"
