#!/usr/bin/env bash
# Builds Kerosene's native Android APK:
#   1. Cross-compiles crates/kerosene-mobile for arm64-v8a (aarch64-linux-android)
#   2. Regenerates UniFFI Kotlin bindings from libkerosene_mobile.so
#   3. Builds the debug (default) or release APK via Gradle (low-RAM sequential)
#
# Release signing:
#   Set KEROSENE_KEYSTORE, KEROSENE_KEYSTORE_PASSWORD, KEROSENE_KEY_ALIAS,
#   KEROSENE_KEY_PASSWORD (or put storeFile/storePassword/keyAlias/keyPassword
#   in android/keystore.properties, which is gitignored).
#
# Usage:
#   tools/build_android.sh           # builds debug APK
#   tools/build_android.sh release   # builds R8-shrunk release APK (signed if keystore configured)
#   tools/build_android.sh install   # builds debug APK and installs via adb
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

MODE="${1:-debug}"

ANDROID_ROOT="${ANDROID_ROOT:-$HOME/Android}"
export JAVA_HOME="${JAVA_HOME:-$ANDROID_ROOT/jdk-21}"
export ANDROID_HOME="${ANDROID_HOME:-$ANDROID_ROOT/Sdk}"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/27.2.12479018}"
export PATH="$JAVA_HOME/bin:$HOME/.cargo/bin:$PATH"

GRADLE_BIN="${GRADLE_BIN:-$ANDROID_ROOT/gradle-8.10.2/bin/gradle}"
if [[ -x "$ROOT/android/gradlew" ]]; then
  GRADLE_CMD="$ROOT/android/gradlew"
elif [[ -x "$GRADLE_BIN" ]]; then
  GRADLE_CMD="$GRADLE_BIN"
elif command -v gradle >/dev/null 2>&1; then
  GRADLE_CMD="$(command -v gradle)"
else
  echo "error: Gradle not found. Run tools/setup_android_sdk.sh first." >&2
  exit 1
fi

echo "== 1/3 Cross-compiling kerosene-mobile (arm64-v8a, API 26+)"
# Panic and assert messages carry source paths: map this machine's (home
# directory, user name) to fixed ones so the APK does not reveal who built
# it. For rustc the last matching prefix wins.
CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
export CARGO_ENCODED_RUSTFLAGS
CARGO_ENCODED_RUSTFLAGS="$(printf '%s\x1f' ${RUSTFLAGS:-} \
  "--remap-path-prefix=$HOME=/home/build" \
  "--remap-path-prefix=$CARGO_HOME_DIR=/cargo" \
  "--remap-path-prefix=$ROOT=/src")"
CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS%$'\x1f'}"
export CFLAGS="${CFLAGS:-} -ffile-prefix-map=$CARGO_HOME_DIR=/cargo -ffile-prefix-map=$ROOT=/src"
cargo ndk -t arm64-v8a --platform 26 \
  -o "$ROOT/android/app/src/main/jniLibs" \
  build -j 2 --release -p kerosene-mobile

echo "== 2/3 Generating UniFFI Kotlin bindings"
cargo run -j 2 -p kerosene-mobile --features bindgen-cli --bin uniffi-bindgen -- \
  generate \
  --library "$ROOT/target/aarch64-linux-android/release/libkerosene_mobile.so" \
  --language kotlin \
  --no-format \
  --out-dir "$ROOT/android/app/src/main/java"

echo "== 3/3 Building Android APK ($MODE)"
cd "$ROOT/android"
case "$MODE" in
  debug)
    "$GRADLE_CMD" --no-daemon --max-workers=1 :app:assembleDebug
    APK="$ROOT/android/app/build/outputs/apk/debug/app-debug.apk"
    ;;
  release)
    # R8 needs more heap/metaspace than gradle.properties' low-RAM default (matches CI).
    "$GRADLE_CMD" --no-daemon --max-workers=1 \
      -Dorg.gradle.jvmargs="-Xmx2048m -XX:MaxMetaspaceSize=512m -Dfile.encoding=UTF-8" \
      -Pkerosene.minify=true :app:assembleRelease
    if [[ -f "$ROOT/android/app/build/outputs/apk/release/app-release.apk" ]]; then
      APK="$ROOT/android/app/build/outputs/apk/release/app-release.apk"
    else
      APK="$ROOT/android/app/build/outputs/apk/release/app-release-unsigned.apk"
    fi
    ;;
  install)
    "$GRADLE_CMD" --no-daemon --max-workers=1 :app:assembleDebug
    APK="$ROOT/android/app/build/outputs/apk/debug/app-debug.apk"
    echo "== Installing $APK via adb"
    adb install -r "$APK"
    ;;
  *)
    echo "usage: $0 [debug|release|install]" >&2
    exit 2
    ;;
esac

echo
echo "APK ready: $APK"
ls -lh "$APK"
sha256sum "$APK"
APKSIGNER="$ANDROID_HOME/build-tools/35.0.0/apksigner"
if [[ -x "$APKSIGNER" && "$APK" != *-unsigned.apk ]]; then
  "$APKSIGNER" verify --print-certs "$APK" | head -n 4
fi
