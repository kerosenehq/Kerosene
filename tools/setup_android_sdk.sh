#!/usr/bin/env bash
# Installs a user-local Android SDK (platform 35, build-tools 35.0.0, NDK r27c)
# and JDK 21 (if javac is missing) under $HOME/Android, plus cargo-ndk and the
# Rust aarch64-linux-android target. Needs no root privileges.
set -euo pipefail

ANDROID_ROOT="${ANDROID_ROOT:-$HOME/Android}"
SDK="${ANDROID_HOME:-$ANDROID_ROOT/Sdk}"
JDK_DIR="$ANDROID_ROOT/jdk-21"
NDK_VER="27.2.12479018"
CMDLINE_URL="https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip"

mkdir -p "$ANDROID_ROOT" "$SDK"

if ! command -v javac >/dev/null 2>&1; then
  if [[ ! -x "$JDK_DIR/bin/javac" ]]; then
    echo "== Downloading Temurin JDK 21 (linux x64) into $JDK_DIR"
    TMP_JDK="$ANDROID_ROOT/jdk21.tar.gz"
    curl -fsSL "https://api.adoptium.net/v3/binary/latest/21/ga/linux/x64/jdk/hotspot/normal/eclipse" -o "$TMP_JDK"
    rm -rf "$JDK_DIR" "$ANDROID_ROOT/jdk-unpack"
    mkdir -p "$ANDROID_ROOT/jdk-unpack"
    tar -xzf "$TMP_JDK" -C "$ANDROID_ROOT/jdk-unpack"
    mv "$ANDROID_ROOT/jdk-unpack"/* "$JDK_DIR"
    rmdir "$ANDROID_ROOT/jdk-unpack"
    rm -f "$TMP_JDK"
  fi
  export JAVA_HOME="$JDK_DIR"
  export PATH="$JAVA_HOME/bin:$PATH"
fi

echo "== Java compiler: $(javac -version 2>&1)"

if [[ ! -x "$SDK/cmdline-tools/latest/bin/sdkmanager" ]]; then
  echo "== Downloading Android command-line tools into $SDK/cmdline-tools/latest"
  TMP_ZIP="$ANDROID_ROOT/cmdline-tools.zip"
  curl -fsSL "$CMDLINE_URL" -o "$TMP_ZIP"
  rm -rf "$SDK/cmdline-tools/latest" "$ANDROID_ROOT/cmdline-unpack"
  mkdir -p "$SDK/cmdline-tools" "$ANDROID_ROOT/cmdline-unpack"
  unzip -q "$TMP_ZIP" -d "$ANDROID_ROOT/cmdline-unpack"
  mv "$ANDROID_ROOT/cmdline-unpack/cmdline-tools" "$SDK/cmdline-tools/latest"
  rmdir "$ANDROID_ROOT/cmdline-unpack"
  rm -f "$TMP_ZIP"
fi

export ANDROID_HOME="$SDK"
export ANDROID_NDK_HOME="$SDK/ndk/$NDK_VER"
SDKMAN="$SDK/cmdline-tools/latest/bin/sdkmanager"

echo "== Accepting Android SDK licenses and installing platform-tools, android-35, build-tools 35.0.0, NDK $NDK_VER"
yes | "$SDKMAN" --sdk_root="$SDK" --licenses > /dev/null 2>&1 || true
"$SDKMAN" --sdk_root="$SDK" \
  "platform-tools" \
  "platforms;android-35" \
  "build-tools;35.0.0" \
  "ndk;$NDK_VER"

if ! command -v cargo-ndk >/dev/null 2>&1; then
  echo "== Installing cargo-ndk"
  cargo install cargo-ndk --locked
fi

rustup target add aarch64-linux-android

GRADLE_VER="8.14.9"
GRADLE_SHA256="a74b0d619ee5e00f660528209c00d653b176ff2bdd98f449573c5817c74cb8ff"
GRADLE_DIR="$ANDROID_ROOT/gradle-$GRADLE_VER"
if [[ ! -x "$GRADLE_DIR/bin/gradle" ]]; then
  echo "== Downloading Gradle $GRADLE_VER into $GRADLE_DIR"
  TMP_GR="$ANDROID_ROOT/gradle.zip"
  curl -fsSL "https://services.gradle.org/distributions/gradle-${GRADLE_VER}-bin.zip" -o "$TMP_GR"
  echo "$GRADLE_SHA256  $TMP_GR" | sha256sum -c --quiet -
  rm -rf "$GRADLE_DIR"
  unzip -q "$TMP_GR" -d "$ANDROID_ROOT"
  rm -f "$TMP_GR"
fi

echo
echo "Android toolchain ready:"
echo "  JAVA_HOME=${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")}"
echo "  ANDROID_HOME=$ANDROID_HOME"
echo "  ANDROID_NDK_HOME=$ANDROID_NDK_HOME"
echo "  GRADLE_HOME=$GRADLE_DIR"
echo "  cargo-ndk=$(cargo ndk --version)"
