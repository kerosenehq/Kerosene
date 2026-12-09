#!/usr/bin/env bash
# Installs the system libraries the CI jobs need. apt keeps its package
# lists and downloaded .debs in ~/apt-cache, which the workflow caches, so
# a cached run installs without touching Ubuntu's mirrors (sometimes very
# slow). dpkg still runs every package's install scripts.
set -euo pipefail

packages=(
  libssl-dev pkg-config clang llvm
  libheif-dev libheif-plugin-dav1d libheif-plugin-aomenc libraw-dev
  libavformat-dev libavcodec-dev libswscale-dev libavutil-dev ffmpeg
)

cache="$HOME/apt-cache"
mkdir -p "$cache/archives/partial" "$cache/lists/partial"
apt=(sudo apt-get -yq -o "Dir::Cache::Archives=$cache/archives" -o "Dir::State::Lists=$cache/lists" -o Acquire::Retries=3)

# Skip rebuilding the man page index after every package.
sudo rm -f /var/lib/man-db/auto-update

# From the cache first; if a list or a package is missing, refresh and download.
if ! "${apt[@]}" install --no-download "${packages[@]}"; then
  echo "apt cache incomplete: updating the package lists and downloading"
  "${apt[@]}" update
  "${apt[@]}" install "${packages[@]}"
fi

# Owned by the runner user, so actions/cache can save it.
sudo rm -f "$cache/lock" "$cache/archives/lock" "$cache/lists/lock"
sudo chown -R "$(id -u):$(id -g)" "$cache"
