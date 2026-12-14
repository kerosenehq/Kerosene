# Ubuntu 22.04 (glibc 2.35 + OpenSSL 3) builder for portable Kerosene Linux
# server binaries (x86_64 and aarch64). Used by tools/build_release.sh.
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
ENV RUSTUP_HOME=/usr/local/rustup
ENV CARGO_HOME=/usr/local/cargo
ENV PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

RUN dpkg --add-architecture arm64 \
 && sed -i 's|^deb http://|deb [arch=amd64] http://|g' /etc/apt/sources.list \
 && printf '%s\n' \
      'deb [arch=arm64] http://ports.ubuntu.com/ubuntu-ports jammy main universe' \
      'deb [arch=arm64] http://ports.ubuntu.com/ubuntu-ports jammy-updates main universe' \
      'deb [arch=arm64] http://ports.ubuntu.com/ubuntu-ports jammy-security main universe' \
      > /etc/apt/sources.list.d/ubuntu-arm64.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl git build-essential clang llvm cmake pkg-config file \
      binutils binutils-aarch64-linux-gnu \
      libssl-dev libssl-dev:arm64 \
      gcc-aarch64-linux-gnu g++-aarch64-linux-gnu libc6-dev-arm64-cross \
      rpm apt-utils createrepo-c \
 && rm -rf /var/lib/apt/lists/*

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --profile minimal --default-toolchain stable \
      --target aarch64-unknown-linux-gnu \
 && chmod -R a+rX "$RUSTUP_HOME" "$CARGO_HOME"
