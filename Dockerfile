# Kerosene server container image.
# Builds from the official Linux release tarball after verifying
# SHA256SUMS.sig (Ed25519, ML-DSA-65 and ML-DSA-87) and SHA256SUMS.
# See docs/DOCKER.md for usage, networking and security requirements.

FROM debian:trixie-slim AS fetch

ARG KEROSENE_VERSION=1.2.0
ARG KEROSENE_RELEASE_URL=https://github.com/kerosenehq/kerosene/releases/download/v${KEROSENE_VERSION}
ARG TARGETARCH

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl openssl \
    && rm -rf /var/lib/apt/lists/*

COPY docs/release-keys/ed25519.pem docs/release-keys/ml-dsa-65.pem docs/release-keys/ml-dsa-87.pem /tmp/release-keys/

WORKDIR /tmp/fetch
RUN set -eu; \
    case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
      amd64) arch="x86_64" ;; \
      arm64) arch="arm64" ;; \
      *) echo "unsupported architecture: ${TARGETARCH:-unknown}" >&2; exit 1 ;; \
    esac; \
    tarball="kerosene-v${KEROSENE_VERSION}-linux-${arch}.tar.gz"; \
    curl -fsSL -o "${tarball}" "${KEROSENE_RELEASE_URL}/${tarball}"; \
    curl -fsSL -o SHA256SUMS "${KEROSENE_RELEASE_URL}/SHA256SUMS"; \
    curl -fsSL -o SHA256SUMS.sig "${KEROSENE_RELEASE_URL}/SHA256SUMS.sig"; \
    { printf 'kerosene release checksums v1\0'; cat SHA256SUMS; } > SHA256SUMS.msg; \
    sed -n 's/.*"ed25519"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' SHA256SUMS.sig | base64 -d > ed25519.sig; \
    sed -n 's/.*"ml_dsa_65"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' SHA256SUMS.sig | base64 -d > ml-dsa-65.sig; \
    sed -n 's/.*"ml_dsa_87"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' SHA256SUMS.sig | base64 -d > ml-dsa-87.sig; \
    test -s ed25519.sig; \
    test -s ml-dsa-65.sig; \
    test -s ml-dsa-87.sig; \
    openssl pkeyutl -verify -pubin -inkey /tmp/release-keys/ed25519.pem -rawin -in SHA256SUMS.msg -sigfile ed25519.sig; \
    openssl pkeyutl -verify -pubin -inkey /tmp/release-keys/ml-dsa-65.pem -rawin -in SHA256SUMS.msg -sigfile ml-dsa-65.sig; \
    openssl pkeyutl -verify -pubin -inkey /tmp/release-keys/ml-dsa-87.pem -rawin -in SHA256SUMS.msg -sigfile ml-dsa-87.sig; \
    grep -q "  ${tarball}\$" SHA256SUMS; \
    sha256sum -c SHA256SUMS --ignore-missing; \
    tar -xzf "${tarball}"; \
    install -m 0755 "kerosene-v${KEROSENE_VERSION}-linux-${arch}/kerosene" /tmp/kerosene; \
    rm -rf /tmp/fetch /tmp/release-keys

FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends libssl3t64 libzstd1 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --user-group --no-create-home --no-log-init --home-dir /var/lib/kerosene --shell /usr/sbin/nologin kerosene \
    && install -d -o kerosene -g kerosene -m 0700 /var/lib/kerosene

COPY --from=fetch /tmp/kerosene /usr/local/bin/kerosene

ENV KEROSENE_DATA=/var/lib/kerosene
VOLUME ["/var/lib/kerosene"]
WORKDIR /var/lib/kerosene
USER kerosene
STOPSIGNAL SIGTERM

ENTRYPOINT ["/usr/local/bin/kerosene"]
CMD ["serve", "--listen", "127.0.0.1:8443"]
