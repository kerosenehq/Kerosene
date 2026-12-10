# Kerosene server container image.
# Builds from the official Linux release tarball after verifying SHA256SUMS.
# See docs/DOCKER.md for usage, networking and security requirements.

FROM debian:trixie-slim AS fetch

ARG KEROSENE_VERSION=1.1.0
ARG KEROSENE_RELEASE_URL=https://github.com/kerosenehq/kerosene/releases/download/v${KEROSENE_VERSION}
ARG TARGETARCH

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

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
    grep -q "  ${tarball}\$" SHA256SUMS; \
    sha256sum -c SHA256SUMS --ignore-missing; \
    tar -xzf "${tarball}"; \
    install -m 0755 "kerosene-v${KEROSENE_VERSION}-linux-${arch}/kerosene" /tmp/kerosene; \
    rm -rf /tmp/fetch

FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends libssl3t64 libzstd1 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /var/lib/kerosene --shell /usr/sbin/nologin kerosene \
    && install -d -o kerosene -g kerosene -m 0700 /var/lib/kerosene

COPY --from=fetch /tmp/kerosene /usr/local/bin/kerosene

ENV KEROSENE_DATA=/var/lib/kerosene
VOLUME ["/var/lib/kerosene"]
WORKDIR /var/lib/kerosene
USER kerosene
STOPSIGNAL SIGTERM

ENTRYPOINT ["/usr/local/bin/kerosene"]
CMD ["serve", "--listen", "127.0.0.1:8443"]
