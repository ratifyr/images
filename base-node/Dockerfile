# syntax=docker/dockerfile:1.7
# ratifyr base-node: base + the Node.js 22 binary from the pinned official node:22-slim image (Renovate
# moves the digest). Only the runtime: no npm, no corepack (build stages bring their own). The official
# binary is built for older glibc and runs on Ubuntu 24.04's; it bundles its own ICU and OpenSSL.
# Build context = the repository root; BASE (required) = the base image (CI passes the digest it just
# published; locally `--build-arg BASE=ratifyr-base:dev`).
ARG BASE

FROM node:22-slim@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee AS node
FROM ${BASE} AS baseimg

# ---- notices for the whole image (base packages + Node.js) ----
FROM ubuntu:24.04@sha256:9c7f200c07e3d4a03e7249d2c16bf66a51120fb876aa2242cf31451412543289 AS notices
ARG TARGETARCH
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl jq python3 && rm -rf /var/lib/apt/lists/*
COPY --from=baseimg / /rootfs/
COPY --from=node /usr/local/bin/node /rootfs/usr/local/bin/node
COPY --from=node /usr/local/LICENSE /rootfs/licenses/node/LICENSE
COPY tools.lock.json /lock.json
COPY scripts/fetch.sh /fetch.sh
COPY scripts/notices.py /notices.py
COPY base/preamble.md /preamble.md
RUN set -eu; /fetch.sh "$TARGETARCH" syft cosign >/dev/null; \
    SYFT_CHECK_FOR_APP_UPDATE=false /out/opt/ratifyr/tools/syft/bin/syft scan dir:/rootfs -o spdx-json=/tmp/sbom.spdx.json --quiet; \
    python3 /notices.py --sbom /tmp/sbom.spdx.json --licenses /rootfs/licenses --out /rootfs/licenses/THIRD-PARTY-NOTICES.md --preamble /preamble.md

FROM ${BASE}
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=notices /rootfs/licenses/ /licenses/
LABEL org.opencontainers.image.title="base-node" \
      org.opencontainers.image.description="Chiselled Ubuntu 24.04 + the Node.js 22 runtime; no shell, no npm; non-root. Part of ratifyr/images (MIT)." \
      org.opencontainers.image.source="https://github.com/ratifyr/images" \
      org.opencontainers.image.vendor="Bancroftway Systems" \
      org.opencontainers.image.licenses="MIT"
USER 10001
CMD ["node"]
