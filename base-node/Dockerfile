# syntax=docker/dockerfile:1.29
# ratifyr base-node: base + the Node.js 22 binary from the pinned official node:22-slim image (Renovate
# moves the digest). Only the runtime: no npm, no corepack (build stages bring their own). The official
# binary is built for older glibc and runs on Ubuntu 26.04's; it bundles its own ICU and OpenSSL.
# Build context = the repository root; BASE (required) = the base image (CI passes the digest it just
# published; locally `--build-arg BASE=ratifyr-base:dev`).
ARG BASE

FROM node:26-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS node
FROM ${BASE} AS baseimg

# ---- notices for the whole image (base packages + Node.js) ----
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS notices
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
      org.opencontainers.image.description="Chiselled Ubuntu 26.04 + the Node.js 22 runtime; no shell, no npm; non-root. Part of ratifyr/images (MIT)." \
      org.opencontainers.image.source="https://github.com/ratifyr/images" \
      org.opencontainers.image.vendor="Bancroftway Systems" \
      org.opencontainers.image.licenses="MIT"
USER 10001
CMD ["node"]
