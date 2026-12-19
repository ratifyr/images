# syntax=docker/dockerfile:1.29
# ratifyr base: a chiselled Ubuntu 26.04 root file system -- glibc (with its gconv converters), CA
# certificates, tzdata, OpenSSL 3.5, zlib, the ODBC runtime and the C libraries CPython's extension
# modules need. No shell, no package manager. Every package keeps its copyright file and has an entry
# in /var/lib/dpkg/status, so trivy, grype and syft see the OS and every package. Non-root (10001).
# base-python and base-node build FROM this image. Build context = the repository root.

# ---- cut: chisel + chisel-wrapper (build-time only: AGPL-3.0 / GPL-3.0, never copied into the image) ----
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS cut
ARG TARGETARCH
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# `file`: chisel-wrapper uses it to recognise the cached .debs; without it the dpkg status comes out
# empty and silently so (scanners then see no packages).
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl file git jq python3 \
    && rm -rf /var/lib/apt/lists/*
COPY tools.lock.json /lock.json
RUN set -eu; \
    v="$(jq -r '.tools.chisel.version' /lock.json)"; want="$(jq -r ".tools.chisel.sha256[\"$TARGETARCH\"]" /lock.json)"; \
    curl -fsSL --retry 3 --retry-all-errors -o /tmp/chisel.tgz "https://github.com/canonical/chisel/releases/download/v$v/chisel_v${v}_linux_${TARGETARCH}.tar.gz"; \
    echo "$want  /tmp/chisel.tgz" | sha256sum -c - >/dev/null; tar -xzf /tmp/chisel.tgz -C /usr/local/bin chisel; rm /tmp/chisel.tgz; \
    w="$(jq -r '.tools["chisel-wrapper"].version' /lock.json)"; ws="$(jq -r '.tools["chisel-wrapper"].sha256.all' /lock.json)"; \
    curl -fsSL --retry 3 --retry-all-errors -o /usr/local/bin/chisel-wrapper "https://raw.githubusercontent.com/canonical/rocks-toolbox/v$w/chisel-wrapper"; \
    echo "$ws  /usr/local/bin/chisel-wrapper" | sha256sum -c - >/dev/null; chmod 0755 /usr/local/bin/chisel-wrapper
# Slice definitions: upstream chisel-releases at the locked commit, plus the slices it lacks.
RUN set -eu; sha="$(jq -r '.chisel_releases.currentDigest' /lock.json)"; \
    git init -q /release; git -C /release fetch -q --depth 1 "$(jq -r '.chisel_releases.package' /lock.json)" "$sha"; \
    git -C /release checkout -q FETCH_HEAD; test "$(git -C /release rev-parse HEAD)" = "$sha"
COPY base/slices/ /tmp/vendored/
RUN set -eu; for f in /tmp/vendored/*.yaml; do \
      test ! -e "/release/slices/${f##*/}" || { echo "upstream now ships ${f##*/}: delete base/slices/${f##*/}"; exit 1; }; \
      cp "$f" /release/slices/; done
COPY base/slices.txt /slices.txt
RUN set -eu; mkdir -p /rootfs/var/lib/dpkg; \
    chisel-wrapper --generate-dpkg-status /rootfs/var/lib/dpkg/status -- \
      --release /release --root /rootfs --arch "$TARGETARCH" $(grep -v -e '^#' -e '^$' /slices.txt); \
    for p in $(grep -v -e '^#' -e '^$' /slices.txt | sed 's/_.*//' | sort -u); do \
      grep -qx "Package: $p" /rootfs/var/lib/dpkg/status || { echo "dpkg status lacks $p"; exit 1; }; done; \
    echo 'ratifyr:x:10001:10001::/nonexistent:/usr/sbin/nologin' >> /rootfs/etc/passwd; \
    echo 'ratifyr:x:10001:' >> /rootfs/etc/group

# ---- notices: SBOM of the root file system -> /licenses/THIRD-PARTY-NOTICES.md (syft fetched and verified from the lock) ----
FROM cut AS notices
COPY scripts/fetch.sh /fetch.sh
COPY scripts/notices.py /notices.py
COPY base/preamble.md /preamble.md
COPY LICENSE /rootfs/licenses/LICENSE
RUN set -eu; /fetch.sh "$TARGETARCH" syft cosign >/dev/null; \
    SYFT_CHECK_FOR_APP_UPDATE=false /out/opt/ratifyr/tools/syft/bin/syft scan dir:/rootfs -o spdx-json=/tmp/sbom.spdx.json --quiet; \
    python3 /notices.py --sbom /tmp/sbom.spdx.json --licenses /rootfs/licenses --out /rootfs/licenses/THIRD-PARTY-NOTICES.md --preamble /preamble.md

# ---- final ----
FROM scratch
COPY --from=notices /rootfs/ /
LABEL org.opencontainers.image.title="base" \
      org.opencontainers.image.description="Chiselled Ubuntu 26.04 base: glibc, CA certificates, OpenSSL 3.5, ODBC runtime; no shell; non-root. Part of ratifyr/images (MIT)." \
      org.opencontainers.image.source="https://github.com/ratifyr/images" \
      org.opencontainers.image.vendor="Bancroftway Systems" \
      org.opencontainers.image.licenses="MIT"
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
USER 10001
