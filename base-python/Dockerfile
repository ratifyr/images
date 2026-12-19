# syntax=docker/dockerfile:1.29
# ratifyr base-python: base + CPython (tools.lock.json `cpython`, the 3.12 line) built from source on
# ubuntu:26.04 against the system OpenSSL 3.5 -- the one OpenSSL the base carries. Ubuntu's own 3.12.3
# cannot compile the agent ("too many statically nested blocks") and python:3.12-slim's interpreter
# brings its own OpenSSL 3.3 (Phase 1 spike). No pip installed (`python -m venv` still bootstraps one
# from the bundled ensurepip wheel); no tkinter, idlelib, turtle or the stdlib test suite.
# Build context = the repository root; BASE (required) = the base image (CI passes the digest it just
# published; locally `--build-arg BASE=ratifyr-base:dev`).
ARG BASE

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN apt-get update && apt-get install -y --no-install-recommends build-essential ca-certificates curl jq xz-utils \
      libssl-dev zlib1g-dev libbz2-dev liblzma-dev libffi-dev libsqlite3-dev uuid-dev \
    && rm -rf /var/lib/apt/lists/*
COPY tools.lock.json /lock.json
RUN set -eu; \
    v="$(jq -r .tools.cpython.version /lock.json)"; want="$(jq -r .tools.cpython.sha256.all /lock.json)"; \
    curl -fsSL --retry 3 --retry-all-errors -o /tmp/py.tar.xz "https://www.python.org/ftp/python/$v/Python-$v.tar.xz"; \
    echo "$want  /tmp/py.tar.xz" | sha256sum -c - >/dev/null; \
    mkdir /src; tar -xJf /tmp/py.tar.xz -C /src --strip-components=1; rm /tmp/py.tar.xz
WORKDIR /src
RUN set -eu; \
    echo "$(jq -r .tools.cpython.license_sha256 /lock.json)  LICENSE" | sha256sum -c - >/dev/null; \
    ./configure --prefix=/usr/local --enable-shared --with-ensurepip=no LDFLAGS="-Wl,-rpath,/usr/local/lib" >/dev/null; \
    make -j"$(nproc)" >/dev/null; make install DESTDIR=/out >/dev/null; \
    L=/out/usr/local/lib/python3.12; \
    rm -rf "$L/test" "$L/idlelib" "$L/tkinter" "$L/turtledemo" "$L/turtle.py" /out/usr/local/share/man /out/usr/local/bin/idle3*; \
    rm -f "$L"/config-3.12-*/*.a; \
    find /out -name __pycache__ -type d -prune -exec rm -rf {} +; \
    find /out/usr/local -type f \( -name '*.so' -o -name '*.so.*' \) -exec strip --strip-unneeded {} +; \
    strip --strip-unneeded /out/usr/local/bin/python3.12; \
    mkdir -p /out/licenses/python; cp LICENSE /out/licenses/python/LICENSE; \
    LD_LIBRARY_PATH=/out/usr/local/lib PYTHONHOME=/out/usr/local /out/usr/local/bin/python3.12 -c \
      "import ssl, sqlite3, ctypes, lzma, bz2, uuid, zlib, decimal, ensurepip; print('built', ssl.OPENSSL_VERSION)"

FROM ${BASE} AS baseimg

# ---- notices for the whole image (base packages + CPython) ----
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS notices
ARG TARGETARCH
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl jq python3 && rm -rf /var/lib/apt/lists/*
COPY --from=baseimg / /rootfs/
COPY --from=build /out/ /rootfs/
COPY tools.lock.json /lock.json
COPY scripts/fetch.sh /fetch.sh
COPY scripts/notices.py /notices.py
COPY base/preamble.md /preamble.md
RUN set -eu; /fetch.sh "$TARGETARCH" syft cosign >/dev/null; \
    SYFT_CHECK_FOR_APP_UPDATE=false /out/opt/ratifyr/tools/syft/bin/syft scan dir:/rootfs -o spdx-json=/tmp/sbom.spdx.json --quiet; \
    python3 /notices.py --sbom /tmp/sbom.spdx.json --licenses /rootfs/licenses --out /rootfs/licenses/THIRD-PARTY-NOTICES.md --preamble /preamble.md

FROM ${BASE}
COPY --from=build /out/usr/local/ /usr/local/
COPY --from=notices /rootfs/licenses/ /licenses/
LABEL org.opencontainers.image.title="base-python" \
      org.opencontainers.image.description="Chiselled Ubuntu 26.04 + CPython 3.12 built against the system OpenSSL 3.5; no shell, no pip; non-root. Part of ratifyr/images (MIT)." \
      org.opencontainers.image.source="https://github.com/ratifyr/images" \
      org.opencontainers.image.vendor="Bancroftway Systems" \
      org.opencontainers.image.licenses="MIT"
ENV LANG=C.UTF-8
USER 10001
CMD ["python3"]
