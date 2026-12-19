# syntax=docker/dockerfile:1.29
# toolchain: what a generated repository builds and tests with -- the two newest GA majors of .NET,
# Node.js and Python (tools.lock.json `sdks`; the newest of each is the default), uv, mise, gh, git,
# build-essential and the shared libraries a headless Chromium needs (the browser itself belongs to the
# project's own Playwright). Full Ubuntu 26.04 with apt, on purpose: the one fat image. Apt packages are
# unpinned (the image digest is the pin; the daily rebuild carries Ubuntu's security updates); every
# other download is checked against the lock (toolchain/fetch.sh). The runtimes are root-owned and
# read-only for every user:
#   /opt/dotnet                          both SDKs side by side (DOTNET_ROOT); global.json picks, the newest
#                                        is the default; dotnet-ef (major = newest SDK) in /opt/dotnet-tools
#   /usr/local/share/mise/installs/node  both Node majors as mise *system* installs (MISE_SYSTEM_DATA_DIR)
#                                        with system shims first on PATH; /etc/mise/config.toml makes the
#                                        newest the default. A session keeps its own writable MISE_DATA_DIR
#                                        for versions installed on demand and still resolves the baked ones
#                                        (mise layers system installs natively: no copy, no hard links).
#   /opt/ratifyr/python                  both CPythons as uv-managed installs (UV_PYTHON_INSTALL_DIR);
#                                        /usr/local/bin/python3.<minor> each, `python` = the newest;
#                                        `python3` stays Ubuntu's 3.12 for platform scripts
# Not here, by policy: framework CLIs (Angular, Next.js, TypeScript, Prettier ...; projects pin their
# own), vercel/wrangler, PowerShell, az (no bundled stack uses it). Build context = the repository root.
ARG UBUNTU=ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

# ---- fetch: every SDK and binary from the lock, checksum-checked ----
FROM ${UBUNTU} AS fetch
ARG TARGETARCH
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl jq openssl xz-utils \
    && rm -rf /var/lib/apt/lists/*
COPY tools.lock.json /lock.json
COPY --chmod=0755 toolchain/fetch.sh /fetch.sh
RUN /fetch.sh "$TARGETARCH"

# ---- syft for the notices (never copied into the image) ----
FROM ${UBUNTU} AS syft
ARG TARGETARCH
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl jq python3 \
    && rm -rf /var/lib/apt/lists/*
COPY tools.lock.json /lock.json
COPY scripts/fetch.sh /fetch.sh
RUN /fetch.sh "$TARGETARCH" syft cosign >/dev/null

# ---- the image ----
FROM ${UBUNTU} AS assembled
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# Vendor telemetry and update checks off: the telemetry-optouts.env rows for what this image ships or a
# project typically runs on it (MISE_DISABLE_UPDATE_WARNING is new here: without it `mise --version`
# fetches https://mise.jdx.dev/releases.tsv; measured with MISE_DEBUG=1 on 2026.11.8).
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_NOLOGO=1 \
    DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true \
    DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 \
    npm_config_update_notifier=false \
    npm_config_fund=false \
    YARN_ENABLE_TELEMETRY=0 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    GH_NO_UPDATE_NOTIFIER=1 \
    MISE_DISABLE_UPDATE_WARNING=1 \
    NEXT_TELEMETRY_DISABLED=1 \
    NG_CLI_ANALYTICS=false \
    NUXT_TELEMETRY_DISABLED=1 \
    ASTRO_TELEMETRY_DISABLED=1 \
    TURBO_TELEMETRY_DISABLED=1 \
    STORYBOOK_DISABLE_TELEMETRY=1 \
    GATSBY_TELEMETRY_DISABLED=1 \
    CHECKPOINT_DISABLE=1 \
    EXPO_NO_TELEMETRY=1 \
    VERCEL_TELEMETRY_DISABLED=1 \
    WRANGLER_SEND_METRICS=false \
    NETLIFY_TELEMETRY_DISABLED=1 \
    DENO_NO_UPDATE_CHECK=1 \
    DO_NOT_TRACK=1
# The .NET SDK image's own defaults, kept so a sandbox moving off mcr.microsoft.com/dotnet/sdk behaves the same.
ENV DOTNET_ROOT=/opt/dotnet \
    DOTNET_RUNNING_IN_CONTAINER=true \
    DOTNET_USE_POLLING_FILE_WATCHER=true \
    DOTNET_GENERATE_ASPNET_CERTIFICATE=false \
    NUGET_XMLDOC_MODE=skip \
    MISE_SYSTEM_DATA_DIR=/usr/local/share/mise \
    UV_PYTHON_INSTALL_DIR=/opt/ratifyr/python \
    LANG=C.UTF-8 \
    HOME=/tmp \
    PATH=/opt/ratifyr/bin:/usr/local/share/mise/shims:/opt/dotnet-tools:/opt/dotnet:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# .NET runtime dependencies (libicu78, liblttng-ust1t64, libssl3t64, zlib1g, tzdata), build tools, Ubuntu's
# python3 for platform scripts (no pip: python3-pip drags in a setuptools trivy flags, and uv covers it),
# and the libraries Playwright's chromium-headless-shell links on 26.04. apt-get upgrade: the pinned
# ubuntu digest moves only every few weeks, so this line is what carries Ubuntu's security updates for
# the packages the base already has (libc6, ...) into the daily rebuild.
RUN apt-get update && apt-get upgrade -y --no-install-recommends && apt-get install -y --no-install-recommends \
      ca-certificates curl git build-essential python3 xz-utils unzip tzdata \
      libicu78 liblttng-ust1t64 libssl3t64 zlib1g \
      libnss3 libnspr4 libatk1.0-0t64 libatk-bridge2.0-0t64 libatspi2.0-0t64 libcups2t64 libdbus-1-3 libdrm2 \
      libxkbcommon0 libxcomposite1 libxdamage1 libxext6 libxfixes3 libxrandr2 libgbm1 libasound2t64 \
      libpango-1.0-0 libcairo2 libx11-6 libxcb1 libglib2.0-0t64 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=fetch /out/ /
# dotnet-ef from the checked nupkg only (a cleared NuGet source list); apphosts find the runtime through
# /etc/dotnet/install_location even where DOTNET_ROOT is scrubbed from the environment.
RUN --mount=type=bind,from=fetch,source=/nupkg,target=/nupkg \
    --mount=type=bind,source=tools.lock.json,target=/lock.json \
    set -eux; \
    mkdir -p /etc/dotnet; echo /opt/dotnet > /etc/dotnet/install_location; \
    v="$(python3 -c 'import json; print(json.load(open("/lock.json"))["tools"]["dotnet-ef"]["version"])')"; \
    printf '<?xml version="1.0" encoding="utf-8"?><configuration><packageSources><clear /><add key="checked" value="/nupkg" /></packageSources></configuration>' > /tmp/nuget.config; \
    DOTNET_CLI_HOME=/tmp/dh NUGET_PACKAGES=/tmp/np dotnet tool install --tool-path /opt/dotnet-tools --configfile /tmp/nuget.config --version "$v" dotnet-ef; \
    dotnet --list-sdks; dotnet-ef --version; \
    rm -rf /tmp/* /tmp/.[!.]*
# CPython: uv installs the two checked archives from a local mirror, against a downloads list written from
# the lock (uv-downloads.py: uv's embedded list follows the uv release, not the lock's build).
RUN --mount=type=bind,from=fetch,source=/pbs,target=/pbs \
    --mount=type=bind,source=tools.lock.json,target=/lock.json \
    --mount=type=bind,source=toolchain/uv-downloads.py,target=/uv-downloads.py \
    set -eux; \
    newest="$(python3 -c 'import json; print(next(e["major"] for e in json.load(open("/lock.json"))["sdks"]["python"] if e["default"]))')"; \
    python3 /uv-downloads.py /lock.json "$(dpkg --print-architecture)" > /tmp/pbs.json; \
    UV_PYTHON_DOWNLOADS_JSON_URL=/tmp/pbs.json \
    UV_PYTHON_INSTALL_MIRROR=file:///pbs UV_PYTHON_BIN_DIR=/usr/local/bin UV_CACHE_DIR=/tmp/uvc UV_NO_PROGRESS=1 \
      python3 -c 'import json, subprocess; subprocess.run(["uv", "python", "install", *(e["version"] for e in json.load(open("/lock.json"))["sdks"]["python"])], check=True)'; \
    ln -s "python$newest" /usr/local/bin/python; \
    for d in /opt/ratifyr/python/cpython-*.*.*-linux-*; do \
      m="$(basename "$d" | sed -E 's/^cpython-([0-9]+\.[0-9]+)\..*/\1/')"; \
      mkdir -p "/licenses/python-$m"; cp "$d/lib/python$m/LICENSE.txt" "/licenses/python-$m/LICENSE.txt"; \
    done; \
    # uv leaves its install lock world-writable (0666); reads never need it
    rm -f /opt/ratifyr/python/.lock; \
    python --version; rm -rf /tmp/* /tmp/.[!.]*
# Node: each baked install's npm replaced by the checked tools.npm tarball (dependencies bundled, offline);
# then system shims (they dispatch to whichever version the directory selects) and the default version;
# /usr/local/bin/node etc. are a fixed path to the default for callers that must not follow a repo's pin.
RUN --mount=type=bind,source=tools.lock.json,target=/lock.json \
    --mount=type=bind,from=fetch,source=/npm,target=/npm \
    set -eux; \
    n="$(python3 -c 'import json; print(next(e["version"] for e in json.load(open("/lock.json"))["sdks"]["node"] if e["default"]))')"; \
    for d in /usr/local/share/mise/installs/node/*; do \
      "$d/bin/node" "$d/lib/node_modules/npm/bin/npm-cli.js" install --global --prefix "$d" --offline --no-audit --no-fund \
        --cache /tmp/npmc /npm/npm-*.tgz; \
      "$d/bin/node" "$d/lib/node_modules/npm/bin/npm-cli.js" --version; \
    done; \
    mkdir -p /etc/mise; printf '[tools]\nnode = "%s"\n' "$n" > /etc/mise/config.toml; \
    # Registers the extracted installs and writes their runtime alias links (26, 26.13, lts, latest, ...)
    # as root, offline: without them every session's first `mise install` tries to write them into this
    # read-only directory and fails ("failed to rebuild runtime symlinks ... sudo not found").
    MISE_OFFLINE=1 python3 -c 'import json, subprocess; subprocess.run(["mise", "install", "--system", *("node@" + e["version"] for e in json.load(open("/lock.json"))["sdks"]["node"])], check=True)'; \
    mise reshim --system; \
    for b in node npm npx corepack; do ln -s "/usr/local/share/mise/installs/node/$n/bin/$b" "/usr/local/bin/$b"; done; \
    node --version; \
    useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin ratifyr; \
    # mise run as root with HOME=/tmp leaves root-owned /tmp/.cache and /tmp/.local behind; uv and mise
    # running as any other user could not create their own caches under HOME=/tmp
    rm -rf /tmp/* /tmp/.[!.]*
COPY LICENSE /licenses/LICENSE
COPY tools.lock.json /opt/ratifyr/tools.lock.json
COPY --chmod=0755 toolchain/selftest /opt/ratifyr/bin/selftest
# L1 smoke (networked): `docker run <image> smoke` -- toolchain/smoke/smoke, cases in expectations.json
COPY --chmod=0755 toolchain/smoke/smoke /opt/ratifyr/bin/smoke
COPY toolchain/smoke/expectations.json /opt/ratifyr/toolchain/smoke/expectations.json

# ---- notices: the whole image's SBOM -> THIRD-PARTY-NOTICES.md (syft is bind-mounted, never kept) ----
FROM assembled AS notices
RUN --mount=type=bind,from=syft,source=/out/opt/ratifyr/tools/syft/bin/syft,target=/usr/local/bin/syft-for-notices \
    --mount=type=bind,source=scripts/notices.py,target=/notices/notices.py \
    --mount=type=bind,source=toolchain/preamble.md,target=/notices/preamble.md \
    set -eux; \
    SYFT_CHECK_FOR_APP_UPDATE=false syft-for-notices scan dir:/ --quiet -o spdx-json=/tmp/sbom.spdx.json \
      --exclude './proc/**' --exclude './sys/**' --exclude './dev/**' --exclude './tmp/**' --exclude './notices/**' \
      --exclude './usr/local/bin/syft-for-notices'; \
    python3 /notices/notices.py --sbom /tmp/sbom.spdx.json --licenses /licenses --out /tmp/THIRD-PARTY-NOTICES.md --preamble /notices/preamble.md

FROM assembled
COPY --from=notices /tmp/THIRD-PARTY-NOTICES.md /licenses/THIRD-PARTY-NOTICES.md
LABEL org.opencontainers.image.title="toolchain" \
      org.opencontainers.image.description="Ubuntu 26.04 with the two newest GA majors of .NET, Node.js and Python, uv, mise, gh, git and build tools; runtimes root-owned and read-only; telemetry off. Part of ratifyr/images (MIT)." \
      org.opencontainers.image.source="https://github.com/ratifyr/images" \
      org.opencontainers.image.vendor="Bancroftway Systems" \
      org.opencontainers.image.licenses="MIT"
USER 10001
CMD ["bash"]
