# syntax=docker/dockerfile:1.29
# appscan: the running-app checks as one CLI -- OWASP ZAP on its private Temurin JRE, Lighthouse and the UI
# probe on Playwright's chromium-headless-shell, and the route probes on curl -- under /opt/ratifyr/appscan/,
# on the same pinned ubuntu as codescan. Every download is the version and sha256 tools.lock.json pins
# (zap, temurin-jre, chromium-headless-shell); the npm tree is integrity-pinned (appscan/node/package-lock.json:
# lighthouse, playwright) and the venv hash-pinned (appscan/requirements.txt). CLI:
# `appscan scan|launch|schema|check-app|badge|tools|version|selftest|smoke|mcp`.
# Build context = the repository root: `docker build -f appscan/Dockerfile -t appscan:local .`
# The paths below are appscan.settings' ZAP_DIR, JS_DIR and NODE_MODULES_DIR, and the browser is CHROME_PATH.
ARG OS_BASE=ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
ARG NODE_IMAGE=node:26.15.0-bookworm-slim@sha256:4a5807762790d6e489c993634938788d597859e636be4c5219f4f3690119ba2f

# ---- ZAP and its private JRE (moved from ratifyr's sandbox image) ----
#   - Both sha256-checked against the lock (`sha256sum -c --strict`: a malformed line fails, never skips).
#   - Add-ons pruned: no JWT; selenium and webdriverlinux (selenium writes /tmp/selenium-manager*), spiderAjax,
#     client and hud; fuzz and zest bundle jbrofuzz-core, whose JSON License ("shall be used for Good, not
#     Evil") is not open source. authhelper and domxss need selenium, so they no longer load.
#   - Each install proves its version: zap.sh -version, and java -version's build string.
#   - ZAP ships no LGPL-2.1, EPL-1.0, CDDL-1.1 or Classpath-exception text although bundled jars are under them
#     (license-policy.json's ZAP exceptions): those come from SPDX license-list-data at the lock's commit, each
#     sha256-checked, into /licenses/zap/.
#   - The JRE is ZAP's alone: never on PATH and no JAVA_HOME in the image (appscan.zap passes it per run).
FROM ${OS_BASE} AS zap
ARG TARGETARCH
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl jq \
    && rm -rf /var/lib/apt/lists/*
COPY tools.lock.json /lock.json
RUN set -eux; \
    fetch() { curl --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --retry-all-errors -fsSL "$@"; }; \
    lock() { jq -er ".tools[\"$1\"]$2" /lock.json; }; \
    Z=/out/opt/ratifyr/appscan/zap; dl="$(mktemp -d)"; \
    zv="$(lock zap .version)"; jv="$(lock temurin-jre .version)"; \
    zurl="$(lock zap .url_template | sed "s/{version}/$zv/g")"; \
    jurl="$(lock temurin-jre .url_template | sed -e "s/{version_tag}/${jv/+/%2B}/" -e "s/{version_file}/${jv/+/_}/" \
        -e "s/{arch_temurin}/$(lock temurin-jre ".arch_map[\"$TARGETARCH\"]")/")"; \
    fetch "$zurl" -o "$dl/zap.tar.gz"; \
    fetch "$jurl" -o "$dl/jre.tar.gz"; \
    printf '%s  %s\n' "$(lock zap .sha256.all)" "$dl/zap.tar.gz" "$(lock temurin-jre ".sha256[\"$TARGETARCH\"]")" "$dl/jre.tar.gz" \
        | sha256sum -c --strict -; \
    mkdir -p "$Z/jre"; \
    tar --no-same-owner -xzf "$dl/zap.tar.gz" -C "$Z" --strip-components=1; \
    tar --no-same-owner -xzf "$dl/jre.tar.gz" -C "$Z/jre" --strip-components=1; \
    pruned='jwt selenium webdriverlinux spiderAjax client hud fuzz zest'; \
    for a in $pruned; do \
      rm -f "$Z/plugin/$a"-*.zap; ! compgen -G "$Z/plugin/$a-*.zap" > /dev/null || { echo "add-on $a still present" >&2; exit 1; }; \
    done; \
    HOME="$dl" JAVA_HOME="$Z/jre" JAVA_TOOL_OPTIONS="-XX:-UsePerfData -Djava.io.tmpdir=$dl -Duser.home=$dl" \
        "$Z/zap.sh" -cmd -silent -dir "$dl/home" -version > "$dl/zap-version.txt" 2>&1; \
    grep -qx "$zv" "$dl/zap-version.txt" || { cat "$dl/zap-version.txt"; echo "zap.sh -version is not $zv" >&2; exit 1; }; \
    "$Z/jre/bin/java" -XX:-UsePerfData -version 2>&1 | grep -qF "(build $jv-LTS)" || { echo "the JRE is not $jv" >&2; exit 1; }; \
    L=/out/licenses; mkdir -p "$L/zap" "$L/temurin-jre"; \
    printf '%s  %s\n' "$(lock zap .license_sha256)" "$Z/$(lock zap .license_path)" | sha256sum -c --strict -; \
    cp "$Z/$(lock zap .license_path)" "$L/zap/LICENSE"; \
    cp "$Z/jre/$(lock temurin-jre .license_path)" "$L/temurin-jre/LICENSE"; \
    grep -q 'CLASSPATH' "$L/temurin-jre/LICENSE"; \
    spdx="$(lock zap .spdx_license_data)"; \
    for id in $(jq -r '.tools.zap.spdx_license_sha256 | keys[]' /lock.json); do \
        fetch "https://raw.githubusercontent.com/spdx/license-list-data/$spdx/text/$id.txt" -o "$L/zap/$id.txt"; \
        printf '%s  %s\n' "$(lock zap ".spdx_license_sha256[\"$id\"]")" "$L/zap/$id.txt" | sha256sum -c --strict -; \
    done; \
    chmod -R a+rX,go-w /out; rm -rf "$dl"

# ---- chromium-headless-shell: Playwright's build for the playwright version appscan/node pins, sha256 from
# the lock (hash only: no upstream signature). Its LICENSE.headless_shell carries every bundled license. ----
FROM ${OS_BASE} AS browser
ARG TARGETARCH
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl jq unzip \
    && rm -rf /var/lib/apt/lists/*
COPY tools.lock.json /lock.json
RUN set -eux; \
    lock() { jq -er ".tools[\"chromium-headless-shell\"]$1" /lock.json; }; \
    v="$(lock .version)"; a="$(lock ".arch_map[\"$TARGETARCH\"]")"; \
    url="$(lock .url_template | sed -e "s/{version}/$v/g" -e "s/{arch_cft}/$a/g")"; \
    curl --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --retry-all-errors -fsSL -o /tmp/shell.zip "$url"; \
    echo "$(lock ".sha256[\"$TARGETARCH\"]")  /tmp/shell.zip" | sha256sum -c --strict -; \
    unzip -q /tmp/shell.zip -d /tmp/shell; \
    mkdir -p /out/opt/ratifyr/appscan /out/licenses/chromium-headless-shell; \
    mv "/tmp/shell/chrome-headless-shell-$a" /out/opt/ratifyr/appscan/chromium; \
    C=/out/opt/ratifyr/appscan/chromium; \
    echo "$(lock .license_sha256)  $C/$(lock .license_path)" | sha256sum -c --strict -; \
    cp "$C/$(lock .license_path)" /out/licenses/chromium-headless-shell/LICENSE; \
    test -x "$C/chrome-headless-shell"; \
    chmod -R a+rX,go-w /out; rm -rf /tmp/shell /tmp/shell.zip

# ---- Node: the node binary and one integrity-pinned npm tree (lighthouse with its own dependencies nested under
# it, as a global install lays them out, so `lighthouse/node_modules/chrome-launcher` resolves; and playwright,
# the library only: no browser download). No node_modules/.bin links: bin/lighthouse runs the CLI by path. ----
FROM ${NODE_IMAGE} AS nodetools
ARG NODE_LICENSE_SHA256=c738ae413cf561f174e34f6961f8ca458aae2369a73640dda6234c629b98bcc4
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
WORKDIR /opt/ratifyr/appscan/node/lib
COPY appscan/node/package.json appscan/node/package-lock.json ./
RUN set -eux; \
    PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm ci --ignore-scripts --no-audit --no-fund --omit=dev --install-strategy=shallow; \
    find node_modules -type l -delete; \
    mkdir -p /opt/ratifyr/appscan/node/bin /out/licenses; cp /usr/local/bin/node /opt/ratifyr/appscan/node/bin/node; \
    NODE_PATH="$PWD/node_modules" node -e "require.resolve('lighthouse/node_modules/chrome-launcher'); require.resolve('playwright')"; \
    for p in lighthouse playwright; do \
      mkdir -p "/out/licenses/$p"; find "node_modules/$p" -maxdepth 1 \( -iname 'LICEN[CS]E*' -o -iname 'NOTICE*' \) -type f -exec cp {} "/out/licenses/$p/" \; ; \
      [ -s "/out/licenses/$p/LICENSE" ]; \
    done; \
    NODE_LICENSE_SHA256="$NODE_LICENSE_SHA256" node -e ' \
      const { createHash } = require("node:crypto"); const fs = require("node:fs"); \
      (async () => { \
        const res = await fetch("https://raw.githubusercontent.com/nodejs/node/v" + process.versions.node + "/LICENSE"); \
        if (!res.ok) throw new Error("node LICENSE answered " + res.status); \
        const text = Buffer.from(await res.arrayBuffer()); \
        const got = createHash("sha256").update(text).digest("hex"); \
        if (got !== process.env.NODE_LICENSE_SHA256) throw new Error("node LICENSE sha256 " + got + " is not the pinned one"); \
        fs.mkdirSync("/out/licenses/node", { recursive: true }); fs.writeFileSync("/out/licenses/node/LICENSE", text); \
      })().catch((e) => { console.error(e.message); process.exit(1); });'; \
    node --version | sed 's/^v//' > /out/node-version; \
    chmod -R a+rX,go-w /opt/ratifyr/appscan /out

# ---- Python: one venv, every wheel hash-checked (--require-hashes); appscan and ratifyr-report copied into its
# site-packages (as codescan does) ----
FROM ${OS_BASE} AS pytools
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv \
    && rm -rf /var/lib/apt/lists/*
COPY appscan/requirements.txt /requirements.txt
RUN set -eux; V=/opt/ratifyr/appscan/venv; \
    python3 -m venv --copies "$V"; rm "$V/lib64"; \
    "$V/bin/pip" install --no-cache-dir --require-hashes --no-deps --only-binary=:all: -r /requirements.txt; \
    "$V/bin/pip" uninstall -y pip; find "$V" -name '__pycache__' -prune -exec rm -rf {} +
COPY appscan/src/appscan /opt/ratifyr/appscan/src/appscan
COPY report/src/ratifyr_report /opt/ratifyr/appscan/src/ratifyr_report
RUN set -eux; site="$(/opt/ratifyr/appscan/venv/bin/python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')"; \
    find /opt/ratifyr/appscan/src -name '__pycache__' -prune -exec rm -rf {} +; \
    mv /opt/ratifyr/appscan/src/appscan /opt/ratifyr/appscan/src/ratifyr_report "$site/"; \
    rmdir /opt/ratifyr/appscan/src; chmod -R a+rX,go-w /opt/ratifyr/appscan/venv; \
    /opt/ratifyr/appscan/venv/bin/python -I -c 'import appscan.__main__, appscan.scan, jinja2, yaml'

# ---- data: SBOM of everything appscan ships, generated notices, manifest (tools and versions), and the plain
# files (the two browser scripts at JS_DIR, the smoke twins) as 0644. syft (with cosign to verify it) comes from
# the lock through fetch.sh and stays in this stage. ----
FROM ${OS_BASE} AS data
ARG TARGETARCH
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl jq python3 \
    && rm -rf /var/lib/apt/lists/*
COPY tools.lock.json /lock.json
COPY scripts/fetch.sh /fetch.sh
RUN /fetch.sh "$TARGETARCH" syft cosign
COPY --from=zap /out/opt/ratifyr/appscan/zap /scan/opt/ratifyr/appscan/zap
COPY --from=browser /out/opt/ratifyr/appscan/chromium /scan/opt/ratifyr/appscan/chromium
COPY --from=nodetools /opt/ratifyr/appscan/node /scan/opt/ratifyr/appscan/node
COPY --from=pytools /opt/ratifyr/appscan/venv /scan/opt/ratifyr/appscan/venv
COPY --from=zap /out/licenses /out/licenses
COPY --from=browser /out/licenses /out/licenses
COPY --from=nodetools /out/licenses /out/licenses
COPY --from=nodetools /out/node-version /node-version
COPY LICENSE /out/licenses/LICENSE
COPY scripts/notices.py /notices.py
COPY appscan/preamble.md /preamble.md
COPY appscan/pyproject.toml /pyproject.toml
RUN set -eux; A=/out/opt/ratifyr/appscan; mkdir -p "$A"; \
    SYFT_CHECK_FOR_APP_UPDATE=false /out/opt/ratifyr/tools/syft/bin/syft scan dir:/scan -o spdx-json=/tmp/sbom.spdx.json --quiet; \
    python3 /notices.py --sbom /tmp/sbom.spdx.json --licenses /out/licenses --out /out/licenses/THIRD-PARTY-NOTICES.md --preamble /preamble.md; \
    cp /tmp/sbom.spdx.json "$A/sbom.spdx.json"; \
    appscan="$(sed -n 's/^version = "\(.*\)"$/\1/p' /pyproject.toml | head -1)"; test -n "$appscan"; \
    jq -n --arg now "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg appscan "$appscan" --arg node "$(cat /node-version)" --slurpfile lock /lock.json \
       '{image:"appscan", appscan:$appscan, built_at:$now, tools:(($lock[0].tools|with_entries(select(.key|IN("zap","temurin-jre","lighthouse","playwright","chromium-headless-shell")))|map_values(.version)) + {node:$node})}' \
       > "$A/manifest.json"; \
    jq -r '.tools|to_entries[]|"\(.key) \(.value)"' "$A/manifest.json" > "$A/tools.txt"; \
    rm -rf /out/opt/ratifyr/tools; chmod -R a+rX,go-w /out
COPY appscan/src/appscan/js/lighthouse.mjs appscan/src/appscan/js/ui-probe.mjs /out/opt/ratifyr/appscan/js/
COPY appscan/smoke/ /out/opt/ratifyr/appscan/smoke/
RUN find /out/opt/ratifyr/appscan/js /out/opt/ratifyr/appscan/smoke -type d -exec chmod 0755 {} + \
    && find /out/opt/ratifyr/appscan/js /out/opt/ratifyr/appscan/smoke -type f -exec chmod 0644 {} +

# ---- final: the pinned ubuntu, curl for the route probes, python3 for the venv, and the shared libraries and
# fonts chromium-headless-shell needs on 26.04 (its deb.deps) ----
FROM ${OS_BASE}
# io.modelcontextprotocol.server.name: the MCP Registry entry this image serves (appscan/server.json).
LABEL org.opencontainers.image.title="ratifyr appscan" \
      io.modelcontextprotocol.server.name="io.github.ratifyr/appscan" \
      org.opencontainers.image.description="Running-app checks (OWASP ZAP, Lighthouse, a responsive UI probe, signed-out and production route probes) as one CLI and an MCP server: JSON, SARIF, Markdown, the App Scan report. Part of ratifyr/images (MIT)." \
      org.opencontainers.image.source="https://github.com/ratifyr/images" \
      org.opencontainers.image.vendor="Bancroftway Systems" \
      org.opencontainers.image.licenses="MIT"
# apt-get upgrade carries Ubuntu's security updates into the daily rebuild (as codescan's final stage). The base
# image's /usr/bin/pebble (Canonical's service manager, in no dpkg package, Go stdlib 1.27.3 with six HIGH
# advisories on 2026-12-21) goes: nothing in this image runs it.
RUN apt-get update && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends python3 curl ca-certificates fonts-liberation \
      libnss3 libnspr4 libatk1.0-0t64 libatk-bridge2.0-0t64 libatspi2.0-0t64 libcups2t64 libdbus-1-3 libdrm2 \
      libxkbcommon0 libxcomposite1 libxdamage1 libxext6 libxfixes3 libxrandr2 libgbm1 libasound2t64 \
      libpango-1.0-0 libcairo2 libx11-6 libxcb1 libglib2.0-0t64 libexpat1 libudev1 \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives /usr/bin/pebble \
    && useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin ratifyr
COPY --from=zap /out/opt/ratifyr/appscan/zap /opt/ratifyr/appscan/zap
COPY --from=browser /out/opt/ratifyr/appscan/chromium /opt/ratifyr/appscan/chromium
COPY --from=nodetools /opt/ratifyr/appscan/node /opt/ratifyr/appscan/node
COPY --from=pytools /opt/ratifyr/appscan/venv /opt/ratifyr/appscan/venv
COPY --from=data /out/opt/ratifyr/appscan/ /opt/ratifyr/appscan/
COPY --from=data /out/licenses /licenses
COPY --chmod=0755 appscan/bin/ /opt/ratifyr/appscan/bin/
# Telemetry and update checks off: ZAP runs -silent (appscan.zap), Lighthouse never reports errors unless asked,
# npm's notifier and Playwright's browser download are off, DO_NOT_TRACK for the rest.
ENV PATH="/opt/ratifyr/appscan/bin:/opt/ratifyr/appscan/node/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    CHROME_PATH=/opt/ratifyr/appscan/chromium/chrome-headless-shell \
    PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 \
    DO_NOT_TRACK=1 \
    npm_config_update_notifier=false \
    npm_config_fund=false \
    HOME=/tmp \
    LANG=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1
USER 10001
WORKDIR /work
ENTRYPOINT ["/opt/ratifyr/appscan/bin/appscan"]
CMD ["version"]
