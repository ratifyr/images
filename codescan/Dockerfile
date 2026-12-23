# syntax=docker/dockerfile:1.29
# codescan: scanbase's trivy (+DB) and syft (not grype, its 3.6 GB database, or cosign: codescan and ratifyr's
# scan use neither) plus semgrep with the two MIT rule packs (never the registry packs), checkov, lizard,
# interrogate (one hash-pinned venv), bandit (a venv of its own), jscpd and the eslint-security toolchain (one
# integrity-pinned npm tree), osv-scanner with its offline databases, scc and gitleaks, under
# /opt/ratifyr/codescan/ and /opt/ratifyr/tools/, on scanbase's own OS base. CLI:
# `codescan scan|mcp|tools|version|selftest|smoke|badge`.
# Build context = the repository root. BASE (required): the scanbase digest CI just published
# (daily-rebuild.yml passes it); locally `--build-arg BASE=ratifyr-scanbase:dev`. OS_BASE: the same pinned
# ubuntu as scanbase's BASE (Renovate moves both).
ARG BASE
ARG OS_BASE=ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
ARG NODE_IMAGE=node:22.23.5-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb

FROM ${BASE} AS scanbase

# ---- github-release binaries from the lock (sha256 checked, LICENSE fetched and checked) ----
FROM ubuntu:26.04 AS fetch
ARG TARGETARCH
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl jq python3 \
    && rm -rf /var/lib/apt/lists/*
COPY tools.lock.json /lock.json
COPY scripts/fetch.sh /fetch.sh
RUN /fetch.sh "$TARGETARCH" gitleaks scc osv-scanner
# gitleaks' own default rules, copied out of the binary, without the allowlist entries that skip vendored code
COPY codescan/src/codescan/gitleaks_base.py /gitleaks_base.py
RUN python3 /gitleaks_base.py /out/opt/ratifyr/tools/gitleaks/bin/gitleaks > /out/opt/ratifyr/tools/gitleaks/base.toml

# ---- osv-scanner offline databases: one seed lockfile per ecosystem in scope (npm, NuGet, PyPI), as the
# agent sandbox does -- osv-scanner downloads a database only for an ecosystem it finds a lockfile for ----
FROM fetch AS osvdb
# Inherited from fetch already; stated again so hadolint sees which shell this stage's RUNs use.
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN set -eux; mkdir -p /seed /out/opt/ratifyr/data/osv; \
    printf '%s' '{"name":"seed","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"seed","version":"1.0.0","dependencies":{"lodash":"4.17.20"}},"node_modules/lodash":{"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"}}}' > /seed/package-lock.json; \
    printf '%s' '{"version":1,"dependencies":{".NETCoreApp,Version=v8.0":{"Newtonsoft.Json":{"type":"Direct","requested":"[13.0.1, )","resolved":"13.0.1","contentHash":"seed"}}}}' > /seed/packages.lock.json; \
    echo 'requests==2.31.0' > /seed/requirements.txt; \
    ( /out/opt/ratifyr/tools/osv-scanner/bin/osv-scanner scan source --recursive --download-offline-databases \
        --local-db-path /out/opt/ratifyr/data/osv --offline-vulnerabilities /seed || true ); \
    for e in npm NuGet PyPI; do test -s "/out/opt/ratifyr/data/osv/osv-scalibr/$e/all.zip" || { echo "OSV db missing for $e" >&2; exit 1; }; done; \
    date -u +%Y-%m-%dT%H:%M:%SZ > /out/opt/ratifyr/data/osv/DOWNLOADED_AT; \
    chmod -R a+rX,go-w,a-x+X /out/opt/ratifyr/data/osv

# ---- semgrep rule packs at the lock's commit SHAs: LICENSE checked against the lock, no non-permissive text ----
FROM ubuntu:26.04 AS rules
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git jq \
    && rm -rf /var/lib/apt/lists/*
COPY tools.lock.json /lock.json
# ratifyr's platform pack (MIT, first-party: codescan/semgrep-platform/NOTICE). Only --profile ratifyr reads
# it; the default profile's general pass names each vendored pack instead of this directory
# (tools.vendored_rule_packs).
COPY codescan/semgrep-platform/aidw-platform/*.yaml codescan/semgrep-platform/NOTICE /out/opt/ratifyr/codescan/semgrep-rules/aidw-platform/
# Its `semgrep --test` fixtures, outside semgrep-rules so no scan loads them: the selftest runs them.
COPY codescan/semgrep-platform/tests/ /out/opt/ratifyr/codescan/semgrep-platform-tests/
RUN set -eux; R=/out/opt/ratifyr/codescan/semgrep-rules; mkdir -p "$R" /out/licenses; : > "$R/MANIFEST"; \
    for key in $(jq -r '.rule_packs | keys[]' /lock.json); do \
      url="$(jq -r ".rule_packs[\"$key\"].package" /lock.json)"; sha="$(jq -r ".rule_packs[\"$key\"].currentDigest" /lock.json)"; \
      lsha="$(jq -r ".rule_packs[\"$key\"].license_sha256" /lock.json)"; pack="$(basename "$url" .git)"; \
      git clone -q --filter=blob:none "$url" "/tmp/$pack"; git -C "/tmp/$pack" checkout -q "$sha"; \
      echo "$lsha  /tmp/$pack/LICENSE" | sha256sum -c - >/dev/null || { echo "rule pack $pack LICENSE does not match the lock" >&2; exit 1; }; \
      mkdir -p "$R/$pack" "/out/licenses/semgrep-rules-$pack"; cp "/tmp/$pack/LICENSE" "$R/$pack/LICENSE"; cp "/tmp/$pack/LICENSE" "/out/licenses/semgrep-rules-$pack/LICENSE"; \
      for sub in $(jq -r ".rule_packs[\"$key\"].subdirs[]" /lock.json); do cp -R "/tmp/$pack/$sub" "$R/$pack/"; done; \
      echo "$url $sha $(jq -r ".rule_packs[\"$key\"].license" /lock.json)" >> "$R/MANIFEST"; rm -rf "/tmp/$pack"; \
    done; \
    find "$R" -name '*.test.*' -delete; \
    hits="$(find "$R" \( -name '*.yaml' -o -name '*.yml' \) -exec grep -lEi 'Semgrep Rules License|Commons Clause' {} + || true)"; \
    [ -z "$hits" ] || { echo "non-permissive rule text made it into the image: $hits" >&2; exit 1; }; \
    test -n "$(find "$R" \( -name '*.yaml' -o -name '*.yml' \) -print -quit)"; \
    chmod -R a+rX,go-w /out

# ---- Python scanners: one venv, every wheel hash-checked (--require-hashes), the package installed into it.
# bandit gets a venv of its own (/opt/ratifyr/codescan/bandit): ratifyr's workspace runs bandit in its quick
# checks and takes that one directory, never semgrep's and checkov's ----
FROM ubuntu:26.04 AS pytools
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv ca-certificates curl jq \
    && rm -rf /var/lib/apt/lists/*
COPY codescan/requirements.txt codescan/requirements-bandit.txt /
COPY tools.lock.json /lock.json
# License text: from the wheel's dist-info, else (semgrep's wheel carries none) the lock's license_url
# at the pinned tag, checked against license_sha256.
RUN set -eux; V=/opt/ratifyr/codescan/venv B=/opt/ratifyr/codescan/bandit; \
    for v in "$V:/requirements.txt" "$B:/requirements-bandit.txt"; do \
      python3 -m venv --copies "${v%%:*}"; rm "${v%%:*}/lib64"; \
      "${v%%:*}/bin/pip" install --no-cache-dir --require-hashes --no-deps --only-binary=:all: -r "${v#*:}"; \
    done; \
    mkdir -p /out/licenses; purelib='import sysconfig; print(sysconfig.get_paths()["purelib"])'; \
    site="$("$V/bin/python" -c "$purelib")"; bsite="$("$B/bin/python" -c "$purelib")"; \
    for t in semgrep checkov bandit lizard interrogate; do \
      s="$site"; [ "$t" = bandit ] && s="$bsite"; \
      set -- "$s/$t"-*.dist-info; d="$1"; mkdir -p "/out/licenses/$t"; \
      find "$d" \( -iname 'LICEN[CS]E*' -o -iname 'COPYING*' -o -iname 'NOTICE*' \) -type f -exec cp {} "/out/licenses/$t/" \; ; \
      if [ -z "$(find "/out/licenses/$t" -mindepth 1 -print -quit)" ]; then \
        url="$(jq -r ".tools[\"$t\"].license_url // empty" /lock.json | sed "s/{version}/$(jq -r ".tools[\"$t\"].version" /lock.json)/g")"; \
        [ -n "$url" ] || { echo "no license file in $d and no license_url in the lock for $t" >&2; exit 1; }; \
        curl -fsSL --retry 3 --retry-all-errors -o "/out/licenses/$t/LICENSE" "$url"; \
        echo "$(jq -r ".tools[\"$t\"].license_sha256" /lock.json)  /out/licenses/$t/LICENSE" | sha256sum -c - >/dev/null \
          || { echo "LICENSE sha256 mismatch for $t" >&2; exit 1; }; \
      fi; \
      [ -s "/out/licenses/$t/LICENSE" ] || { set -- "/out/licenses/$t"/*; cp "$1" "/out/licenses/$t/LICENSE"; }; \
    done; \
    find "$V" "$B" -name '__pycache__' -prune -exec rm -rf {} +; chmod -R a+rX,go-w "$B"
# The package and the shared report package it imports (report/: page, badges, SARIF, brand).
COPY codescan/src/codescan /opt/ratifyr/codescan/src/codescan
COPY report/src/ratifyr_report /opt/ratifyr/codescan/src/ratifyr_report
RUN set -eux; site="$(/opt/ratifyr/codescan/venv/bin/python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')"; \
    find /opt/ratifyr/codescan/src -name '__pycache__' -prune -exec rm -rf {} +; \
    mv /opt/ratifyr/codescan/src/codescan /opt/ratifyr/codescan/src/ratifyr_report "$site/"; \
    rmdir /opt/ratifyr/codescan/src; chmod -R a+rX,go-w /opt/ratifyr/codescan/venv

# ---- Node scanners: node binary + one integrity-pinned npm tree (eslint-security toolchain and jscpd) ----
FROM ${NODE_IMAGE} AS nodetools
ARG NODE_LICENSE_SHA256=c738ae413cf561f174e34f6961f8ca458aae2369a73640dda6234c629b98bcc4
WORKDIR /opt/ratifyr/codescan/lint
COPY codescan/lint/package.json codescan/lint/package-lock.json codescan/lint/eslint.config.mjs ./
COPY tools.lock.json /lock.json
COPY codescan/lint/licenses.mjs /licenses.mjs
# No symlinks under /opt/ratifyr (scanbase's selftest flags any o+w path): the tools run as
# `node <package script>`, so the node_modules/.bin links go; the venv is made with --copies.
RUN set -eux; npm ci --ignore-scripts --no-audit --no-fund --omit=dev; find node_modules -type l -delete; \
    mkdir -p /out/licenses /opt/ratifyr/codescan/node/bin; cp /usr/local/bin/node /opt/ratifyr/codescan/node/bin/node; \
    for p in eslint eslint-plugin-security eslint-plugin-sonarjs typescript; do \
      mkdir -p "/out/licenses/$p"; find "node_modules/$p" -maxdepth 1 \( -iname 'LICEN[CS]E*' -o -iname 'NOTICE*' \) -type f -exec cp {} "/out/licenses/$p/" \; ; \
      [ -s "/out/licenses/$p/LICENSE" ] || { set -- "/out/licenses/$p"/*; cp "$1" "/out/licenses/$p/LICENSE"; }; \
    done; \
    NODE_LICENSE_SHA256="$NODE_LICENSE_SHA256" node /licenses.mjs; \
    chmod -R a+rX,go-w /opt/ratifyr/codescan /out

# ---- data: SBOM of everything codescan ships (its tools plus scanbase's trivy and syft), generated notices,
# manifest ----
FROM ubuntu:26.04 AS data
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN apt-get update && apt-get install -y --no-install-recommends python3 jq ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=scanbase /opt/ratifyr/tools/syft/bin/syft /usr/local/bin/syft
COPY --from=scanbase /licenses/LICENSE /out/licenses/LICENSE
COPY --from=scanbase /licenses/trivy /out/licenses/trivy
COPY --from=scanbase /licenses/syft /out/licenses/syft
COPY --from=scanbase /opt/ratifyr/manifest.json /scanbase-manifest.json
COPY --from=scanbase /opt/ratifyr/tools/trivy /scan/opt/ratifyr/tools/trivy
COPY --from=scanbase /opt/ratifyr/tools/syft /scan/opt/ratifyr/tools/syft
COPY --from=fetch /out/opt/ratifyr/tools /scan/opt/ratifyr/tools
COPY --from=fetch /out/licenses /out/licenses
COPY --from=rules /out/licenses /out/licenses
COPY --from=pytools /out/licenses /out/licenses
COPY --from=nodetools /out/licenses /out/licenses
COPY --from=pytools /opt/ratifyr/codescan/venv /scan/opt/ratifyr/codescan/venv
COPY --from=pytools /opt/ratifyr/codescan/bandit /scan/opt/ratifyr/codescan/bandit
COPY --from=nodetools /opt/ratifyr/codescan /scan/opt/ratifyr/codescan
COPY --from=osvdb /out/opt/ratifyr/data/osv/DOWNLOADED_AT /osv-downloaded-at
COPY tools.lock.json /lock.json
COPY scripts/notices.py /notices.py
COPY codescan/preamble.md /preamble.md
RUN set -eux; mkdir -p /out/opt/ratifyr/codescan; \
    SYFT_CHECK_FOR_APP_UPDATE=false syft scan dir:/scan -o spdx-json=/tmp/sbom.spdx.json --quiet; \
    python3 /notices.py --sbom /tmp/sbom.spdx.json --licenses /out/licenses --out /out/licenses/THIRD-PARTY-NOTICES.md --preamble /preamble.md; \
    cp /tmp/sbom.spdx.json /out/opt/ratifyr/codescan/sbom.spdx.json; \
    jq -n --arg now "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg osv "$(cat /osv-downloaded-at)" --slurpfile lock /lock.json \
       --slurpfile sb /scanbase-manifest.json \
       '{image:"codescan", built_at:$now, tools:(($sb[0].tools|{trivy,syft}) + (($lock[0].tools|with_entries(select(.key|IN("semgrep","checkov","bandit","lizard","interrogate","jscpd","eslint","osv-scanner","scc","gitleaks"))))|map_values(.version))), rule_packs:($lock[0].rule_packs|map_values(.currentDigest)), databases:{trivy:$sb[0].databases.trivy, osv:{downloaded_at:$osv}}}' \
       > /out/opt/ratifyr/codescan/manifest.json; \
    jq -r '.tools|to_entries[]|"\(.key) \(.value)"' /out/opt/ratifyr/codescan/manifest.json > /out/opt/ratifyr/codescan/tools.txt; \
    chmod -R a+rX /out

# ---- final: scanbase's OS base, not scanbase itself, so grype, its database and cosign never ship ----
FROM ${OS_BASE}
# io.modelcontextprotocol.server.name: the MCP Registry entry this image serves (codescan/server.json).
LABEL org.opencontainers.image.title="ratifyr codescan" \
      io.modelcontextprotocol.server.name="io.github.ratifyr/codescan" \
      org.opencontainers.image.description="Static code scanners (semgrep with MIT rule packs, checkov, bandit, eslint-security, jscpd, lizard, interrogate, osv-scanner, gitleaks, scc, trivy, syft) as one CLI and an MCP server: JSON, SARIF, Markdown, the Code Health report. Part of ratifyr/images (MIT)." \
      org.opencontainers.image.source="https://github.com/ratifyr/images" \
      org.opencontainers.image.vendor="Bancroftway Systems" \
      org.opencontainers.image.licenses="MIT"
# As scanbase's final stage: apt-get upgrade carries Ubuntu's security updates into the daily rebuild;
# ca-certificates for ratifyr's networked scan-data refresh, which runs trivy and osv-scanner from this
# image. Plus python3 for the venv and git for the scan's file list (`git ls-files`, `git check-ignore`).
# The chiselled base swap replaces this apt line with ratifyr-base/python plus a git slice.
RUN apt-get update && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends python3 git ca-certificates \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives \
    && useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin ratifyr
COPY --from=scanbase /opt/ratifyr/tools/trivy /opt/ratifyr/tools/trivy
COPY --from=scanbase /opt/ratifyr/tools/syft /opt/ratifyr/tools/syft
COPY --from=scanbase /opt/ratifyr/data/trivy /opt/ratifyr/data/trivy
COPY --from=fetch /out/opt/ratifyr/tools /opt/ratifyr/tools
COPY --from=osvdb /out/opt/ratifyr/data/osv /opt/ratifyr/data/osv
COPY --from=rules /out/opt/ratifyr/codescan/semgrep-rules /opt/ratifyr/codescan/semgrep-rules
COPY --from=rules /out/opt/ratifyr/codescan/semgrep-platform-tests /opt/ratifyr/codescan/semgrep-platform-tests
COPY --from=pytools /opt/ratifyr/codescan/venv /opt/ratifyr/codescan/venv
COPY --from=pytools /opt/ratifyr/codescan/bandit /opt/ratifyr/codescan/bandit
COPY --from=nodetools /opt/ratifyr/codescan/lint /opt/ratifyr/codescan/lint
COPY --from=nodetools /opt/ratifyr/codescan/node /opt/ratifyr/codescan/node
COPY --from=data /out/opt/ratifyr/codescan/ /opt/ratifyr/codescan/
COPY --from=data /out/licenses /licenses
COPY --chmod=0755 codescan/bin/ /opt/ratifyr/codescan/bin/
COPY codescan/smoke/ /opt/ratifyr/codescan/smoke/
# semgrep prefixes every rule id with its rule file's path as given; the agent's ids (and the finding keys and
# scan-policy scopes built on them) read opt.aidw.semgrep-rules.<pack>..., so the packs answer at that path too.
# ratifyr runs its full check in a container from this image, with the commands its workspace runs, and those
# name node as /usr/local/bin/node (the workspace's newest Node) and bandit by its bare name, so codescan's node
# and bandit answer there too.
RUN mkdir -p /opt/aidw /usr/local/bin && ln -s /opt/ratifyr/codescan/semgrep-rules /opt/aidw/semgrep-rules \
    && ln -s /opt/ratifyr/codescan/node/bin/node /usr/local/bin/node \
    && ln -s /opt/ratifyr/codescan/bandit/bin/bandit /usr/local/bin/bandit
# scanbase's telemetry opt-outs and offline trivy defaults for the two tools codescan takes from it.
ENV PATH="/opt/ratifyr/codescan/bin:/opt/ratifyr/codescan/node/bin:/opt/ratifyr/tools/trivy/bin:/opt/ratifyr/tools/syft/bin:/opt/ratifyr/tools/gitleaks/bin:/opt/ratifyr/tools/scc/bin:/opt/ratifyr/tools/osv-scanner/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    TRIVY_CACHE_DIR=/opt/ratifyr/data/trivy \
    TRIVY_CACHE_BACKEND=memory \
    TRIVY_SKIP_DB_UPDATE=true \
    TRIVY_SKIP_JAVA_DB_UPDATE=true \
    TRIVY_SKIP_VERSION_CHECK=true \
    SYFT_CHECK_FOR_APP_UPDATE=false \
    DO_NOT_TRACK=1 \
    HOME=/tmp \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0 \
    npm_config_update_notifier=false \
    npm_config_fund=false \
    PYTHONDONTWRITEBYTECODE=1
USER 10001
WORKDIR /work
ENTRYPOINT ["/opt/ratifyr/codescan/bin/codescan"]
CMD ["version"]
