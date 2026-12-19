# syntax=docker/dockerfile:1.29
# scanbase: trivy (+DB), syft, grype (+DB), cosign under /opt/ratifyr/tools/<tool>/, licenses under
# /licenses/, telemetry off, non-root. Build context = the repository root (the lock and scripts are
# shared). The final stage's base is one ARG: the Phase 1 spike confirmed the chiselled Ubuntu 26.04
# family (no distroless fallback), so BASE becomes ghcr.io/ratifyr/ratifyr-base/base@sha256:... once
# that image exists. Rule carried from the spike: every package copied into a chiselled image needs
# its /var/lib/dpkg/status.d/<pkg> entry or scanners do not see it (the Go binaries here are found by
# trivy's binary analyzer and do not need one). Until the swap, the useradd line below is the only
# ubuntu-specific step.
ARG BASE=ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

# ---- fetch: download every tool from tools.lock.json, verify sha256, verify upstream signatures ----
FROM ubuntu:26.04 AS fetch
ARG TARGETARCH
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl jq python3 \
    && rm -rf /var/lib/apt/lists/*
COPY tools.lock.json /lock.json
COPY scripts/fetch.sh /fetch.sh
RUN /fetch.sh "$TARGETARCH" trivy syft grype cosign

# ---- data: vulnerability databases, SBOM of the tools, generated notices, manifest ----
FROM fetch AS data
# Inherited from fetch already; stated again so hadolint sees which shell this stage's RUNs use.
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
COPY scripts/notices.py /notices.py
COPY scanbase/preamble.md /preamble.md
ENV TRIVY_CACHE_DIR=/out/opt/ratifyr/data/trivy \
    GRYPE_DB_CACHE_DIR=/out/opt/ratifyr/data/grype \
    TRIVY_SKIP_VERSION_CHECK=true GRYPE_CHECK_FOR_APP_UPDATE=false SYFT_CHECK_FOR_APP_UPDATE=false DO_NOT_TRACK=1
RUN set -eu; \
    T=/out/opt/ratifyr/tools; \
    "$T/trivy/bin/trivy" image --download-db-only --cache-dir "$TRIVY_CACHE_DIR"; \
    "$T/grype/bin/grype" db update; \
    "$T/syft/bin/syft" scan "dir:$T" -o spdx-json=/tmp/sbom.spdx.json --quiet; \
    python3 /notices.py --sbom /tmp/sbom.spdx.json --licenses /out/licenses --out /out/licenses/THIRD-PARTY-NOTICES.md --preamble /preamble.md; \
    cp /tmp/sbom.spdx.json /out/opt/ratifyr/sbom.spdx.json; \
    trivy_db_at="$(jq -r '.UpdatedAt' "$TRIVY_CACHE_DIR/db/metadata.json")"; \
    grype_db_at="$("$T/grype/bin/grype" db status -o json | jq -r '.built // empty')"; \
    test -n "$trivy_db_at" && test -n "$grype_db_at"; \
    jq -n --arg now "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg t "$trivy_db_at" --arg g "$grype_db_at" \
       --slurpfile lock /lock.json \
       '{image:"scanbase", built_at:$now, tools:(($lock[0].tools|with_entries(select(.key|IN("trivy","syft","grype","cosign"))))|map_values(.version)), databases:{trivy:{updated_at:$t}, grype:{updated_at:$g}}}' \
       > /out/opt/ratifyr/manifest.json; \
    jq -r '.tools|to_entries[]|"\(.key) \(.value)"' /out/opt/ratifyr/manifest.json > /out/opt/ratifyr/tools.txt; \
    chmod -R a+rX /out

# ---- final ----
FROM ${BASE}
LABEL org.opencontainers.image.title="scanbase" \
      org.opencontainers.image.description="trivy, syft, grype and cosign with their databases, telemetry off, non-root. Part of ratifyr/images (MIT)." \
      org.opencontainers.image.source="https://github.com/ratifyr/images" \
      org.opencontainers.image.vendor="Bancroftway Systems" \
      org.opencontainers.image.licenses="MIT"
COPY --from=data /out/opt/ratifyr /opt/ratifyr
COPY --from=data /out/licenses /licenses
COPY LICENSE /licenses/LICENSE
COPY --chmod=0755 scanbase/bin/ /opt/ratifyr/bin/
COPY scanbase/smoke/ /opt/ratifyr/smoke/
# Telemetry opt-outs (telemetry segment section 3 rows for these tools) and offline defaults: the
# baked databases are used unless the caller overrides (a networked refresh sets TRIVY_SKIP_DB_UPDATE=false).
ENV PATH="/opt/ratifyr/bin:/opt/ratifyr/tools/trivy/bin:/opt/ratifyr/tools/syft/bin:/opt/ratifyr/tools/grype/bin:/opt/ratifyr/tools/cosign/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    TRIVY_CACHE_DIR=/opt/ratifyr/data/trivy \
    TRIVY_CACHE_BACKEND=memory \
    TRIVY_SKIP_DB_UPDATE=true \
    TRIVY_SKIP_JAVA_DB_UPDATE=true \
    TRIVY_SKIP_VERSION_CHECK=true \
    GRYPE_DB_CACHE_DIR=/opt/ratifyr/data/grype \
    GRYPE_DB_AUTO_UPDATE=false \
    GRYPE_DB_VALIDATE_AGE=false \
    GRYPE_CHECK_FOR_APP_UPDATE=false \
    SYFT_CHECK_FOR_APP_UPDATE=false \
    DO_NOT_TRACK=1 \
    HOME=/tmp
# useradd exists on ubuntu:26.04; the chiselled base swap replaces this line with a copied passwd entry.
# No chown/chmod over /opt/ratifyr here: COPY already lands root-owned, and a recursive chown would
# copy the 5 GB of databases into a second layer (the sandbox image's 1 GB chown layer, again).
# ca-certificates: plain ubuntu:26.04 ships no CA bundle, and cosign, a networked trivy/grype DB refresh
# (TRIVY_SKIP_DB_UPDATE=false) and the sandbox's session-start scan-data refresh all need TLS (codescan and
# imagescan install it as well). The selftest asserts the bundle. apt-get upgrade: the pinned ubuntu
# digest moves only every few weeks, so this line is what carries Ubuntu's security updates for the
# packages the base already has (libc6, ...) into the daily rebuild -- and into codescan and imagescan,
# which build on this image.
RUN apt-get update && apt-get upgrade -y --no-install-recommends && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives \
    && useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin ratifyr
USER 10001
WORKDIR /work
ENTRYPOINT ["/opt/ratifyr/bin/scanbase"]
CMD ["version"]
