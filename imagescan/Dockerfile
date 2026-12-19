# syntax=docker/dockerfile:1.29
# imagescan: FROM scanbase (trivy+DB, syft, grype+DB, cosign) plus dockle and hadolint under /opt/ratifyr/tools/,
# and a stdlib Python CLI that runs a release image's checks against one policy file: size (the unpacked layer
# sum), trivy (vuln/secret/misconfig with the caller's per-image ignore file), dockle, hadolint (given a
# Dockerfile) and an SBOM with the release syft settings. Docker Scout is not bundled.
# CLI: `imagescan scan|notices|version|tools|selftest|selfcheck|smoke`. Build context = the repository root.
# BASE (required): the scanbase digest CI just published (daily-rebuild.yml passes it); locally
# `--build-arg BASE=ratifyr-scanbase:dev`.
ARG BASE

FROM ${BASE} AS scanbase

# ---- github-release binaries from the lock (sha256 checked, LICENSE fetched and checked, root-owned) ----
FROM ubuntu:26.04 AS fetch
ARG TARGETARCH
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl jq python3 \
    && rm -rf /var/lib/apt/lists/*
COPY tools.lock.json /lock.json
COPY scripts/fetch.sh /fetch.sh
RUN /fetch.sh "$TARGETARCH" dockle hadolint

# ---- data: SBOM of imagescan's tools plus scanbase's, generated notices, manifest ----
FROM ubuntu:26.04 AS data
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN apt-get update && apt-get install -y --no-install-recommends python3 jq ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=scanbase /opt/ratifyr/tools/syft/bin/syft /usr/local/bin/syft
COPY --from=scanbase /licenses /out/licenses
COPY --from=scanbase /opt/ratifyr/tools /scan/opt/ratifyr/tools
COPY --from=fetch /out/opt/ratifyr/tools /scan/opt/ratifyr/tools
COPY --from=fetch /out/licenses /out/licenses
COPY tools.lock.json /lock.json
COPY scripts/notices.py /notices.py
COPY imagescan/preamble.md /preamble.md
RUN set -eux; mkdir -p /out/opt/ratifyr/imagescan; \
    SYFT_CHECK_FOR_APP_UPDATE=false syft scan dir:/scan -o spdx-json=/tmp/sbom.spdx.json --quiet; \
    python3 /notices.py --sbom /tmp/sbom.spdx.json --licenses /out/licenses --out /out/licenses/THIRD-PARTY-NOTICES.md --preamble /preamble.md; \
    cp /tmp/sbom.spdx.json /out/opt/ratifyr/imagescan/sbom.spdx.json; \
    jq -n --arg now "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --slurpfile lock /lock.json \
       '{image:"imagescan", built_at:$now, tools:(($lock[0].tools|with_entries(select(.key|IN("dockle","hadolint"))))|map_values(.version))}' \
       > /out/opt/ratifyr/imagescan/manifest.json; \
    jq -r '.tools|to_entries[]|"\(.key) \(.value)"' /out/opt/ratifyr/imagescan/manifest.json > /out/opt/ratifyr/imagescan/tools.txt; \
    chown -R 0:0 /out; chmod -R a+rX,go-w /out

# ---- final ----
FROM scanbase
LABEL org.opencontainers.image.title="imagescan" \
      org.opencontainers.image.description="Release checks for a container image (size budget, trivy, dockle, hadolint, SBOM) under one policy file: JSON or Markdown. Part of ratifyr/images (MIT)." \
      org.opencontainers.image.source="https://github.com/ratifyr/images" \
      org.opencontainers.image.vendor="Bancroftway Systems" \
      org.opencontainers.image.licenses="MIT"
USER 0
# python3 for the CLI (stdlib only); ca-certificates for the one networked step (a policy with trivy.java_db
# "download" fetches the Java DB; scanbase itself has none). The chiselled base swap replaces this line.
RUN apt-get update && apt-get install -y --no-install-recommends python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives
COPY --from=fetch /out/opt/ratifyr/tools /opt/ratifyr/tools
COPY --from=data /out/opt/ratifyr/imagescan/ /opt/ratifyr/imagescan/
COPY --from=data /out/licenses /licenses
COPY --chmod=0755 imagescan/bin/ /opt/ratifyr/imagescan/bin/
COPY imagescan/src/imagescan /opt/ratifyr/imagescan/lib/imagescan
COPY scripts/notices.py /opt/ratifyr/imagescan/lib/notices.py
COPY imagescan/policies/ /opt/ratifyr/imagescan/policies/
COPY imagescan/smoke/ /opt/ratifyr/imagescan/smoke/
COPY .github/syft-image.yaml /opt/ratifyr/imagescan/syft-image.yaml
ENV PATH="/opt/ratifyr/imagescan/bin:/opt/ratifyr/bin:/opt/ratifyr/tools/trivy/bin:/opt/ratifyr/tools/syft/bin:/opt/ratifyr/tools/grype/bin:/opt/ratifyr/tools/cosign/bin:/opt/ratifyr/tools/dockle/bin:/opt/ratifyr/tools/hadolint/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    TRIVY_SKIP_CHECK_UPDATE=true \
    PYTHONDONTWRITEBYTECODE=1
USER 10001
WORKDIR /work
ENTRYPOINT ["/opt/ratifyr/imagescan/bin/imagescan"]
CMD ["version"]
