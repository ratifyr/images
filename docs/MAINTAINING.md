# How the images are built, tested and published

[![bases](https://github.com/ratifyr/images/actions/workflows/bases.yml/badge.svg)](https://github.com/ratifyr/images/actions/workflows/bases.yml)
[![daily rebuild](https://github.com/ratifyr/images/actions/workflows/daily-rebuild.yml/badge.svg)](https://github.com/ratifyr/images/actions/workflows/daily-rebuild.yml)
[![CodeQL](https://github.com/ratifyr/images/actions/workflows/codeql.yml/badge.svg)](https://github.com/ratifyr/images/security/code-scanning)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/ratifyr/images/badge)](https://scorecard.dev/viewer/?uri=github.com/ratifyr/images)
[![drift](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fdrift.json)](https://github.com/ratifyr/images/actions/workflows/drift.yml)
[![Code Health](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fhealth.json)](https://github.com/ratifyr/images/actions/workflows/quality.yml)
[![security](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fsecurity.json)](https://github.com/ratifyr/images/actions/workflows/quality.yml)
[![maintainability](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fmaintainability.json)](https://github.com/ratifyr/images/actions/workflows/quality.yml)
[![complexity](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fcomplexity.json)](https://github.com/ratifyr/images/actions/workflows/quality.yml)
[![duplication](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fduplication.json)](https://github.com/ratifyr/images/actions/workflows/quality.yml)
[![coverage](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fcoverage.json)](https://github.com/ratifyr/images/actions/workflows/quality.yml)
[![imagescan scanbase](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fbadge-scanbase.json)](https://github.com/ratifyr/images/actions/workflows/daily-rebuild.yml)
[![imagescan codescan](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fbadge-codescan.json)](https://github.com/ratifyr/images/actions/workflows/daily-rebuild.yml)
[![imagescan imagescan](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fbadge-imagescan.json)](https://github.com/ratifyr/images/actions/workflows/daily-rebuild.yml)
[![imagescan toolchain](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fbadge-toolchain.json)](https://github.com/ratifyr/images/actions/workflows/daily-rebuild.yml)
[![imagescan appscan](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fbadge-appscan.json)](https://github.com/ratifyr/images/actions/workflows/daily-rebuild.yml)
[![imagescan base](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fbadge-base.json)](https://github.com/ratifyr/images/actions/workflows/bases.yml)
[![imagescan base-python](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fbadge-base-python.json)](https://github.com/ratifyr/images/actions/workflows/bases.yml)
[![imagescan base-node](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fbadge-base-node.json)](https://github.com/ratifyr/images/actions/workflows/bases.yml)
[![License: MIT](https://img.shields.io/github/license/ratifyr/images)](LICENSE)

For maintainers and anyone who wants the details. The plain-language overview is the
[README](../README.md). No tool is installed twice across the images: a tool lives in exactly one image and
the others receive it by `COPY --from` (`scripts/check-no-duplicate-tools.sh` enforces it). The ratifyr
sandbox composes them (`FROM toolchain` plus `COPY --from`) and never chains them.

## Versions: "latest" means latest stable, moved by a robot

One `tools.lock.json` pins every tool: version, download URL, sha256 per architecture, SPDX license
and its hash, and how the upstream release is signed. Renovate opens a pull request for every new
**stable** release (no pre-release, RC or nightly) after a **7-day cool-off**; `lock-bump.yml`
re-resolves the hashes from the upstream checksum files and verifies the upstream signature or
attestation, and a signed upstream that does not verify fails the pull request. Patch and minor
bumps merge themselves once L0 and L1 are green; majors and SDK changes wait for a human after L0,
L1 and L1.5. Base-image digests move the same way. Apt packages inside `toolchain` are unpinned on
purpose: the image digest is the pin and the daily rebuild carries the security updates.

A gitleaks bump rebuilds codescan's `base.toml`: `codescan/src/codescan/gitleaks_base.py` copies the default
rules out of the new binary and keeps only the allowlist entries in its `KEEP` list, so a secret committed in
vendored code is still found. If the new default config no longer has a `KEEP` entry, the codescan build fails
and names it. Judge the new entries, update `KEEP`, and rebuild. An entry upstream adds is scanned until someone
adds it to `KEEP`.

**Scanner data** (Trivy, Grype and OSV databases, checkov policies, gitleaks rules) is baked at
build, so `scanbase` and `codescan` **rebuild every day** even with no tool bump; `manifest.json`
inside each image records every database version. A weekly `drift` job turns red when any pin is
more than 30 days behind the latest stable release, when the newest scanbase database is older than
2 days, or when a published `v*` image has no corresponding-source artifact.

## Tests: four levels

| Level | Time | Network | Runs | Proves |
|---|---|---|---|---|
| **L0 `selftest`** | under 2 min | none, as the platform user (uid 10001) | every build | every tool answers its version command with the locked version; databases present; telemetry and offline env keys set; `/licenses/<tool>/LICENSE` and the generated notices present; nothing world-writable, no executables under `data/` |
| **L1 `smoke`** | under 15 min | none | every lock-bump PR and every build | the output-format contract: per scanner a fixture with known findings **and a clean twin**. Counts are recorded from a real run (`RECORD=1`) into `smoke/expectations.json`; a change fails until a human updates the file with a reason. Vulnerability databases move daily, so the vulnerable fixture asserts "at least N" plus one named advisory that must keep appearing; the clean twin and the SBOM package counts are exact |
| **L1.5 `headless-stage`** | about 15–20 min | yes | nightly on ratifyr's `dev`; every tool-major and SDK add/drop PR | ratifyr's headless runner to a named early stage per bundled stack on the candidate sandbox |
| **L2 `headless`** | hours, LLM cost | yes | every ratifyr release tag only (two stacks minimum) as a `workflow_call` job on a self-hosted runner, plus on demand | a real pipeline run per bundled stack reaches merge-ready; the tag and `:latest` are applied only afterwards |

## Publishing

`release.yml` (reusable) builds from the lock, runs L0 and L1, scans the image, generates the SPDX
SBOM and judges it with `scripts/image-license-gate.sh` (Python licenses filled from the image's own
metadata, then `scripts/license-policy.mjs`; Go modules inside compiled tools are covered by the
per-tool notices, not by this step), pushes multi-arch to `ghcr.io/ratifyr/<image>`
and Docker Hub as `:YYYY.MM.DD`, `:vX.Y.Z` and `:latest`, attaches SLSA Build **L2** provenance
(GitHub-hosted runner; L3 is not claimed) and a cosign keyless signature. Verify a pull with
`cosign verify ghcr.io/ratifyr/<image>@<digest> --certificate-identity-regexp '^https://github.com/ratifyr/images/' --certificate-oidc-issuer https://token.actions.githubusercontent.com`
or `gh attestation verify oci://ghcr.io/ratifyr/<image>@<digest> --owner ratifyr`.

A codescan release: set the new version in `codescan/server.json` (both places), `codescan/pyproject.toml` and
`report.VERSION` (the report and the MCP server show it); a change under `report/` (the shared `ratifyr-report`
package the image installs beside codescan) also bumps `report/pyproject.toml` and needs a codescan release,
push, then run `daily-rebuild.yml` with `codescan_version=vX.Y.Z`. After the codescan build passes, its
`mcp-registry-codescan` job publishes `server.json` to the MCP Registry (`mcp-registry.yml`, GitHub OIDC, no secret).
Its `github-release-codescan` job (`github-release.yml`) tags the commit `codescan-vX.Y.Z` and creates the GitHub
Release, with notes from `scripts/release-notes.py`: the commits to `codescan/` and `report/` since the previous
codescan release, Renovate's apart, and every CVE or GHSA id they name. appscan's releases get the same
(`github-release-appscan`, tags `appscan-vX.Y.Z`).

An appscan release: set the new version in `appscan/server.json` (both places: `version` and the image tag
in `identifier`), `appscan/pyproject.toml` and `VERSION` in `appscan/src/appscan/report.py` (the result, the
report and the MCP server show it); push, then run `daily-rebuild.yml` with `appscan_version=vX.Y.Z`. After
the appscan build passes, its `mcp-registry-appscan` job publishes `appscan/server.json` (`mcp-registry.yml`
with `image: appscan`); run by hand, `mcp-registry.yml` republishes codescan's `server.json` only (a
dispatch takes no input). appscan rebuilds every day like `toolchain` (Ubuntu's security updates; its
tools move only through `tools.lock.json`), and its imagescan badge (`badge-appscan.json`) goes to the
`badges` branch with the others. The Action (`appscan/action.yml`) is tested for real by `appscan-action.yml` on every pull request
that touches `appscan/`: it starts `appscan/sample` from its start file, scans it with the published
`:latest` image and checks the exit code and every output (it passes with a notice until the first release).

On every pull request, `pr-build.yml` runs `release.yml` with the push off for each image the change
touches (`scripts/pr-images.py` picks them: the image's directory, a file its Dockerfile copies, its
imagescan policy, or a `tools.lock.json` entry it installs). Renovate automerges only once those are
green, so a bump that breaks an image stays out of `main`.

## Licenses inside the images

Every image carries `/licenses/LICENSE` (MIT, this repository), `/licenses/THIRD-PARTY-NOTICES.md`
generated by `scripts/notices.py` from the image SBOM and the license texts on disk (never typed by
hand; the preamble is the only hand-written part), and `/licenses/<tool>/` with each tool's upstream
LICENSE and NOTICE. `license-policy.json` (this repository's own; the scripts that apply it are shared with ratifyr, see
`CONTRIBUTING.md`) classifies every SPDX id:
permissive ships with attribution; copyleft is allowed only as a separately executed program with an
exceptions entry and its exact-version source published as `ghcr.io/ratifyr/<image>-sources:<tag>`
(`release.yml` fetches it before the image is pushed with the shared `scripts/release-sources.py`, from
the license-judged SBOM plus the copyleft release binaries syft cannot see inside, declared from the
lock by `scripts/lock-components.py` -- hadolint; one unavailable archive fails the release);
anything proprietary needs a quoted redistribution grant; unknown fails.

## Retention

`v*` tags and every `*-sources:*` artifact are never deleted (the corresponding source must outlive
the binary it belongs to). Daily `:YYYY.MM.DD` tags are deleted after 30 days unless a ratifyr lock
references them (`gc.yml` reads ratifyr's `.github/base-images.lock` and keeps every digest it pins;
if the lock cannot be read, nothing is deleted); `tree-*` and bare-sha tags after 90 days; untagged
versions after a day. `gc.yml` is a dry run by default: the daily schedule only prints the candidate
list, and deleting needs a manual run with `delete: true`.

## Telemetry

Every tool's update check and telemetry is switched off through environment variables baked into
the image (`TRIVY_SKIP_VERSION_CHECK`, `GRYPE_CHECK_FOR_APP_UPDATE`, `SYFT_CHECK_FOR_APP_UPDATE`,
`DO_NOT_TRACK`, and so on); L0 asserts they are set. The only network the scanners use is the
database download at build time, and at run time only when a caller explicitly turns the update
flags back on. `toolchain` also sets `MISE_DISABLE_UPDATE_WARNING=1`: without it every `mise --version`
fetches `https://mise.jdx.dev/releases.tsv`.

## SDKs in `toolchain`: two majors baked, the rest on demand

The newest of each runtime is the default; a repository selects the other with its ecosystem's own
file. .NET: both SDKs side by side in `/opt/dotnet`, `global.json` picks. Node.js: mise *system*
installs under `/usr/local/share/mise` with system shims first on `PATH`; a session points
`MISE_DATA_DIR` at a writable directory for versions it installs on demand and still resolves the
baked ones (mise layers them natively; nothing is copied or hard-linked). Python: uv-managed installs
in `/opt/ratifyr/python`, `python3.<minor>` and `python` (the newest) in `/usr/local/bin`; `python3`
stays Ubuntu's own for platform scripts. `scripts/supported-toolchains.py` prints the table.

`toolchain`'s L1 `smoke` is the SDK matrix: for every baked major it scaffolds, builds and tests the
smallest real project (`dotnet new xunit` + `dotnet test` per SDK via `global.json`, `npm init` +
`node --test` per Node via `mise x node@<major>`, `uv venv` + `pytest` per CPython), plus the cheapest
real scaffold per ecosystem from ratifyr/stacks (`dotnet new webapi --use-controllers` + build, the
FastAPI venv + TestClient test, `create-next-app` + `next build`). A case passes only when it succeeds
**and** the version that ran has the expected major: `mise x node@22` silently runs the newest Node
when 22 is not baked. **This smoke is networked** (NuGet, npm and PyPI restores; `smoke/NETWORKED`
tells `release.yml` to drop `--network none` for it); the SDKs themselves are never downloaded.
Cases live in `toolchain/smoke/expectations.json` and change in the same commit as an SDK add/drop.

## `imagescan`: a release image's checks under one policy file

```
imagescan scan <image-ref|image.tar> --policy FILE [--sbom OUT] [--dockerfile FILE] [--format json|md] [--out FILE]
               [--baseline IMAGE] [--badge FILE]
imagescan notices <notices.py arguments>     # the shared THIRD-PARTY-NOTICES generator
imagescan version | tools | selftest | selfcheck | smoke
```

Exit 0 when every check passed, 1 when a gating check failed, 2 when a check could not run (the result
is incomplete). The checks, in order: **size** (the unpacked filesystem, the sum of the image's
uncompressed layers, the same number as `docker history`) against `max_size_mb`; **trivy**
(vulnerabilities, secrets and misconfigurations at the policy's severity floor, unfixed findings
ignored, with the caller's per-image ignore file); **dockle**; **hadolint** (only with `--dockerfile`);
and **sbom** (only with `--sbom`: SPDX JSON written with `.github/syft-image.yaml`, the release syft
settings). Every trivy finding fails; an accepted one passes only through its entry in the ignore
file. With `--baseline <published image>` (the image this build replaces), an image over its size budget
fails only when it grew more than 5% over the baseline (otherwise it passes, and the Markdown report
says `Over budget:`). `--badge FILE`
writes the result as a shields.io endpoint badge, labelled with the policy's image: `passed`, the checks
that failed, or the checks that could not run, always marked `self-reported`; publish it where shields.io
can read it, as with codescan's badges (this repository: the `badges` branch). The SBOM is not a gate here: the release's license step judges it with the shared
`scripts/image-license-gate.sh`, which needs node and the Docker CLI on the runner. A `docker save`
tar needs nothing else; an image reference is read from the daemon, so mount
`/var/run/docker.sock` and run with access to it (`--user 0`, or `--group-add` the socket's group).
Docker Scout is not bundled.

Policy files (`imagescan/policies/{frontend,agent,sandbox}.json`, baked at
`/opt/ratifyr/imagescan/policies/`) carry the ratifyr release decisions from its
`scripts/security-checks/` (severities, timeouts, dockle's accepted `settings.py` and ignored
DKL-DI-0005, a base image's own apt history). The sandbox policy also ignores DKL-DI-0001 ("avoid
sudo"): the sandbox's launcher is sudo by design, and its selftest asserts sudo is the only setuid binary
(ratifyr decision 12). It downloads trivy's Java DB at scan time for ZAP's jars. Unknown keys are refused.

| Key | Required | Meaning |
|---|---|---|
| `image` | yes | the policy's name |
| `max_size_mb` | yes | unpacked size budget in MB (frontend 300, agent 350, sandbox 8000) |
| `trivy.severity` | yes | comma list of UNKNOWN, LOW, MEDIUM, HIGH, CRITICAL |
| `trivy.timeout` | yes | trivy's `--timeout` |
| `trivy.scanners` | no | default `vuln,secret,misconfig` |
| `trivy.ignore_unfixed` | no | default true |
| `trivy.ignorefile` | no | where the caller mounts the per-image ignore file; named but missing makes the result incomplete |
| `trivy.java_db` | no | `skip` (default) or `download`: the Java DB is not baked; an image with Java archives needs `download` (network) or trivy cannot finish (incomplete) |
| `trivy.skip_files` | no | path globs trivy's `--skip-files` leaves out: only files that are not the image's software -- a tool's own known-bad test fixtures, and SBOM files describing binaries trivy already scans directly |
| `dockle.timeout` | yes | dockle's `--timeout` |
| `dockle.exit_level` | no | `info`, `warn` (default) or `fatal` |
| `dockle.accept_files`, `dockle.ignore` | no | dockle's `--accept-file` and `--ignore` |
| `hadolint.failure_threshold`, `hadolint.ignore` | no | used with `--dockerfile` |

ratifyr's `release.yml` runs, per image (`NAME` = frontend, agent, sandbox; `IMAGESCAN` = the published
digest; the ignore file from `python3 scripts/trivyignore.py for-image "$NAME" --out "trivyignore-$NAME.yaml"`):

```
mkdir -p out
docker run --rm --user 0 -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$PWD/trivyignore-$NAME.yaml:/policy/trivyignore-$NAME.yaml:ro" -v "$PWD:/src:ro" -v "$PWD/out:/out" \
  "$IMAGESCAN" scan "ratifyr-$NAME:candidate" --policy "/opt/ratifyr/imagescan/policies/$NAME.json" \
  --sbom "/out/sbom-$NAME.spdx.json" --format md --out "/out/imagescan-$NAME.md" \
  $( [ "$NAME" = frontend ] && echo --dockerfile /src/Dockerfile ) $( [ "$NAME" = agent ] && echo --dockerfile /src/agent/Dockerfile )
bash scripts/image-license-gate.sh "ratifyr-$NAME:candidate" "out/sbom-$NAME.spdx.json"
```

This replaces `scripts/security-checks/{trivy-image,dockle,image-size}.sh` and the per-image
trivy/dockle/size steps. The sandbox gets no `--dockerfile` (hadolint cannot parse its Python
heredoc). The L1 `smoke` builds a one-layer image tar with a known HIGH (lodash 4.17.20) and its
clean twin (4.18.0) and checks the exit code and the failed checks against `smoke/expectations.json`.
