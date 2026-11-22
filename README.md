# ratifyr/images

Container images for scanning and building code, published by Bancroftway Systems under the MIT
License. Five images on one lockfile cadence: `toolchain`, `scanbase`, `imagescan`, `codescan`,
`appscan`. Each is usable alone (its own CLI with `selftest` and `smoke`, an `action.yml` where it
scans) and the ratifyr sandbox composes them (`FROM toolchain` plus `COPY --from`), never chains
them. **No tool is installed twice** across the images: a tool lives in exactly one image and the
others receive it by `COPY --from` (`scripts/check-no-duplicate-tools.sh` enforces it).

| Image | Holds | Status |
|---|---|---|
| `scanbase` | trivy + DB, syft, grype + DB, cosign | built here |
| `codescan` | `FROM scanbase` + semgrep (MIT packs), checkov, bandit, jscpd, eslint-security, osv-scanner + DB, scc, lizard, interrogate, gitleaks; `scan` CLI with JSON/SARIF/Markdown | next step |
| `toolchain` | .NET 11 + 10, Node.js 26 + 24, Python 3.15 + 3.14 (two newest GA majors each, newest default), uv, mise, gh, git, build-essential, Chromium's shared libraries; runtimes root-owned and read-only | built here |
| `imagescan` | `FROM scanbase` + dockle, hadolint; `notices` generator; image policy files | Phase 9 |
| `appscan` | ZAP, Lighthouse, route and UI probes | after 0.1.0 |

## Versions: "latest" means latest stable, moved by a robot

One `tools.lock.json` pins every tool: version, download URL, sha256 per architecture, SPDX license
and its hash, and how the upstream release is signed. Renovate opens a pull request for every new
**stable** release (no pre-release, RC or nightly) after a **7-day cool-off**; `lock-bump.yml`
re-resolves the hashes from the upstream checksum files and verifies the upstream signature or
attestation, and a signed upstream that does not verify fails the pull request. Patch and minor
bumps merge themselves once L0 and L1 are green; majors and SDK changes wait for a human after L0,
L1 and L1.5. Base-image digests move the same way. Apt packages inside `toolchain` are unpinned on
purpose: the image digest is the pin and the daily rebuild carries the security updates.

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

## Licenses inside the images

Every image carries `/licenses/LICENSE` (MIT, this repository), `/licenses/THIRD-PARTY-NOTICES.md`
generated by `scripts/notices.py` from the image SBOM and the license texts on disk (never typed by
hand; the preamble is the only hand-written part), and `/licenses/<tool>/` with each tool's upstream
LICENSE and NOTICE. `license-policy.json` (this repository's own; the scripts that apply it are shared with ratifyr, see
`CONTRIBUTING.md`) classifies every SPDX id:
permissive ships with attribution; copyleft is allowed only as a separately executed program with an
exceptions entry and its exact-version source published as `ghcr.io/ratifyr/<image>-sources:<tag>`;
anything proprietary needs a quoted redistribution grant; unknown fails.

## Retention

`v*` tags and every `*-sources:*` artifact are never deleted (the corresponding source must outlive
the binary it belongs to). Daily `:YYYY.MM.DD` tags are deleted after 30 days unless a ratifyr lock
references them; `tree-*` and bare-sha tags after 90 days; untagged versions after a day. `gc.yml`
prints its candidate list before deleting anything.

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

## Contributing

See `CONTRIBUTING.md`: DCO sign-off, and a new tool needs a lock entry with license and signature, a
policy classification, its notices, and an L1 fixture with a clean twin.
