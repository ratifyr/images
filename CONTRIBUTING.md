# Contributing

Every commit carries a Developer Certificate of Origin sign-off (`git commit -s`); the DCO check
enforces it. No CLA: this repository is MIT.

## Adding or changing a tool

A tool exists in exactly one image (`scripts/check-no-duplicate-tools.sh`). A new tool needs, in one
pull request:

1. A `tools.lock.json` entry: `version`, `datasource` and `package` (Renovate moves the version),
   `url_template` and `checksums_url` for release binaries, `sha256` per architecture (run
   `scripts/lock-refresh.py`), `license` (SPDX id), `license_url` and `license_sha256`, and a
   `signature` block (`sigstore-bundle`, `cosign-keyless`, `npm-provenance`, `pypi-attestation` or
   `none` with the reason). A tool whose upstream signs its releases must declare the signature;
   `scripts/verify-upstream.sh` fails a declared signature that does not verify.
2. The license classified by `license-policy.json`; a copyleft or proprietary license needs an
   `exceptions` entry with the reason, the grant quote where one exists, and the date.
3. The image's `tools.json` row and the install in its Dockerfile from the lock, with the upstream
   LICENSE under `/licenses/<tool>/`.
4. L0: the tool's version line in `selftest`. L1: a fixture with known findings **and a clean twin**
   under `<image>/smoke/`, with expectations recorded from a real run (`RECORD=1`).

## Tests

A change comes with its test in the same pull request: a new tool with its L0 line and L1 fixture (above), a
change to the codescan, appscan or ratifyr-report code with a case in that module's own self-check that fails
without the change. CI runs every test on every pull request and push (`pr-build.yml`, `quality.yml`,
`scripts.yml`). To run them yourself:

- An image's L0 and L1, on a local build: `docker run --rm --network none <image> selftest`, then
  `docker run --rm --network none <image> smoke`. A chiselled base has no shell: `<image>/selftest.sh <image>`.
- The Python packages: each self-check module `quality.yml` lists, as `python -m <module>`, under coverage
  (branch coverage, floor 80%), then `ruff check` and `mypy`. The shared scripts' checks are listed below.

## Shared license scripts

`scripts/license-policy.mjs`, `scripts/notices.py`, `scripts/sbom_licenses.py`, `scripts/image-license-gate.sh`,
`scripts/release-sources.py` and `scripts/trivyignore.py` are the same bytes
here and in ratifyr/ratifyr; each repository keeps its own `license-policy.json` and `.trivyignore.yaml`. Both repositories
commit the same `scripts/shared-scripts.sha256`, and CI (`scripts.yml` here) runs
`sha256sum --strict -c scripts/shared-scripts.sha256`. To change a shared script:

1. Edit it in one repository and run its checks (`node --test scripts/license-policy.test.mjs`,
   `python3 scripts/sbom_licenses.py --selfcheck`, `python3 scripts/notices.py --selfcheck`,
   `python3 scripts/release-sources.py --selftest`, `python3 scripts/trivyignore.py --selftest`).
2. Regenerate the manifest:
   `sha256sum scripts/image-license-gate.sh scripts/license-policy.mjs scripts/notices.py scripts/release-sources.py scripts/sbom_licenses.py scripts/trivyignore.py > scripts/shared-scripts.sha256`
3. Copy the changed script and the manifest to the other repository unchanged, and open a pull
   request in each. A policy-only change (`license-policy.json`) touches neither the scripts nor the
   manifest.

## Versions

Latest stable only, moved by Renovate after a 7-day cool-off; patch and minor automerge when L0 and
L1 are green; majors wait for a human after L0, L1 and L1.5. Scanner databases rebuild daily.
