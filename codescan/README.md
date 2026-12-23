# ratifyr codescan

**Using an AI assistant?** See [MCP.md](MCP.md): ratifyr codescan as a tool for Claude Code, GitHub Copilot,
Cursor and others.

Static code scanners as one CLI and an MCP server. scanbase's trivy (with its DB) and syft, on scanbase's own OS base (not
grype, its 3.6 GB database or cosign, which no scan uses), plus
semgrep with two MIT rule packs (elttam/semgrep-rules, apiiro/malicious-code-ruleset; never the Semgrep
registry packs), checkov, lizard and interrogate in one hash-pinned venv, bandit in a hash-pinned venv of
its own, jscpd and the eslint-security toolchain in one integrity-pinned npm tree, osv-scanner with offline
npm/NuGet/PyPI databases, scc and gitleaks. Everything lives under `/opt/ratifyr/codescan/` and
`/opt/ratifyr/tools/`, license texts under `/licenses/`, telemetry off, uid 10001.

ratifyr uses this image two ways: it runs its full check in a container started from it, with the same
commands its workspace used to run (so codescan's node and bandit also answer at `/usr/local/bin/node` and
`/usr/local/bin/bandit`), and its
workspace takes only `/opt/ratifyr/codescan/bandit` and `/opt/ratifyr/codescan/lint` for the quick checks
it runs while code is being written. That is why bandit has a venv of its own.

```
codescan scan <path> [--format json|sarif|md|html] [--out FILE] [--profile default|ratifyr] [--tools a,b]
                     [--policy scan-policy.json] [--severity-floor medium] [--health-floor N]
                     [--exceptions osv-scanner.toml ...] [--semgrep-rule-timeout 30] [--progress]
                     [--sarif FILE] [--md FILE] [--badge FILE] [--badges DIR] [--sbom FILE]
                     [--gitleaks-stopword X ...] [--gitleaks-allow-path REGEX ...] [--platform-tree DIR]
                     [--resolved-tree]
codescan tools [--profile P] | version | selftest | smoke [dir] [--record] | badge <result.json> [--dir DIR]
codescan mcp [--root /src]
```

The scan runs one profile's tools (`codescan tools --profile P` lists them); `--tools` picks from that
profile, and a name outside it is a usage error (exit 2).

| tool | profile | what it finds |
|---|---|---|
| scc, lizard, jscpd, interrogate | default | size, cyclomatic complexity, duplication, Python docstring coverage |
| semgrep | default | SAST with the two MIT rule packs (both profiles; `--profile ratifyr` reads the platform pack in semgrep-platform) |
| bandit, eslint-security, checkov | default | Python and JS/TS security rules, IaC misconfigurations |
| gitleaks, trivy, osv-scanner, syft | default | secrets, vulnerable dependencies (offline databases), the SBOM and its licences |
| wcag-contrast | default | a CSS rule whose text colour on its background is under WCAG AA's 4.5:1 |
| semgrep-platform | ratifyr | ratifyr's platform rule pack (test sign-in backdoors, auth bypasses) over every path; fails unless every rule loaded |
| nosem | ratifyr | every inline `nosem`/`nosemgrep` comment (never gates) |
| design-colors, responsive-widths | ratifyr | a hardcoded colour where `design/tokens.css` defines tokens; a fixed width wider than a 320px phone |
| unhandled-subscribe | ratifyr | an RxJS `.subscribe(...)` with no error callback |

`--profile ratifyr` adds the checks ratifyr runs on the apps it builds; the MCP server always scans with the
default profile. `--progress` writes one JSON line per finished tool to stderr,
`{"event": "tool", "tool", "status", "findings", "duration_ms"}` (status `ok`, `failed`, `not_applicable` or
`missing`), then `{"event": "done", "gating", "health"}`; without it stderr is unchanged.

`--format html` writes the Code Health report: one self-contained page (pure ASCII, no scripts, the
ratifyr codescan header and footer) headed with the scanned folder's name. `codescan mcp` serves two tools
over stdio, `scan` (what to fix, worst first, with a fix text per finding) and `report` (the same page);
see [MCP.md](MCP.md). Both scan what git would commit: tracked and new files, never git-ignored ones
(no `node_modules`, no local `.env`); without a usable git checkout, the tree's `.gitignore` rules
decide. Only a `.git` from the scanned folder up to the project folder counts as a checkout: a folder that
merely holds `HEAD`, `objects/` and `refs/` (paths any commit can carry) is never taken for a repository,
so the scanned code cannot pick its own file set. A file the container may not read is skipped and counted.
The secret scanner (gitleaks) reads every one of those files, vendored code and committed build output
included, and a secret gates and counts wherever it is: a credential committed under `vendor/` or `dist/` is
as live as one in the application. Its rules are gitleaks' own, without the default allowlist entries that skip
`node_modules`, `vendor/github.com` and other vendored folders; it still skips binary files and hash-only files
(lockfiles, `go.sum`). The other scanners read the application's files only: nothing under a
root-level non-application folder (`node_modules`, `vendor`, `bin`, `obj`, `dist`, `build`, `out`,
`coverage`, ...) or a nested one the `.gitignore` files name.

Exit codes: `0` no gating finding (and, with `--health-floor`, a Code Health score at or above it), `1`
gating findings or a score below the floor, `2` a tool failed or was missing (the result is incomplete;
the badge then reads "incomplete"). Badge files are shields.io endpoint JSON and always say
"self-reported".

**Documented exceptions.** `--exceptions FILE` (repeatable) reads osv-scanner's own config format
(`[[IgnoredVulns]]` with `id`, `ignoreUntil` as an RFC 3339 date-time, and `reason`), so one file serves
osv-scanner, OpenSSF Scorecard and codescan. A vulnerability finding an unexpired entry names -- by id,
CVE or alias, and the aliases of a matched finding -- leaves the gate and the score and is listed under
`exceptions` (and in the Markdown) with its reason; an expired or date-only entry counts again.

**Code Health.** Every result carries `health`: ratifyr's Code Health score (0–100) with its subscores,
the weights it used and the basis of each leg. `health.score` is the number the report and the MCP server
show (each leg rounded half-up into a row, the rows blended), so `--health-floor`, the badges, the Markdown
and the Action's `health-score` agree with them; it is unmeasured when a leg's tool failed. A clean checkout measures four legs -- security (findings
per size, by severity), maintainability (findings, blended with Python docstring coverage), complexity
(mean and max cyclomatic complexity) and duplication; the legs that need a build or a running app
(coverage, dependency freshness, acceptance tests, Lighthouse) are unmeasured and their weight is
redistributed. `--badges DIR` writes `codescan.json`, `health.json` and one badge per leg
(`security.json`, `maintainability.json`, `complexity.json`, `duplication.json`); publish them where
shields.io can read them (a `badges` branch, Pages) and show them with
`https://img.shields.io/endpoint?url=<raw URL of the JSON>`. Each also comes as an `.svg` of the same badge,
for a private repository: shields.io cannot read its files, but GitHub shows an image committed to it.

```
docker run --rm --network none -v .://src:ro ghcr.io/ratifyr/codescan scan --format md
```

GitHub Action: `uses: ratifyr/images/codescan@<ref>` (see `action.yml`; one `docker run`, writes JSON,
SARIF, Markdown into the step summary, and the badge JSON files; `health-floor` gates on the score).

**Box mode.** ratifyr runs `codescan scan --profile ratifyr --format json` in its scan box and keeps its own
baseline, gate and scan policy, so the JSON result also carries:

- `raw_findings`: every finding after deduplication and the `--exceptions`, before the Code Health filter
  (non-application paths, advisory and licence findings, risk-accepted ones) and before any `--policy`;
  entries have the fields of `findings` entries, in the same order (worst first). `findings` is unchanged:
  the Code Health set.
- `direct_dependencies`: the sorted package names the tree's `package-lock.json` files declare in their root
  entry (`dependencies`, `devDependencies`, `optionalDependencies`, `peerDependencies`), or `null`. As in
  ratifyr, the lockfiles are read only when a licence finding needs them, so no licence finding means `null`.
- `complexity_by_path`: lizard's highest cyclomatic complexity per file (`{path: ccn}`), or `null` when lizard
  did not run. ratifyr runs git-churn itself and joins the two into the churn hotspots.

and takes these flags:

| flag | what it does |
|---|---|
| `--sbom FILE` | writes syft's SBOM (CycloneDX JSON, syft's own bytes) to FILE when syft ran clean; otherwise no file |
| `--gitleaks-stopword X` | gitleaks never reports a secret containing the literal text X (repeatable) |
| `--gitleaks-allow-path REGEX` | gitleaks skips paths matching REGEX (repeatable); both join the generated config that extends gitleaks' default one; an entry with a single quote or a line break is a usage error |
| `--platform-tree DIR` | semgrep-platform scans DIR instead of the scanned folder (ratifyr's unfiltered copy of the commit); only with `--profile ratifyr`, else a usage error (exit 2) |
| `--resolved-tree` | the folder already is the exact file set (a commit's files, or `git ls-files -co --exclude-standard` output, with no `.git`): every file is scanned, one committed past a `.gitignore` too, and git is never asked; root-level non-application folders, nested ones the `.gitignore` files ignore and scanner config files are still left out |

`AIDW_TRIVY_DB_DIR` moves trivy's database (default `/opt/ratifyr/data/trivy`) as `AIDW_OSV_DB_DIR` moves
osv-scanner's; the recorded `db_version` follows it. `codescan.settings.RATIFYR_TUNED` maps every setting
ratifyr tunes to the environment variable it passes (`docker exec -e`).

## This is the source of the scan and the report

codescan holds the generic part of ratifyr's Code Health scan and its Code Health report, and ratifyr
imports them from this package (`ratifyr-codescan`), so a codescan finding carries the same `finding_key`,
`rule_id`, fields and gating decision as ratifyr's, and the report has the same layout and formula. The
checks that need ratifyr's workspace stay in ratifyr: `git_churn`, `dotnet_docs`, `outdated`, the
traceability-matrix drop, the baseline and known gaps. First copied from ratifyr (ai-dev-workflow
`da263604`, 2026-11-29) and moved here in 2026-12; change them here. ratifyr's own source checks (the
platform semgrep pack, `nosem`, `design_static_checks`, `wcag_contrast`, `unhandled_subscribe`) moved here in
codescan 1.2.0, as `--profile ratifyr`.

| file | what it holds |
|---|---|
| `core.py` | scanner parsers, deduplication, path rules, gating, scan-policy application, the scanners' commands |
| `health.py` | the Code Health score (the one scorer; ratifyr calls it) |
| `scores.py`, `report.py` | the Code Health report: rows, top issues, scan-policy and scan-data blocks |
| `rules.py`, `sast_parsers.py` | stdlib-only leaves (bypass and platform-artifact rules, SAST parsers) that ratifyr's workspace copies |
| `design_static_checks.py`, `wcag_contrast.py`, `unhandled_subscribe.py` | stdlib-only first-party checks, run by file (`python -I`); `design_static_checks.py` is ratifyr's Stop hook module, byte for byte |
| `../semgrep-platform/` | ratifyr's platform rule pack (MIT, see its NOTICE; its `semgrep --test` fixtures in `tests/`, which `codescan selftest` runs); the image bakes it at `/opt/ratifyr/codescan/semgrep-rules/aidw-platform` and the fixtures at `/opt/ratifyr/codescan/semgrep-platform-tests` |
| `policy.py`, `exceptions.py` | scan policy, documented exceptions |
| `settings.py` | every tunable and install path; ratifyr binds its live config (`settings.bind`) |
| `scan.py`, `tools.py`, `mcp_server.py`, `__main__.py` | running the scanners in a container, the MCP server, the CLI |

The page itself (shell, gauges, CSS, templates), the badges, SARIF, severities, secret redaction, report
text and the generic scoring parts live in the shared package [`ratifyr-report`](../report/README.md)
(`report/src/ratifyr_report`), which the image installs beside codescan. Its `brand/` holds the Bancroftway
lockup the report shows. It is not under the MIT License: see `brand/NOTICE` and
[TRADEMARKS.md](../TRADEMARKS.md).

The rule packs also answer at `/opt/aidw/semgrep-rules` (a symlink): semgrep prefixes a rule id with its
rule file's path as given (not resolved), and the agent's ids, finding keys and scan-policy scopes read
`opt.aidw.semgrep-rules.<pack>...`. The default profile's semgrep pass names each vendored pack directory
(`--config .../semgrep-rules --config .../malicious-code-ruleset`), so it never reads `aidw-platform`;
measured at semgrep 1.189.0 on the smoke fixture, its rules, ids and finding keys are the ones a single
`--config` of the whole directory gives.

Settings the agent reads from Org Settings are environment variables here, with the agent's defaults:
`LIZARD_MAX_CCN` (20), `LIZARD_HIGH_CCN` (25), `QUALITY_MAX_DUPLICATION_PERCENT` (3.0),
`DOC_COVERAGE_MIN_PERCENT` (50), `AIDW_DEV_DEPENDENCY_GROUPS`, `SECURITY_SEVERITY_FLOOR` (medium),
`AIDW_SCAN_POLICY_MAX_SCOPES` (50), `CODESCAN_TOOL_TIMEOUT_SECONDS` (1800), and the data folders
`AIDW_OSV_DB_DIR`, `AIDW_TRIVY_DB_DIR`, `AIDW_SEMGREP_RULES_DIR` (`settings.py` lists every one).

## Pins

- Release binaries (osv-scanner, scc, gitleaks): `tools.lock.json`, sha256 checked by `scripts/fetch.sh`.
- Python tools: `requirements.in` -> `requirements.txt` and `requirements-bandit.in` ->
  `requirements-bandit.txt` (`uv pip compile --universal --python-version=3.12 --generate-hashes`;
  Renovate re-runs the command in each file's header and wants `--option=value`), each installed into
  its own venv with `--require-hashes --no-deps --only-binary=:all:`.
- Node tools: `lint/package-lock.json` (integrity hashes), `npm ci --ignore-scripts`; node from the
  digest-pinned `node:22.23.2-bookworm-slim`.
- Licenses missing from a package (semgrep's wheel, jscpd's tarball, node) are fetched at the pinned tag
  and checked against the lock's `license_sha256` (node: the Dockerfile's `NODE_LICENSE_SHA256`).
- The versions in `tools.lock.json` must equal the ones in `requirements.txt`, `requirements-bandit.txt` and
  `package-lock.json`;
  the selftest fails on a mismatch.

## Tests

- `codescan selftest` (L0): every tool (trivy and syft included) answers with the version the image was
  built with, licenses and notices present, trivy and OSV databases and both rule packs present, every rule
  of the platform pack loads (a `--profile ratifyr --tools semgrep-platform` scan), telemetry env set, uid
  10001, nothing writable by others.
- `codescan smoke` (L1): `smoke/vuln` has known findings for every tool, `smoke/clean` is its clean twin;
  both are scanned again with `--profile ratifyr`'s own checks (expectations `ratifyr-vuln`, `ratifyr-clean`);
  `smoke/expectations.json` holds a real run's counts and rule ids (`codescan smoke --record` rewrites it;
  commit the diff with a reason). The fake GitHub token gitleaks and trivy must find is generated at run
  time, never committed. Then the MCP server, over stdio as an app talks to it: `tools/list`, a scan of a
  git checkout of `smoke/vuln` against the CLI's counts (progress sent, tracked secret, ignored `.env`),
  the report page, a cancelled scan and end of input stopping within 10 s, an empty folder, an unreadable
  file.
