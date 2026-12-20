# codescan

Static code scanners as one CLI. scanbase's trivy (with its DB) and syft, on scanbase's own OS base (not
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
codescan scan <path> [--format json|sarif|md] [--out FILE] [--tools a,b] [--policy scan-policy.json]
                     [--severity-floor medium] [--health-floor N] [--exceptions osv-scanner.toml ...]
                     [--semgrep-rule-timeout 30]
                     [--sarif FILE] [--md FILE] [--badge FILE] [--badges DIR]
codescan tools | version | selftest | smoke [dir] [--record] | badge <result.json> [--dir DIR]
```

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
the weights it used and the basis of each leg. A clean checkout measures four legs -- security (findings
per size, by severity), maintainability (findings, blended with Python docstring coverage), complexity
(mean and max cyclomatic complexity) and duplication; the legs that need a build or a running app
(coverage, dependency freshness, acceptance tests, Lighthouse) are unmeasured and their weight is
redistributed. `--badges DIR` writes `codescan.json`, `health.json` and one badge per leg
(`security.json`, `maintainability.json`, `complexity.json`, `duplication.json`); publish them where
shields.io can read them (a `badges` branch, Pages) and show them with
`https://img.shields.io/endpoint?url=<raw URL of the JSON>`.

```
docker run --rm --network none -v "$PWD:/src:ro" ghcr.io/ratifyr/codescan scan /src --format md
```

GitHub Action: `uses: ratifyr/images/codescan@<ref>` (see `action.yml`; one `docker run`, writes JSON,
SARIF, Markdown into the step summary, and the badge JSON files; `health-floor` gates on the score).

## Where the scan logic comes from

The scan is a **copy** of the generic part of ratifyr's Code Health scan (ai-dev-workflow, commit
`2186fbb`, the copied modules re-copied at `da263604` on 2026-11-29), so codescan's finding ids (`finding_key`, `rule_id`) and JSON field names are identical to the
agent's `Finding`. The ratifyr-only checks stay in the agent: the platform semgrep pack and `nosem`,
`git_churn`, `dotnet_docs`, `outdated`, `wcag_contrast`, `design_static`, `unhandled_subscribe`, the
traceability-matrix drop, the baseline and known gaps.

| codescan file | copied from (ai-dev-workflow @ da263604 unless the row names another commit) |
|---|---|
| `_copied.py` | `agent/src/repo_scan.py`: `SECURITY_CATEGORIES QUALITY_CATEGORIES _CVE_RE _GHSA_RE _TRIVY_DB_RE stable_id _worst _norm_path _CVSS3_WEIGHTS _CVSS3_PR cvss3_base_score severity_from_score normalize_tier parse_scc _scc_row _LIZARD_COLUMNS parse_lizard _lizard_functions _lizard_finding _max_ccn_by_path parse_jscpd parse_gitleaks parse_trivy _trivy_vulnerabilities _trivy_misconfigurations _trivy_secrets direct_dependency_names uninstallable_lock_packages _platform_blocked _trivy_licenses parse_osv _osv_fixed_versions _osv_own_affected _osv_severity _osv_finding _osv_cve parse_semgrep parse_checkov _checkov_finding _INTERROGATE_RESULT_RE parse_interrogate parse_bandit SONARJS_MAINTAINABILITY_RULES parse_eslint MIN_GRAPH_COVERAGE _sbom_parents _sbom_licences sbom_ancestry _sbom_graph_coverage parse_syft _UnionFind canonical_advisory_id build_alias_map _package_key _dedup_key _merged_package _merge _merged_cve _merged_finding_key _severity_rank _best_severity_source dedupe sort_findings _NON_APPLICATION_DIR_NAMES _NON_APPLICATION_PATH_RE is_non_application_path _BYPASS_TEST_DIR_GLOBS _BYPASS_TEST_FILE_GLOBS is_bypass_test_path nested_non_application_dirs non_application_dirs _NON_GATING_RULE_RE _LOCK_FILE_RE is_transitive_dependency_file is_advisory_rule risk_accepted_reason is_gating _gates_by_category _is_inherited_licence _unscoped_code_health_findings code_health_findings scan_policy_rows scope_matches _scope_rule_matches _scope_path_matches apply_scan_policy _assemble_metrics ToolSpec _PYTHON_FILES_PROBE _PACKAGE_JSON_PROBE _TRIVY_SKIP_DIRS _SEMGREP_EXCLUDES _SYFT_EXCLUDES _checkov_skip_path_regex _CHECKOV_SKIP_PATH_REGEX _ROOT_EXCLUDED _gitleaks_allowlist_paths _GITLEAKS_ALLOWLIST_PATHS _GITLEAKS_STOPWORDS _gitleaks_exclude_config _build_gitleaks_command _JSCPD_DIR_IGNORES _JSCPD_POLICY_IGNORES _build_jscpd_command _build_trivy_command _SEMGREP_ROOT_MODE_FLAGS _build_semgrep_command _SEMGREP_OK_EXIT_CODES _build_checkov_command _TOOL_ENV_STRIP tool_shell _unusable_output _extract_db_version`; `agent/src/gates/remediation_evaluate_checks.py`: `_PLATFORM_ARTIFACT_RULE_RE is_platform_artifact_rule _BYPASS_RULE_RE is_bypass_rule`. Each block is the exact source text (AST-extracted); only the header (imports, binary paths) is new. |
| `sarif.py`, `severity.py`, `sast_parsers.py`, `redaction.py` | the same-named `agent/src/` modules (`sast_parsers` from `agent/src/gates/`), verbatim |
| `policy.py` | `agent/src/repo_scan_policy.py`: `POLICY_VERSION RULE_ID_MAX_CHARS PATH_MAX_CHARS PATHS_MAX REASON_MAX_CHARS _path_problem policy_problems _tool_problems _rule_problems _paths_problems _reason_problems _scope_problems normalize_policy` |
| `scan.py` | `agent/src/code_health.py`: `_SCANNER_CONFIG_FILES`, the platform `.semgrepignore`, the `extract_commit` preparation (drop root and gitignored nested non-application dirs, delete scanner config files); `repo_scan._run_one` and `_drop_uninstallable_licences` re-written without a sandbox |
| `tools.py` | `repo_scan.TOOLS` + `_root_mode_specs` (root mode), and `quick_scan.ESLINT_SECURITY_COMMAND` / `BANDIT_COMMAND`, with codescan's binary paths |
| `lint/eslint.config.mjs` | `agent/sandbox-image/lint/eslint.config.mjs`, verbatim |
| `health.py` | `agent/src/repo_scan.py` @ **`da263604`**: `SECURITY_GRADING_CATEGORIES _SECURITY_TOOL_NAMES _RISK_UNITS _SECURITY_REF_KLOC _SECURITY_MIN_KLOC _SECURITY_DECAY _NON_CODE_LANGUAGES HEALTH_DIMENSION_NAMES _health_weights HEALTH_SCORE_VERSION _MAINTAINABILITY_EXCLUDED_RULE_IDS _clamp _density_score kloc_from_metrics _security_subscore _coverage_subscore _ac_subscore _complexity_subscore _dependencies_subscore _lighthouse_subscore _duplication_subscore _maintainability_subscore _coverage_multiplier health_score _graded_tallies` (AST-extracted, exact text); `measure()` is `code_health_measure` for a codescan result. `settings.py` carries the weights and `HEALTH_MIN_SECURITY_COVERAGE` with ratifyr's env names and defaults. ratifyr's CI checks on its own dogfood scan that both compute the same score. |
| `_copied.py` `_build_semgrep_command`, `settings.py` `SEMGREP_RULE_TIMEOUT_SECONDS` | re-copied from **`24166ba`**: the general semgrep pass runs with `--timeout <AIDW_SEMGREP_RULE_TIMEOUT_SECONDS, default 30> --timeout-threshold 0` (semgrep's default 5 s per-rule limit dropped matches under load); `codescan scan --semgrep-rule-timeout N` overrides it |

The rule packs also answer at `/opt/aidw/semgrep-rules` (a symlink): semgrep prefixes rule ids with the
`--config` path, and the agent's ids, finding keys and scan-policy scopes read
`opt.aidw.semgrep-rules.<pack>...`.

Settings the agent reads from Org Settings are environment variables here, with the agent's defaults:
`LIZARD_MAX_CCN` (20), `LIZARD_HIGH_CCN` (25), `QUALITY_MAX_DUPLICATION_PERCENT` (3.0),
`DOC_COVERAGE_MIN_PERCENT` (50), `AIDW_DEV_DEPENDENCY_GROUPS`, `SECURITY_SEVERITY_FLOOR` (medium),
`AIDW_SCAN_POLICY_MAX_SCOPES` (50), `CODESCAN_TOOL_TIMEOUT_SECONDS` (1800).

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
  built with, licenses and notices present, trivy and OSV databases and both rule packs present, telemetry
  env set, uid 10001, nothing writable by others.
- `codescan smoke` (L1): `smoke/vuln` has known findings for every tool, `smoke/clean` is its clean twin;
  `smoke/expectations.json` holds a real run's counts and rule ids (`codescan smoke --record` rewrites it;
  commit the diff with a reason). The fake GitHub token gitleaks and trivy must find is generated at run
  time, never committed.
