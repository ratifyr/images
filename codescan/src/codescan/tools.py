"""codescan's tool table: the agent's Code Health ("root mode") tools minus the ratifyr-only ones, built
from the copied command builders so every command is the agent's own string with codescan's binary
paths (ai-dev-workflow agent/src/repo_scan.py TOOLS + _root_mode_specs at 2186fbb). Not copied, and
staying in the agent: semgrep-platform, nosem, git-churn, dotnet-docs, outdated, wcag-contrast,
design-colors/responsive-widths, unhandled-subscribe."""
from __future__ import annotations

from functools import partial

from ._copied import (
    _BIN,
    _C,
    _NON_APPLICATION_DIR_NAMES,
    _PACKAGE_JSON_PROBE,
    _PYTHON_FILES_PROBE,
    _ROOT_EXCLUDED,
    _SEMGREP_OK_EXIT_CODES,
    _SEMGREP_ROOT_MODE_FLAGS,
    _SYFT_EXCLUDES,
    OSV_DB_DIR,
    ToolSpec,
    _build_checkov_command,
    _build_gitleaks_command,
    _build_jscpd_command,
    _build_semgrep_command,
    _build_trivy_command,
    _checkov_skip_path_regex,
    parse_bandit,
    parse_checkov,
    parse_eslint,
    parse_gitleaks,
    parse_interrogate,
    parse_jscpd,
    parse_lizard,
    parse_osv,
    parse_scc,
    parse_semgrep,
    parse_syft,
    parse_trivy,
)

_ESLINT = f"{_C}/node/bin/node {_C}/lint/node_modules/eslint/bin/eslint.js"
# The agent's quick_scan.ESLINT_SECURITY_COMMAND and BANDIT_COMMAND (sandbox-copied gate module) with
# codescan's paths; the eslint tail is _eslint_root_command's un-ignore list.
ESLINT_SECURITY_COMMAND = (
    f"{_ESLINT} --no-config-lookup "
    f"--config {_C}/lint/eslint.config.mjs --no-error-on-unmatched-pattern --no-inline-config "
    "-f json -o agent-work/eslint.json "
    + " ".join(f"--ignore-pattern '!**/{n}/**'" for n in _NON_APPLICATION_DIR_NAMES if n not in _ROOT_EXCLUDED)
    + " . || true"
)
BANDIT_COMMAND = (
    f"{_BIN['bandit']} -r . -f json -o agent-work/bandit.json -s B101 "
    "-x './node_modules,./.venv,./apps/*/.venv,./venv/,./agent-work,./.ai-dev-workflow' --ignore-nosec --ini /dev/null --exit-zero"
)

TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        "scc", "MIT", True,
        f"{_BIN['scc']} --exclude-dir {','.join(('.git', '.hg', '.svn', *_NON_APPLICATION_DIR_NAMES))} "
        "--format json . > agent-work/scc.json",
        "agent-work/scc.json", parse_scc, f"{_BIN['scc']} --version",
    ),
    ToolSpec(
        "lizard", "MIT", True,
        f"{_BIN['lizard']} --csv . > agent-work/lizard.csv",
        "agent-work/lizard.csv", partial(parse_lizard, ignored_prefixes=frozenset()), f"{_BIN['lizard']} --version",
        empty_output_ok=True,
    ),
    ToolSpec(
        "jscpd", "MIT", True,
        _build_jscpd_command(dir_ignores=_ROOT_EXCLUDED),
        "agent-work/jscpd/jscpd-report.json", parse_jscpd, f"{_BIN['jscpd']} --version",
        ok_exit_codes=frozenset({0, 1}),
    ),
    ToolSpec(
        "gitleaks", "MIT", True,
        _build_gitleaks_command(names=_ROOT_EXCLUDED),
        "agent-work/gitleaks.json", partial(parse_gitleaks, ignored_prefixes=frozenset()), f"{_BIN['gitleaks']} version",
        empty_output_ok=True,
    ),
    ToolSpec(
        "trivy", "Apache-2.0", True,
        _build_trivy_command("--skip-dirs 'agent-work'"),
        "agent-work/trivy.json", parse_trivy, f"{_BIN['trivy']} --version",
    ),
    ToolSpec(
        "osv-scanner", "Apache-2.0", True,
        f"{_BIN['osv-scanner']} scan source --recursive --no-ignore --offline-vulnerabilities --local-db-path {OSV_DB_DIR} "
        "--config /dev/null --format json --output agent-work/osv.json .",
        "agent-work/osv.json", parse_osv, f"{_BIN['osv-scanner']} --version",
        nothing_to_scan_marker="No package sources found",
        ok_exit_codes=frozenset({0, 1}),
    ),
    ToolSpec(
        "semgrep", "LGPL-2.1", False,
        _build_semgrep_command(_SEMGREP_ROOT_MODE_FLAGS),
        "agent-work/semgrep.sarif", parse_semgrep, f"{_BIN['semgrep']} --version",
        ok_exit_codes=_SEMGREP_OK_EXIT_CODES,
    ),
    ToolSpec(
        "checkov", "Apache-2.0", True,
        _build_checkov_command(_checkov_skip_path_regex(_ROOT_EXCLUDED)),
        "agent-work/checkov.json", parse_checkov, f"{_BIN['checkov']} --version",
        ok_exit_codes=frozenset({0, 1}),
    ),
    ToolSpec(
        "interrogate", "MIT", True,
        f"{_BIN['interrogate']} --fail-under 0 -c /dev/null -v . > agent-work/interrogate.txt",
        "agent-work/interrogate.txt", parse_interrogate, f"{_BIN['interrogate']} --version",
        applies=_PYTHON_FILES_PROBE,
    ),
    ToolSpec(
        "bandit", "Apache-2.0", True,
        BANDIT_COMMAND,
        "agent-work/bandit.json", parse_bandit, f"{_BIN['bandit']} --version",
        applies=_PYTHON_FILES_PROBE,
    ),
    ToolSpec(
        "eslint-security", "MIT (eslint) / Apache-2.0 (plugin-security) / LGPL-3.0 (plugin-sonarjs)", True,
        ESLINT_SECURITY_COMMAND,
        "agent-work/eslint.json", parse_eslint, f"{_ESLINT} --version",
        applies=_PACKAGE_JSON_PROBE,
    ),
    ToolSpec(
        "syft", "Apache-2.0", True,
        f"{_BIN['syft']} dir:. {_SYFT_EXCLUDES} -o cyclonedx-json=agent-work/sbom.json",
        "agent-work/sbom.json", parse_syft, f"{_BIN['syft']} version",
    ),
)
TOOLS_BY_NAME = {t.name: t for t in TOOLS}
