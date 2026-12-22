"""codescan's tool table: ratifyr's Code Health ("root mode") tools minus the ratifyr-only ones, built from
core's command builders with this image's install paths (settings.TOOL_BINARIES). ratifyr keeps its own
table (its repo_scan.TOOLS), with semgrep-platform, nosem, git-churn, dotnet-docs, outdated, wcag-contrast,
design-colors/responsive-widths and unhandled-subscribe besides these."""
from __future__ import annotations

import os
from functools import partial

from . import settings
from .core import (
    _NON_APPLICATION_DIR_NAMES,
    _PACKAGE_JSON_PROBE,
    _PYTHON_FILES_PROBE,
    _ROOT_EXCLUDED,
    _SEMGREP_OK_EXIT_CODES,
    _SEMGREP_ROOT_MODE_FLAGS,
    _SYFT_EXCLUDES,
    ToolSpec,
    _build_checkov_command,
    _build_gitleaks_command,
    _build_jscpd_command,
    _build_semgrep_command,
    _bin,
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

_C = "/opt/ratifyr/codescan"
_ESLINT = f"{_C}/node/bin/node {_C}/lint/node_modules/eslint/bin/eslint.js"
# The agent's quick_scan.ESLINT_SECURITY_COMMAND and BANDIT_COMMAND (sandbox-copied gate module) with
# codescan's paths; the eslint tail is _eslint_root_command's un-ignore list. `--concurrency auto` (eslint
# 9.34+): lint in worker threads, not one -- a 2,700-file project went from 119 s to 46 s, same messages.
ESLINT_SECURITY_COMMAND = (
    f"{_ESLINT} --no-config-lookup --concurrency auto "
    f"--config {_C}/lint/eslint.config.mjs --no-error-on-unmatched-pattern --no-inline-config "
    "-f json -o agent-work/eslint.json "
    + " ".join(f"--ignore-pattern '!**/{n}/**'" for n in _NON_APPLICATION_DIR_NAMES if n not in _ROOT_EXCLUDED)
    + " . || true"
)


def semgrep_jobs(meminfo: str = "/proc/meminfo") -> int:
    """semgrep's worker processes: one per CPU, at most one per 400 MB of free memory (each holds the rules
    and one file's syntax tree; 12 took 3.4 GB on a 3,000-file project)."""
    try:
        with open(meminfo, encoding="ascii") as f:
            free_mb = next(int(line.split()[1]) for line in f if line.startswith("MemAvailable:")) // 1024
    except (OSError, StopIteration, ValueError, IndexError):
        free_mb = 4096
    return max(1, min(os.cpu_count() or 1, free_mb // 400))


# `--x-parmap -j N`: semgrep's process-based parallelism. Its default (threads sharing one heap) spent most of
# a scan in garbage collection: 222 s against 71 s for the same files, rules and findings (semgrep 1.189.0,
# 12 CPUs). semgrep calls the flag deprecated; if a release drops it, the L1 smoke fails on the update.
SEMGREP_COMMAND = _build_semgrep_command(f"{_SEMGREP_ROOT_MODE_FLAGS} --x-parmap -j {semgrep_jobs()}")
BANDIT_COMMAND = (
    f"{_bin('bandit')} -r . -f json -o agent-work/bandit.json -s B101 "
    "-x './node_modules,./.venv,./apps/*/.venv,./venv/,./agent-work,./.ai-dev-workflow' --ignore-nosec --ini /dev/null --exit-zero"
)

TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        "scc", "MIT", True,
        f"{_bin('scc')} --exclude-dir {','.join(('.git', '.hg', '.svn', *_NON_APPLICATION_DIR_NAMES))} "
        "--format json . > agent-work/scc.json",
        "agent-work/scc.json", parse_scc, f"{_bin('scc')} --version",
    ),
    ToolSpec(
        "lizard", "MIT", True,
        f"{_bin('lizard')} --csv . > agent-work/lizard.csv",
        "agent-work/lizard.csv", partial(parse_lizard, ignored_prefixes=frozenset()), f"{_bin('lizard')} --version",
        empty_output_ok=True,
    ),
    ToolSpec(
        "jscpd", "MIT", True,
        _build_jscpd_command(dir_ignores=_ROOT_EXCLUDED),
        "agent-work/jscpd/jscpd-report.json", parse_jscpd, f"{_bin('jscpd')} --version",
        ok_exit_codes=frozenset({0, 1}),
    ),
    ToolSpec(
        "gitleaks", "MIT", True,
        _build_gitleaks_command(names=_ROOT_EXCLUDED),
        "agent-work/gitleaks.json", partial(parse_gitleaks, ignored_prefixes=frozenset()), f"{_bin('gitleaks')} version",
        empty_output_ok=True,
    ),
    ToolSpec(
        "trivy", "Apache-2.0", True,
        _build_trivy_command("--skip-dirs 'agent-work'"),
        "agent-work/trivy.json", parse_trivy, f"{_bin('trivy')} --version",
    ),
    ToolSpec(
        "osv-scanner", "Apache-2.0", True,
        f"{_bin('osv-scanner')} scan source --recursive --no-ignore --offline-vulnerabilities --no-resolve --local-db-path {settings.OSV_DB_DIR} "
        "--config /dev/null --format json --output agent-work/osv.json .",
        "agent-work/osv.json", parse_osv, f"{_bin('osv-scanner')} --version",
        nothing_to_scan_marker="No package sources found",
        ok_exit_codes=frozenset({0, 1}),
    ),
    ToolSpec(
        "semgrep", "LGPL-2.1", False,
        SEMGREP_COMMAND,
        "agent-work/semgrep.sarif", parse_semgrep, f"{_bin('semgrep')} --version",
        ok_exit_codes=_SEMGREP_OK_EXIT_CODES,
    ),
    ToolSpec(
        "checkov", "Apache-2.0", True,
        _build_checkov_command(_checkov_skip_path_regex(_ROOT_EXCLUDED)),
        "agent-work/checkov.json", parse_checkov, f"{_bin('checkov')} --version",
        ok_exit_codes=frozenset({0, 1}),
    ),
    ToolSpec(
        "interrogate", "MIT", True,
        f"{_bin('interrogate')} --fail-under 0 -c /dev/null -v . > agent-work/interrogate.txt",
        "agent-work/interrogate.txt", parse_interrogate, f"{_bin('interrogate')} --version",
        applies=_PYTHON_FILES_PROBE,
    ),
    ToolSpec(
        "bandit", "Apache-2.0", True,
        BANDIT_COMMAND,
        "agent-work/bandit.json", parse_bandit, f"{_bin('bandit')} --version",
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
        f"{_bin('syft')} dir:. {_SYFT_EXCLUDES} -o cyclonedx-json=agent-work/sbom.json",
        "agent-work/sbom.json", parse_syft, f"{_bin('syft')} version",
    ),
)
TOOLS_BY_NAME = {t.name: t for t in TOOLS}
