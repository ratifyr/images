"""codescan's tool tables, built from core's command builders with this image's install paths
(settings.TOOL_BINARIES), one per profile (PROFILES):
- default (TOOLS): ratifyr's Code Health ("root mode") tools plus wcag-contrast, a generic WCAG check;
- ratifyr: those plus RATIFYR_TOOLS, the checks ratifyr runs on the apps it builds (its platform rule pack,
  nosem, design-colors/responsive-widths and unhandled-subscribe), with the general semgrep pass reading
  every rule pack (ratifyr's: its platform pass's findings dedupe with that pass's).
ratifyr keeps git-churn, dotnet-docs and outdated (they need its workspace's .git, build or network)."""
from __future__ import annotations

import os
import shlex
import sys
from functools import partial
from pathlib import Path

from . import settings
from .core import (
    DESIGN_STATIC_RULES,
    _CSS_FILES_PROBE,
    _NON_APPLICATION_DIR_NAMES,
    _PACKAGE_JSON_PROBE,
    _PYTHON_FILES_PROBE,
    _ROOT_EXCLUDED,
    _SEMGREP_OK_EXIT_CODES,
    _SEMGREP_ROOT_MODE_FLAGS,
    _STYLE_FILES_PROBE,
    _SYFT_EXCLUDES,
    PLATFORM_RULES_DIR,
    ToolSpec,
    _build_checkov_command,
    _build_gitleaks_command,
    _build_jscpd_command,
    _build_semgrep_command,
    _build_semgrep_platform_command,
    _bin,
    _build_trivy_command,
    _checkov_skip_path_regex,
    parse_bandit,
    parse_checkov,
    parse_design_static,
    parse_eslint,
    parse_gitleaks,
    parse_interrogate,
    parse_jscpd,
    parse_lizard,
    parse_nosem,
    parse_osv,
    parse_scc,
    parse_semgrep,
    parse_semgrep_platform,
    parse_syft,
    parse_trivy,
    parse_unhandled_subscribe,
    parse_wcag_contrast,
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


def vendored_rule_packs(rules_dir: str) -> str:
    """One --config per rule pack directory under `rules_dir` except the platform pack, so the general pass of
    either profile never reads it (--profile ratifyr reads it in semgrep-platform, at its fixed path); the whole `rules_dir` when it lists none (a host without the image's packs). semgrep
    prefixes a rule id with its rule file's own path, not the --config argument (measured at 1.189.0 on the
    smoke fixture: the same 104 rules, ids and finding keys as one --config of the whole directory)."""
    platform = os.path.basename(PLATFORM_RULES_DIR)
    try:
        packs = sorted(e.name for e in os.scandir(rules_dir) if e.is_dir() and e.name != platform)
    except OSError:
        packs = []
    return " ".join(f"--config {rules_dir}/{p}" for p in packs) or f"--config {rules_dir}"


# `--x-parmap -j N`: semgrep's process-based parallelism. Its default (threads sharing one heap) spent most of
# a scan in garbage collection: 222 s against 71 s for the same files, rules and findings (semgrep 1.189.0,
# 12 CPUs). semgrep calls the flag deprecated; if a release drops it, the L1 smoke fails on the update.
_SEMGREP_FLAGS = f"{_SEMGREP_ROOT_MODE_FLAGS} --x-parmap -j {semgrep_jobs()}"
SEMGREP_COMMAND = _build_semgrep_command(_SEMGREP_FLAGS, vendored_rule_packs(settings.SEMGREP_RULES_DIR))
# The first-party checks are this package's own stdlib modules, run by file with this interpreter (-I: no
# environment, no user site, no script directory on the path).
_PY = shlex.quote(sys.executable)
_HERE = Path(__file__).resolve().parent


def _leaf(name: str) -> str:
    """This package's module `name` as a shell word: its file's path, quoted."""
    return shlex.quote(str(_HERE / name))


# design_static_checks lists the files to judge with `git ls-files` (it is ratifyr's Stop hook's module,
# byte for byte). The prepared copy holds no .git, so git reads a throwaway bare repository with the copy as
# its work tree: every file untracked, so listed -- the files git would commit, as prepare copied them.
_DESIGN_STATIC = (
    'g=$(mktemp -d) && git init -q --bare "$g" && GIT_DIR="$g" GIT_WORK_TREE=. '
    f"{_PY} -I {_leaf('design_static_checks.py')} --scan . --rule {{rule}} > agent-work/{{rule}}.json; "
    'rc=$?; rm -rf "$g"; exit $rc'
)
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
        # --cache-dir: the recorded db_version is the database the scan read (AIDW_TRIVY_DB_DIR), as ratifyr's.
        "agent-work/trivy.json", parse_trivy, f"{_bin('trivy')} --version --cache-dir {settings.TRIVY_DB_DIR}",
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
        # First-party (wcag_contrast.py, stdlib only): "n/a" licence, as ratifyr's.
        "wcag-contrast", "n/a", True,
        f"{_PY} -I {_leaf('wcag_contrast.py')} . > agent-work/wcag-contrast.json",
        "agent-work/wcag-contrast.json", parse_wcag_contrast, f"{_PY} -I --version",
        applies=_CSS_FILES_PROBE,
    ),
    ToolSpec(
        "syft", "Apache-2.0", True,
        f"{_bin('syft')} dir:. {_SYFT_EXCLUDES} -o cyclonedx-json=agent-work/sbom.json",
        "agent-work/sbom.json", parse_syft, f"{_bin('syft')} version",
    ),
)
TOOLS_BY_NAME = {t.name: t for t in TOOLS}

# The checks ratifyr runs on the apps it builds, as its repo_scan ToolSpecs (names, licences, exit codes,
# empty-output and applicability rules). Every one reads the prepared copy only.
RATIFYR_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        # The platform rule pack's own pass over every path (core._build_semgrep_platform_command). Same engine
        # and licence as `semgrep`; its findings dedupe with that pass's where both see a file.
        "semgrep-platform", "LGPL-2.1", False,
        _build_semgrep_platform_command(),
        "agent-work/semgrep-platform.sarif", parse_semgrep_platform, f"{_bin('semgrep')} --version",
        ok_exit_codes=_SEMGREP_OK_EXIT_CODES,
    ),
    ToolSpec(
        # Every inline nosem/nosemgrep comment as `path:line` rows (core.parse_nosem); prose files are skipped.
        # grep's own exit status is the run's: dash has no pipefail, so grep writes its rows to a file of its
        # own, beside the output (agent-work/ is excluded).
        "nosem", "n/a", True,
        "/usr/bin/grep -rnIiE --exclude-dir=agent-work --exclude='*.md' --exclude='*.mdx' --exclude='*.txt' "
        "--exclude='*.rst' '(^|[^A-Za-z0-9_])nosem(grep)?([^A-Za-z0-9_]|$)' . > agent-work/nosem.rows; "
        "rc=$?; cut -d: -f1,2 agent-work/nosem.rows > agent-work/nosem.txt; exit $rc",
        "agent-work/nosem.txt", parse_nosem, "/usr/bin/grep --version",
        empty_output_ok=True,
        ok_exit_codes=frozenset({0, 1}),  # grep: 0 matches, 1 none, 2 an error
    ),
    *(
        ToolSpec(
            # design_static_checks.py, whole tree: design-colors judges nothing without design/tokens.css.
            rule, "n/a", True,
            _DESIGN_STATIC.format(rule=rule),
            f"agent-work/{rule}.json", partial(parse_design_static, rule), f"{_PY} -I --version",
            applies=_STYLE_FILES_PROBE,
        )
        for rule in DESIGN_STATIC_RULES
    ),
    ToolSpec(
        "unhandled-subscribe", "n/a", True,
        f"{_PY} -I {_leaf('unhandled_subscribe.py')} . > agent-work/unhandled-subscribe.json",
        "agent-work/unhandled-subscribe.json", parse_unhandled_subscribe, f"{_PY} -I --version",
        applies=_PACKAGE_JSON_PROBE,
    ),
)

PROFILES: dict[str, tuple[ToolSpec, ...]] = {
    "default": TOOLS,
    # The general pass is the default one: its rule ids carry the --config path as given, so ratifyr keeps its
    # stored finding keys by passing its own SEMGREP_RULES_DIR (/opt/ratifyr/codescan/semgrep-rules).
    "ratifyr": TOOLS + RATIFYR_TOOLS,
}


def profile_tools(profile: str, names: list[str] | None = None) -> list[ToolSpec]:
    """The profile's tools, or the named ones from it. Raises ValueError naming an unknown profile, or a name
    outside the profile (saying which profile has it)."""
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r}; known: {', '.join(PROFILES)}")
    table = {t.name: t for t in PROFILES[profile]}
    outside = [n for n in names or [] if n not in table]
    if outside:
        homes = {n: [p for p, ts in PROFILES.items() if any(t.name == n for t in ts)] for n in outside}
        where = "; ".join(f"{n} is in --profile {h[0]}" if h else f"{n} is no codescan tool" for n, h in homes.items())
        raise ValueError(f"tool(s) {', '.join(outside)} not in the {profile} profile ({where})")
    return [table[n] for n in names] if names else list(PROFILES[profile])
