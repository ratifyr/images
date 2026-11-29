"""codescan's scan: the agent's Code Health scan of one tree (ai-dev-workflow code_health.extract_commit +
repo_scan.run_repo_scan root mode + build_section's finding sets, at 2186fbb) without a sandbox: the tree
is copied to a work dir and prepared exactly as the agent's extraction prepares a commit, each tool runs
there through the copied tool_shell, and the copied parsers, dedupe, path rules, scan policy and gating
turn the outputs into findings. Not copied (ratifyr-only): the platform rule pack pass over the unfiltered
tree, drop_platform_written (the traceability matrix the agent writes), the baseline and known gaps."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from collections import Counter
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from . import settings
from .exceptions import disclosure, split_findings
from .health import measure
from .severity import SEVERITY_ORDER
from ._copied import (
    Finding,
    ToolSpec,
    _assemble_metrics,
    _extract_db_version,
    _unusable_output,
    apply_scan_policy,
    code_health_findings,
    dedupe,
    direct_dependency_names,
    is_gating,
    nested_non_application_dirs,
    non_application_dirs,
    scan_policy_rows,
    sort_findings,
    tool_shell,
    uninstallable_lock_packages,
)
from .tools import TOOLS, TOOLS_BY_NAME

# Copied from ai-dev-workflow agent/src/code_health.py at 2186fbb: the repo files a scanner reads on its
# own that no flag overrides at the pinned versions (deleted from the work tree), and the platform's
# .semgrepignore that replaces the repo's and semgrep's built-in default.
_SCANNER_CONFIG_FILES: tuple[str, ...] = (
    ".gitignore", ".semgrepignore", ".checkov.yaml", ".checkov.yml", "whitelizard.txt", ".jscpd.json",
    ".gitleaksignore", "trivy-secret.yaml",
)
_PLATFORM_SEMGREPIGNORE = "/agent-work/\ntest/\ntests/\n*_test.go\n*.min.js\n"

TOOL_TIMEOUT_SECONDS = int(os.environ.get("CODESCAN_TOOL_TIMEOUT_SECONDS", "1800"))
_GIT = shutil.which("git") or "/usr/bin/git"


def _copy_file(src: Path, work: Path, full: str) -> str | None:
    """Copy one regular file (never a symlink) into `work` at its repo-relative path; returns that path."""
    if os.path.islink(full) or not os.path.isfile(full):
        return None
    rel = os.path.relpath(full, src).replace(os.sep, "/")
    dest = work / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(full, dest)
    return rel


def _copy_tree(src: Path, work: Path) -> list[str]:
    """Copy `src`'s regular files (no symlinks, no .git) into `work`; returns the repo-relative paths."""
    paths: list[str] = []
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames[:] = [d for d in dirnames if d != ".git" and not os.path.islink(os.path.join(dirpath, d))]
        paths += [rel for name in filenames if (rel := _copy_file(src, work, os.path.join(dirpath, name)))]
    return paths


def _gitignored(work: Path, candidates: list[str]) -> frozenset[str]:
    """The candidate dirs the tree's own .gitignore files ignore (git check-ignore against a throwaway bare
    repository, with no system or global git config)."""
    if not candidates:
        return frozenset()
    with tempfile.TemporaryDirectory() as gitdir:
        env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
        env.pop("GIT_DIR", None)
        env.pop("GIT_WORK_TREE", None)
        subprocess.run([_GIT, "init", "-q", "--bare", gitdir], check=True, env=env)
        probe = subprocess.run(
            [_GIT, f"--git-dir={gitdir}", f"--work-tree={work}", "check-ignore", "--no-index", "--stdin"],
            input="".join(f"{c}\n" for c in candidates), capture_output=True, text=True, env=env, check=False,
        )
    if probe.returncode not in (0, 1):
        raise RuntimeError(f"git check-ignore failed (exit {probe.returncode}): {probe.stderr}")
    return frozenset(line.strip() for line in probe.stdout.splitlines()) & frozenset(candidates)


def _drop_scanner_configs(work: Path) -> None:
    """Delete every scanner config file in the tree, so a repository cannot narrow its own scan."""
    for dirpath, _dirs, filenames in os.walk(work):
        for name in filenames:
            if name in _SCANNER_CONFIG_FILES:
                os.remove(os.path.join(dirpath, name))


def prepare(src: Path, work: Path) -> list[str]:
    """Copy `src`'s regular files (no symlinks, no .git) into `work`, then drop what the agent's extraction
    drops: root-level non-application dirs, nested ones the tree's own .gitignore files ignore, and the
    scanner config files; write the platform .semgrepignore. Returns the copied paths (repo-relative)."""
    paths = _copy_tree(src, work)
    for d in non_application_dirs(paths, _gitignored(work, nested_non_application_dirs(paths))):
        shutil.rmtree(work / d, ignore_errors=True)
    _drop_scanner_configs(work)
    (work / ".semgrepignore").write_text(_PLATFORM_SEMGREPIGNORE, encoding="utf-8")
    (work / "agent-work" / "jscpd").mkdir(parents=True, exist_ok=True)
    return paths


def _sh(command: str, timeout: float | None = None) -> SimpleNamespace:
    """Run a shell command; returncode -1 when it timed out."""
    try:
        p = subprocess.run(["sh", "-c", command], capture_output=True, text=True, timeout=timeout, check=False)
        return SimpleNamespace(returncode=p.returncode, stdout=p.stdout, stderr=p.stderr, ok=p.returncode == 0)
    except subprocess.TimeoutExpired:
        return SimpleNamespace(returncode=-1, stdout="", stderr="timed out", ok=False)


def run_one(spec: ToolSpec, root: Path) -> tuple[dict[str, Any], list[Finding], dict[str, Any]]:
    """repo_scan._run_one without a sandbox: applicability probe, version probe (from /), the command in
    the work dir, the exit contract, the copied parser."""
    started = time.monotonic()
    run: dict[str, Any] = {"name": spec.name, "license": spec.license, "permissive": spec.permissive, "version": None,
                           "db_version": None, "status": "ok", "exit_code": None, "duration_ms": 0, "findings": 0, "notes": ""}

    def done(**fields: Any) -> tuple[dict[str, Any], list[Finding], dict[str, Any]]:
        """Finish this tool's run record with the given fields and no findings."""
        run.update(fields, duration_ms=int((time.monotonic() - started) * 1000))
        return run, [], {}

    if spec.applies is not None and not _sh(tool_shell(spec.applies, root=str(root))).ok:
        return done(status="not_applicable", notes="No applicable files detected")
    version = _sh(tool_shell(spec.version_command, root="/"))
    out = (version.stdout or "").strip()
    run["version"] = out.splitlines()[0].strip() if out else None
    run["db_version"] = _extract_db_version(out)
    if not version.ok:
        return done(status="missing", version=None, notes=f"binary not available (exit {version.returncode}): {out}")
    output = root / spec.output_path
    output.unlink(missing_ok=True)
    result = _sh(tool_shell(spec.command, root=str(root)), timeout=TOOL_TIMEOUT_SECONDS)
    run["exit_code"] = result.returncode
    if result.returncode == -1:
        return done(status="failed", notes=f"timed out after {TOOL_TIMEOUT_SECONDS}s (CODESCAN_TOOL_TIMEOUT_SECONDS)")
    raw = output.read_text(encoding="utf-8", errors="replace") if output.is_file() else None
    if raw is not None:
        raw = raw.replace(f"{str(root).rstrip('/')}/", "")
    tool_output = (result.stdout or result.stderr or "").strip() or "(no output)"
    unusable = _unusable_output(spec, result, raw, tool_output, result.returncode in spec.ok_exit_codes)
    if unusable is not None:
        return done(**unusable[0])
    try:
        findings, fragment = spec.parse(raw)
    except Exception as exc:  # noqa: BLE001 -- one malformed report must not lose the other tools
        return done(status="failed", notes=f"parser failed: {type(exc).__name__}: {exc}")
    run.update(findings=len(findings), duration_ms=int((time.monotonic() - started) * 1000))
    return run, findings, fragment


def _licence_adjustments(findings: list[Finding], root: Path) -> tuple[list[Finding], frozenset[str]]:
    """repo_scan._drop_uninstallable_licences, synchronously: licence findings for packages the tree's
    package-lock.json files mark uninstallable on this platform are dropped; the direct-dependency names
    feed is_gating's licence rule."""
    machine = os.uname().machine if hasattr(os, "uname") else "x86_64"
    target_arch = {"x86_64": "x64", "aarch64": "arm64", "arm64": "arm64"}.get(machine, "x64")
    excluded: set[str] = set()
    direct: set[str] = set()
    licence_pkgs = {(f.package or {}).get("name") for f in findings if f.category == "license" and (f.package or {}).get("name")}
    if not licence_pkgs:
        return findings, frozenset()
    for lock in root.rglob("package-lock.json"):
        text = lock.read_text(encoding="utf-8", errors="replace")
        excluded |= uninstallable_lock_packages(text, "linux", target_arch)
        direct.update(direct_dependency_names(text))
    if excluded & licence_pkgs:
        findings = [f for f in findings if not (f.category == "license" and (f.package or {}).get("name") in excluded)]
    return findings, frozenset(direct)


def _run_tools(src: Path, selected: Sequence[ToolSpec], concurrency: int) -> tuple[list[dict[str, Any]], list[Finding], list[dict[str, Any]], frozenset[str]]:
    """Prepare a copy of `src` and run every selected tool on it: (runs, findings, metric fragments, the
    direct dependency names the licence rule reads)."""
    with tempfile.TemporaryDirectory(prefix="codescan-") as tmp:
        root = Path(tmp) / "tree"
        root.mkdir()
        prepare(src, root)
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            results = list(pool.map(lambda s: run_one(s, root), selected))
        findings = [f for _r, fs, _m in results for f in fs]
        findings = [replace(f, file=f.file.lstrip("/")) if f.file.startswith("/") else f for f in findings]
        findings, direct = _licence_adjustments(findings, root)
    runs = sorted((r for r, _f, _m in results), key=lambda r: r["name"])
    return runs, findings, [m for _r, _f, m in results if m], direct


def _finding_sets(findings: list[Finding], policy: Sequence[Mapping[str, Any]], floor: str, direct: frozenset[str],
                  active: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Dedupe, drop the documented exceptions, then the Code Health set and the gate, both after the scan
    policy: a scope removes its findings from the gate as well as the score (a secret or a critical finding
    is never in scope)."""
    deduped, collapsed = dedupe(findings)
    deduped, excepted = split_findings(deduped, active)
    ignored: frozenset[str] = frozenset()  # root rule: a clean, prepared tree
    gate_pool, _rows = apply_scan_policy(deduped, policy)
    return {
        "health": sort_findings(code_health_findings(deduped, ignored_prefixes=ignored, scan_policy=policy)),
        "gating": [f for f in sort_findings(gate_pool) if is_gating(
            f, severity_floor=floor, introduced_ids=None, direct_dependencies=direct or None, ignored_prefixes=ignored)],
        "rows": scan_policy_rows(deduped, ignored_prefixes=ignored, scan_policy=policy),
        "excepted": excepted, "total": len(deduped), "collapsed": collapsed,
    }


def scan(src: Path, *, tools: Sequence[str] | None = None, policy: Sequence[Mapping[str, Any]] = (),
         severity_floor: str | None = None, concurrency: int = 3,
         exceptions: tuple[Sequence[Mapping[str, Any]], Sequence[Mapping[str, Any]]] = ((), ())) -> dict[str, Any]:
    """Scan one tree: the result document (tools, Code Health findings, gating findings, scope rows, metrics,
    the Code Health score, the documented exceptions and a summary)."""
    floor = severity_floor or settings.SECURITY_SEVERITY_FLOOR
    if floor not in SEVERITY_ORDER[1:]:  # meets_or_exceeds is False for an unknown name: nothing would gate
        raise ValueError(f"severity floor {floor!r} is not one of {', '.join(SEVERITY_ORDER[1:])}")
    selected =[TOOLS_BY_NAME[t] for t in tools] if tools else list(TOOLS)
    runs, findings, fragments, direct = _run_tools(src, selected, concurrency)
    sets = _finding_sets(findings, policy, floor, direct, exceptions[0])
    health, gating = sets["health"], sets["gating"]
    metrics = _assemble_metrics(fragments)
    degraded = sorted(r["name"] for r in runs if r["status"] not in ("ok", "not_applicable"))
    return {
        "schema_version": 1,
        "target": str(src),
        "severity_floor": floor,
        "tools": runs,
        "findings": [asdict(f) for f in health],
        "gating_findings": [asdict(f) for f in gating],
        "scoped": sets["rows"],
        "metrics": metrics,
        "health": measure(health, runs, metrics),
        "exceptions": disclosure(sets["excepted"], exceptions[1]),
        "summary": {"findings": len(health), "gating": len(gating), "by_severity": dict(Counter(f.severity for f in health)),
                    "degraded": degraded, "deduped": sets["collapsed"], "all_findings": sets["total"]},
    }
