"""codescan's scan: ratifyr's Code Health scan of one tree (its code_health.extract_commit + repo_scan's root
mode + build_section's finding sets) without a sandbox. The files git would commit are copied to a work dir
and prepared as ratifyr prepares a commit, each tool of the profile (tools.PROFILES) runs there through
core.tool_shell, and core's parsers, dedupe, path rules, scan policy and gating turn the outputs into
findings. The ratifyr profile's semgrep-platform reads the prepared copy, or the commit's UNFILTERED tree
when ratifyr passes one (platform_tree). ratifyr-only, not here: drop_platform_written (the traceability
matrix ratifyr writes), the baseline and known gaps."""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from . import settings
from .exceptions import disclosure, split_findings
from .health import measure
from .scores import code_health_category
from ratifyr_report.severity import SEVERITY_ORDER
from .core import (
    _NON_APPLICATION_DIR_NAMES,
    _ROOT_EXCLUDED,
    Finding,
    ToolSpec,
    _assemble_metrics,
    _build_gitleaks_command,
    _build_semgrep_platform_command,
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
from .tools import TOOLS, TOOLS_BY_NAME, profile_tools

# The repo files a scanner reads on its own that no flag overrides at the pinned versions (never copied
# into the work tree), and the platform's .semgrepignore that replaces the repo's and semgrep's default.
_SCANNER_CONFIG_FILES: frozenset[str] = frozenset({
    ".gitignore", ".semgrepignore", ".checkov.yaml", ".checkov.yml", "whitelizard.txt", ".jscpd.json",
    ".gitleaksignore", "trivy-secret.yaml",
})
_PLATFORM_SEMGREPIGNORE = "/agent-work/\ntest/\ntests/\n*_test.go\n*.min.js\n"

TOOL_TIMEOUT_SECONDS = int(os.environ.get("CODESCAN_TOOL_TIMEOUT_SECONDS", "1800"))
# How many scanners run at once; 0 (the default) starts them all together, so a scan takes about as long as
# its slowest scanner. Lower it on a machine whose Docker has little memory (a scanner the kernel kills for
# memory is reported as "out of memory").
CONCURRENCY = int(os.environ.get("CODESCAN_CONCURRENCY", "0"))
# Build output that a minifier wrote is no code a person can fix, and linting it is slow (one 3.8 MB bundle
# kept eslint busy for over 20 minutes) and noisy (one huge function, copies of a library). The slow linters
# (_SKIP_MINIFIED_TOOLS) skip it: a source map, or a script or stylesheet of 4 KiB or more whose lines of 250
# characters or fewer number at most 20, or one per 2 KiB of the whole file (licence comments and embedded
# text: a real 3.8 MB bundle had 828; hand-written code has a short line every 40 or so bytes). Every other
# scanner -- semgrep, gitleaks, trivy, osv-scanner included -- reads every file, so code or a key hidden in a
# file shaped like a bundle still meets the security scanners; the allowance only decides what is linted.
_MINIFIABLE_SUFFIXES = (".js", ".mjs", ".cjs", ".css")
_MINIFIED_SHORT_LINE_CHARS = 250
_MINIFIED_MAX_SHORT_LINES = 20
_MINIFIED_BYTES_PER_SHORT_LINE = 2048
_MINIFIED_MIN_BYTES = 4096
# The slow linters that skip minified build output; every other scanner reads every file.
_SKIP_MINIFIED_TOOLS = frozenset({"eslint-security", "jscpd", "lizard"})
# The secret scanner reads the files under non-application folders too (Prepared.secrets_only): a secret
# committed in vendored code or build output is as live as one in the application.
_EVERY_FILE_TOOLS = frozenset({"gitleaks"})
_GIT = shutil.which("git") or "/usr/bin/git"
# A scanner killed by the kernel (SIGKILL, almost always the out-of-memory killer): sh reports 137.
_KILLED_EXIT_CODES = frozenset({137, -9})


class NoFilesError(ValueError):
    """The tree holds no file codescan can read: a wrong folder, an empty mount, or no read permission."""


class ScanStopped(RuntimeError):
    """kill_running() stopped the scan (the MCP server's cancel or shutdown): its result would be incomplete."""


@dataclass(frozen=True)
class Prepared:
    """What prepare copied: the application's repo-relative paths, the ones git does not track (None: no
    usable git checkout, so unknown), how many files could not be read, the minified build output and source
    maps the slow linters skip (every other scanner still reads them), and the files under non-application
    folders (vendored code, build output the project commits) that only the secret scanner reads."""

    paths: list[str]
    untracked: frozenset[str] | None
    unreadable: int
    generated: list[str] = field(default_factory=list)
    secrets_only: list[str] = field(default_factory=list)


def is_generated(rel: str, data: bytes) -> bool:
    """True for build output a minifier wrote, judged on the whole file (`data`): a source map, or a script
    or stylesheet of _MINIFIED_MIN_BYTES or more with at most max(_MINIFIED_MAX_SHORT_LINES, one per
    _MINIFIED_BYTES_PER_SHORT_LINE bytes) short lines."""
    if rel.endswith(".map"):
        return True
    if not rel.endswith(_MINIFIABLE_SUFFIXES) or len(data) < _MINIFIED_MIN_BYTES:
        return False
    allowed = max(_MINIFIED_MAX_SHORT_LINES, len(data) // _MINIFIED_BYTES_PER_SHORT_LINE)
    short = 0
    for line in data.split(b"\n"):
        if len(line) <= _MINIFIED_SHORT_LINE_CHARS:
            short += 1
            if short > allowed:
                return False
    return True


def _git_env() -> dict[str, str]:
    """git's environment for the user's tree: no system or global config, no inherited GIT_DIR/GIT_WORK_TREE."""
    env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    env.pop("GIT_DIR", None)
    env.pop("GIT_WORK_TREE", None)
    return env


def _checkout_root(src: Path, top: Path | None) -> Path | None:
    """The closest folder from `src` up to `top` (default `src`) that holds a `.git` (a folder, or a worktree's
    or submodule's file), or None. This is git's own discovery minus its bare-repository step: a folder holding
    HEAD, objects/ and refs/ is a git dir to git, and those are ordinary paths a commit or an archive can carry,
    with an index and an info/exclude that would choose the file set. A `.git` entry never comes from a commit."""
    top = top or src
    for folder in (src, *src.parents):
        if os.path.lexists(folder / ".git"):
            return folder
        if folder == top:
            return None
    return None


def _git_listing(src: Path, top: Path | None = None) -> tuple[list[str], frozenset[str]] | None:
    """(the files git would commit -- tracked plus new ones not ignored -- and the new ones), relative to
    `src`, or None when `src` is in no usable checkout (no `.git` from `src` up to `top`, a worktree whose
    .git points outside the mount, git failing). `src` may be a sub-folder of the project folder `top`
    (default `src`): git lists only that folder, under the root's .gitignore. git gets the checkout
    (_checkout_root) as --git-dir/--work-tree and so discovers nothing itself. The tree may belong to anyone,
    so its own config never runs anything: safe.directory admits the mount's foreign owner, and
    core.fsmonitor / core.hooksPath are switched off on the command line, which outranks the repository's
    config."""
    src = src.resolve()
    root = _checkout_root(src, top.resolve() if top else None)
    if root is None:
        return None
    probe = subprocess.run(
        [_GIT, "-c", "safe.directory=*", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
         f"--git-dir={root / '.git'}", f"--work-tree={root}", "-C", str(src),
         "ls-files", "-z", "-t", "--cached", "--others", "--exclude-standard"],
        capture_output=True, text=True, encoding="utf-8", errors="surrogateescape", check=False, env=_git_env(),
    )
    if probe.returncode != 0:
        return None
    files: dict[str, bool] = {}
    for entry in probe.stdout.split("\0"):
        if len(entry) > 2 and entry[1] == " ":
            files[entry[2:]] = files.get(entry[2:], False) or entry[0] != "?"
    return sorted(files), frozenset(f for f, tracked in files.items() if not tracked)


def _gitignored(src: Path, candidates: Sequence[str], top: Path | None = None) -> frozenset[str]:
    """The candidate paths (relative to `src`) that the .gitignore files from `top` (the project folder `src`
    is in, default `src` itself) down ignore: git check-ignore against a throwaway bare repository, with no
    system or global git config. Reads the tree only."""
    if not candidates:
        return frozenset()
    top = top or src
    rel = src.relative_to(top).as_posix()
    prefix = "" if rel == "." else f"{rel}/"
    with tempfile.TemporaryDirectory() as gitdir:
        subprocess.run([_GIT, "init", "-q", "--bare", gitdir], check=True, env=_git_env())
        probe = subprocess.run(
            [_GIT, f"--git-dir={gitdir}", f"--work-tree={top}", "check-ignore", "--no-index", "--stdin"],
            input="".join(f"{prefix}{c}\n" for c in candidates).encode("utf-8"), capture_output=True, env=_git_env(),
            check=False,
        )  # bytes, not text: text mode would write \r\n on Windows and git would read the \r as part of the path
    if probe.returncode not in (0, 1):
        raise RuntimeError(f"git check-ignore failed (exit {probe.returncode}): {probe.stderr.decode('utf-8', 'replace')}")
    hits = {line.strip() for line in probe.stdout.decode("utf-8", "surrogateescape").splitlines()}
    return frozenset(c for c in candidates if f"{prefix}{c}" in hits)


def _entered(src: Path, top: Path | None, dirpath: str, rel_dir: str, dirnames: Sequence[str],
             gitignore: bool = True) -> list[str]:
    """The sub-directories of one walked directory the walk goes into: no .git, no symlink, and (with
    `gitignore`) no non-application dir the .gitignore files ignore, so an installed node_modules is not even
    listed. One they do not ignore is entered: the project would commit its files, and the secret scanner
    reads them (prepare keeps them from the other scanners)."""
    keep = [d for d in dirnames if d != ".git" and not os.path.islink(os.path.join(dirpath, d))]
    if not gitignore:
        return keep
    prefix = "" if rel_dir == "." else f"{rel_dir}/"
    ignored = _gitignored(src, [f"{prefix}{d}" for d in keep if d in _NON_APPLICATION_DIR_NAMES], top)
    return [d for d in keep if f"{prefix}{d}" not in ignored]


def _walk_listing(src: Path, top: Path | None = None, gitignore: bool = True) -> list[str]:
    """The files git would commit when git cannot list them: every regular file under `src` (no symlinks,
    no .git) the .gitignore files from `top` down do not ignore (`gitignore=False`: every one, for a tree
    that already is the file set). A non-application dir the .gitignore files ignore is never entered."""
    paths: list[str] = []
    for dirpath, dirnames, filenames in os.walk(src):
        rel_dir = os.path.relpath(dirpath, src).replace(os.sep, "/")
        dirnames[:] = _entered(src, top, dirpath, rel_dir, dirnames, gitignore)
        prefix = "" if rel_dir == "." else f"{rel_dir}/"
        paths += [f"{prefix}{n}" for n in filenames if not os.path.islink(os.path.join(dirpath, n))]
    if not gitignore:
        return paths
    ignored = _gitignored(src, paths, top)  # what git would not commit: a local .env, build output, logs
    return [p for p in paths if p not in ignored]


# Threads for the per-file work on the user's folder (listing checks, copying): on Docker Desktop the folder
# is a file share where every stat and open waits on a round trip, so the time is latency, not CPU.
IO_WORKERS = 16


def _contained(src: Path, paths: Sequence[str]) -> list[str]:
    """The listed paths that stay inside `src`: none that is a symlink or passes through one. git lists
    what its index holds, and a crafted index can list d/passwd after d became a link to /etc."""
    base = os.path.realpath(src)

    def inside(p: str) -> bool:
        """`p` resolves to itself under `base`: no symlink on its way."""
        return os.path.realpath(os.path.join(base, p)) == os.path.join(base, *p.split("/"))

    with ThreadPoolExecutor(IO_WORKERS) as pool:
        return [p for p, ok in zip(paths, pool.map(inside, paths)) if ok]


def _listing(src: Path, top: Path | None, resolved: bool = False) -> tuple[list[str], frozenset[str] | None]:
    """(the files a scan of `src` starts from, the ones git does not track): git's listing, or the walk's
    with None (no usable checkout, so unknown). `resolved`: `src` already is the file set (BoxMode), so every
    file under it, a .gitignored one included, and no git."""
    if resolved:
        return _walk_listing(src, top, gitignore=False), None
    listing = _git_listing(src, top)
    if listing is None:
        return _walk_listing(src, top), None
    return _contained(src, listing[0]), listing[1]


def _copy(src: Path, work: Path, paths: Sequence[str]) -> tuple[list[str], int, list[str]]:
    """Copy each listed regular file (never a symlink) from `src` into `work`: (the copied paths, how many
    could not be read, the copied ones that are minified build output). A file the container's user may not
    read is skipped and counted, never fatal. Raises ScanStopped when kill_running() stops the scan
    meanwhile."""
    def one(rel: str) -> str:
        """'ok', 'generated', 'skip' (a symlink or no regular file), 'unreadable' or 'stopped'."""
        if _STOPPED.is_set():
            return "stopped"
        full = src / rel
        if full.is_symlink() or not full.is_file():
            return "skip"
        dest = work / rel
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(full, dest)
            minified = rel.endswith((".map", *_MINIFIABLE_SUFFIXES)) and is_generated(rel, dest.read_bytes())
        except OSError:
            return "unreadable"
        return "generated" if minified else "ok"

    with ThreadPoolExecutor(IO_WORKERS) as pool:
        outcome = dict(zip(paths, pool.map(one, paths)))
    if _STOPPED.is_set():
        raise ScanStopped
    copied = [p for p in paths if outcome[p] in ("ok", "generated")]
    return copied, sum(o == "unreadable" for o in outcome.values()), [p for p in copied if outcome[p] == "generated"]


def file_list(src: Path, top: Path | None = None) -> list[str]:
    """The files a scan of `src` starts from (prepare's listing): what git would commit, or the walk.
    `top`: the project folder `src` is in, whose .gitignore files the walk also reads (default `src`)."""
    return _listing(src, top)[0]


def prepare(src: Path, work: Path, top: Path | None = None, resolved_tree: bool = False) -> Prepared:
    """Copy into `work` the files git would commit (tracked and new, not ignored; every regular file but .git
    when `src` is in no git checkout; every one, ignored or not, with `resolved_tree`), minus the scanner
    config files and the scanners' own output dir (_ROOT_EXCLUDED). The application's files are those
    ratifyr's extraction keeps: none under a root-level non-application dir or a nested one the .gitignore
    files ignore. The others (vendored code, build output the project commits) are `secrets_only`: a secret
    committed anywhere is live, so the secret scanner reads every file (owner decision 2026-12-23) and the
    other scanners only the application's. Then write the platform .semgrepignore. `top`: as file_list.
    Raises NoFilesError when no application file could be copied."""
    paths, new = _listing(src, top, resolved_tree)
    paths = [p for p in paths if p.rsplit("/", 1)[-1] not in _SCANNER_CONFIG_FILES and p.split("/", 1)[0] not in _ROOT_EXCLUDED]
    drop = non_application_dirs(paths, _gitignored(src, nested_non_application_dirs(paths), top))
    copied, unreadable, generated = _copy(src, work, paths)
    outside = {p for p in copied if any(p.startswith(f"{d}/") for d in drop)}
    app = [p for p in copied if p not in outside]
    if not app:
        why = f" ({unreadable} could not be read)" if unreadable else ""
        raise NoFilesError(f"codescan sees no files in {src}{why}. Check which folder your app shares with codescan.")
    (work / ".semgrepignore").write_text(_PLATFORM_SEMGREPIGNORE, encoding="utf-8")
    (work / "agent-work" / "jscpd").mkdir(parents=True, exist_ok=True)
    untracked = new & frozenset(app) if new is not None else None
    return Prepared(app, untracked, unreadable, [p for p in generated if p not in outside], sorted(outside))


_RUNNING: set[subprocess.Popen[str]] = set()
_RUNNING_LOCK = threading.Lock()
# Set by kill_running(): scanners still queued behind the running ones never start, and scan() raises
# ScanStopped. Cleared by reset_stop(), which the MCP server calls as it takes its scan lock -- not by scan(),
# so a cancel that lands before the scan starts (while the server fingerprints the files) still holds.
_STOPPED = threading.Event()


def reset_stop() -> None:
    """Forget an earlier kill_running(), before a new scan."""
    _STOPPED.clear()


def _killpg(proc: subprocess.Popen[str]) -> None:
    """Kill a command's whole process group (sh and the scanner it started)."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def kill_running() -> int:
    """Kill every scanner still running and keep the queued ones from starting (the MCP server's cancel
    and shutdown); returns how many were running."""
    _STOPPED.set()
    with _RUNNING_LOCK:
        procs = list(_RUNNING)
    for proc in procs:
        _killpg(proc)
    return len(procs)


def _sh(command: str, timeout: float | None = None) -> SimpleNamespace:
    """Run a shell command in a process group of its own, so a timeout or kill_running() stops the scanner
    it started and not only sh; returncode -1 when it timed out, -9 when kill_running() stopped the scan."""
    if _STOPPED.is_set():
        return SimpleNamespace(returncode=-9, stdout="", stderr="stopped", ok=False)
    proc = subprocess.Popen(["sh", "-c", command], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            start_new_session=True)
    with _RUNNING_LOCK:
        _RUNNING.add(proc)
    if _STOPPED.is_set():  # kill_running() ran between the check above and the add, and missed this one
        _killpg(proc)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _killpg(proc)
        proc.communicate()
        return SimpleNamespace(returncode=-1, stdout="", stderr="timed out", ok=False)
    finally:
        with _RUNNING_LOCK:
            _RUNNING.discard(proc)
    return SimpleNamespace(returncode=proc.returncode, stdout=out, stderr=err, ok=proc.returncode == 0)


def _stopped(returncode: int) -> str | None:
    """Why a scanner ended before it finished -- its time limit, or killed (by the kernel for memory, or by
    kill_running) -- or None."""
    if returncode == -1:
        return f"timed out after {TOOL_TIMEOUT_SECONDS}s (CODESCAN_TOOL_TIMEOUT_SECONDS)"
    if returncode in _KILLED_EXIT_CODES:
        return "killed, most likely out of memory: give Docker more memory"
    return None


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
    if stopped := _stopped(result.returncode):
        return done(status="failed", notes=stopped)
    raw = output.read_text(encoding="utf-8", errors="replace") if output.is_file() else None
    if raw is not None:
        raw = raw.replace(f"{str(root).rstrip('/')}/", "")
    tool_output = (result.stdout or result.stderr or "").strip() or "(no output)"
    unusable = _unusable_output(spec, result, raw, tool_output, result.returncode in spec.ok_exit_codes)
    if unusable is not None:
        return done(**unusable[0])
    try:
        findings, fragment = spec.parse(raw or "")  # never empty here: _unusable_output said so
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


def _without(root: Path, dest: Path, drop: Sequence[str]) -> Path:
    """`root` itself when `drop` is empty; otherwise a hard-linked twin of it at `dest` without the `drop`
    paths, for the scanners that skip minified build output (no file's bytes are copied twice)."""
    if not drop:
        return root

    def link(a: str, b: str) -> None:
        """Hard-link `a` as `b`, copying it where a link is refused."""
        try:
            os.link(a, b)
        except OSError:
            shutil.copy2(a, b)

    shutil.copytree(root, dest, symlinks=True, copy_function=link)
    for rel in drop:
        (dest / rel).unlink(missing_ok=True)
    return dest


ToolDone = Callable[[dict[str, Any], int, int, list[Finding]], None]


@dataclass(frozen=True)
class BoxMode:
    """ratifyr's box-mode options (scan()): the org's extra gitleaks stopwords and allow-path regexes, the
    folder semgrep-platform scans instead of the copy (its unfiltered tree), where syft's SBOM goes, and
    whether the scanned folder already is the exact file set (a commit's files, or `git ls-files -co
    --exclude-standard` output, no .git): then every file is scanned, one committed past a .gitignore too."""

    gitleaks_stopwords: Sequence[str] = ()
    gitleaks_allow_paths: Sequence[str] = ()
    platform_tree: Path | None = None
    sbom: Path | None = None
    resolved_tree: bool = False


def _box_mode_specs(selected: Sequence[ToolSpec], root: Path, box: BoxMode) -> list[ToolSpec]:
    """`selected` with box mode's commands: gitleaks with the org allowlist when one is given (as ratifyr's root
    mode builds it), semgrep-platform over box.platform_tree when given, writing its SARIF under `root`."""
    rebuilt: dict[str, str] = {}
    if box.gitleaks_stopwords or box.gitleaks_allow_paths:
        rebuilt["gitleaks"] = _build_gitleaks_command(box.gitleaks_stopwords, box.gitleaks_allow_paths, names=_ROOT_EXCLUDED)
    if box.platform_tree is not None:
        rebuilt["semgrep-platform"] = _build_semgrep_platform_command(str(root), str(box.platform_tree))
    return [replace(s, command=rebuilt[s.name]) if s.name in rebuilt else s for s in selected]


def _copy_sbom(root: Path, results: Sequence[tuple[dict[str, Any], Any, Any]], sbom: Path | None) -> None:
    """Copy syft's SBOM (its own bytes, as ratifyr reads them) to `sbom` when one is asked for and syft ran clean
    (`results`: run_one's, each led by its run record)."""
    if sbom is not None and any(r["name"] == "syft" and r["status"] == "ok" for r, *_ in results):
        shutil.copyfile(root / TOOLS_BY_NAME["syft"].output_path, sbom)


def _run_tools(src: Path, selected: Sequence[ToolSpec], concurrency: int,
               on_tool_done: ToolDone | None = None, top: Path | None = None, box: BoxMode = BoxMode(),
               ) -> tuple[list[dict[str, Any]], list[Finding], list[dict[str, Any]], frozenset[str], Prepared]:
    """Prepare a copy of `src` and run every selected tool on it: (runs, findings, metric fragments, the
    direct dependency names the licence rule reads, what prepare copied). `on_tool_done(run, done, total,
    findings)` is called in this thread as each tool finishes, with its run record (name, status, findings,
    duration_ms, ...) and its findings. `box`: _box_mode_specs and _copy_sbom. Raises ScanStopped when
    kill_running() stopped the scan."""
    with tempfile.TemporaryDirectory(prefix="codescan-") as tmp:
        every = Path(tmp) / "tree"
        every.mkdir()
        prepared = prepare(src, every, top, box.resolved_tree)
        root = _without(every, Path(tmp) / "app", prepared.secrets_only)
        selected = _box_mode_specs(selected, root, box)
        code_root = _without(root, Path(tmp) / "code", prepared.generated)

        def folder(name: str) -> Path:
            """Where a tool runs: the secret scanner over every file, the slow linters without minified output."""
            return every if name in _EVERY_FILE_TOOLS else code_root if name in _SKIP_MINIFIED_TOOLS else root

        results = []
        with ThreadPoolExecutor(max_workers=concurrency or len(selected)) as pool:
            futures = [pool.submit(run_one, s, folder(s.name)) for s in selected]
            for future in as_completed(futures):
                results.append(future.result())
                if on_tool_done is not None:
                    on_tool_done(results[-1][0], len(results), len(futures), results[-1][1])
        if _STOPPED.is_set():
            raise ScanStopped
        order = {s.name: i for i, s in enumerate(selected)}
        results.sort(key=lambda r: order[r[0]["name"]])  # the tool table's order, as before progress existed
        _copy_sbom(root, results, box.sbom)
        findings = [f for _r, fs, _m in results for f in fs]
        findings = [replace(f, file=f.file.lstrip("/")) if f.file.startswith("/") else f for f in findings]
        findings, direct = _licence_adjustments(findings, root)
    runs = sorted((r for r, _f, _m in results), key=lambda r: r["name"])
    return runs, findings, [m for _r, _f, m in results if m], direct, prepared


def _finding_sets(findings: list[Finding], policy: Sequence[Mapping[str, Any]], floor: str, direct: frozenset[str],
                  active: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Dedupe, drop the documented exceptions (what is left: `raw`), then the Code Health set and the gate,
    both after the scan policy: a scope removes its findings from the gate as well as the score (a secret or
    a critical finding is never in scope)."""
    deduped, collapsed = dedupe(findings)
    deduped, excepted = split_findings(deduped, active)
    ignored: frozenset[str] = frozenset()  # root rule: a clean, prepared tree
    gate_pool, _rows = apply_scan_policy(deduped, policy)
    return {
        "raw": sort_findings(deduped),
        "health": sort_findings(code_health_findings(deduped, ignored_prefixes=ignored, scan_policy=policy)),
        "gating": [f for f in sort_findings(gate_pool) if is_gating(
            f, severity_floor=floor, introduced_ids=None, direct_dependencies=direct or None, ignored_prefixes=ignored)],
        "rows": scan_policy_rows(deduped, ignored_prefixes=ignored, scan_policy=policy),
        "excepted": excepted, "total": len(deduped), "collapsed": collapsed,
    }


def code_health(findings: list[Finding], runs: Sequence[Mapping[str, Any]], metrics: Mapping[str, Any]) -> dict[str, Any]:
    """health.measure's document with the score the report and the MCP server show (scores.code_health_category):
    each leg rounded half-up into a row, the rows blended, times the security-tool coverage factor; None when a
    leg's tool failed. So the JSON, --health-floor, the badges and the Markdown read the report's number."""
    doc = measure(findings, runs, metrics)
    doc["score"] = code_health_category(doc, metrics, [], len(findings), tools=runs)["score"]
    return doc


def scan(src: Path, *, tools: Sequence[str] | None = None, policy: Sequence[Mapping[str, Any]] = (),
         severity_floor: str | None = None, concurrency: int | None = None,
         exceptions: tuple[Sequence[dict[str, Any]], Sequence[dict[str, Any]]] = ((), ()),
         on_tool_done: ToolDone | None = None, top: Path | None = None, profile: str = "default",
         box: BoxMode = BoxMode()) -> dict[str, Any]:
    """Scan one tree with the profile's tools, or the named ones from it: the result document (tools, Code
    Health findings, gating findings, scope rows, metrics, the Code Health score, the documented exceptions,
    the files scanned, a summary, and for ratifyr's box mode every finding before the Code Health filter and
    the scan policy and the direct dependencies). `top`: the project folder `src` is in (file_list). `box`:
    ratifyr's box-mode options (BoxMode). Raises ValueError for a tool outside the profile, NoFilesError when
    the tree holds no readable file, ScanStopped when kill_running() stopped it."""
    floor = severity_floor or settings.SECURITY_SEVERITY_FLOOR
    if floor not in SEVERITY_ORDER[1:]:  # meets_or_exceeds is False for an unknown name: nothing would gate
        raise ValueError(f"severity floor {floor!r} is not one of {', '.join(SEVERITY_ORDER[1:])}")
    selected = profile_tools(profile, list(tools) if tools else None)
    workers = CONCURRENCY if concurrency is None else concurrency
    runs, findings, fragments, direct, prepared = _run_tools(src, selected, workers, on_tool_done, top, box)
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
        "health": code_health(health, runs, metrics),
        "exceptions": disclosure(sets["excepted"], exceptions[1]),
        "files": {
            "scanned": len(prepared.paths), "unreadable": prepared.unreadable,
            "generated": sorted(prepared.generated),  # not linted; every other scanner read them
            "top_level": sorted({p.split("/", 1)[0] for p in prepared.paths})[:20],
            "git": prepared.untracked is not None,  # untracked: the files with a finding git does not track
            "untracked": (sorted(prepared.untracked & {f.file for f in [*health, *gating]})
                          if prepared.untracked is not None else None),
        },
        "summary": {"findings": len(health), "gating": len(gating), "by_severity": dict(Counter(f.severity for f in health)),
                    "degraded": degraded, "deduped": sets["collapsed"], "all_findings": sets["total"]},
        # Box mode (ratifyr keeps its own baseline, gate and policy): every finding after dedupe and the
        # documented exceptions, before the Code Health filter and any scan policy; and the packages the
        # tree's package-lock.json files declare (read only when a licence finding needs them, else null).
        "raw_findings": [asdict(f) for f in sets["raw"]],
        "direct_dependencies": sorted(direct) or None,
        # lizard's highest CCN per file (null without lizard): ratifyr runs git-churn itself and joins the two
        # for the churn hotspots (core._assemble_metrics, which pops this map out of `metrics`).
        "complexity_by_path": next((f["complexity"]["_by_path"] for f in fragments
                                    if "_by_path" in (f.get("complexity") or {})), None),
    }


def partial_result(findings: Sequence[Finding], floor: str | None = None) -> dict[str, Any]:
    """What the tools finished so far found, deduped and gated as scan() does it, for an answer before the
    scan ends: a result document holding only its findings. No scan policy, exceptions or licence context
    (they need the whole scan); the final result has them."""
    clean = [replace(f, file=f.file.lstrip("/")) if f.file.startswith("/") else f for f in findings]
    sets = _finding_sets(clean, (), floor or settings.SECURITY_SEVERITY_FLOOR, frozenset(), ())
    return {"findings": [asdict(f) for f in sets["health"]], "gating_findings": [asdict(f) for f in sets["gating"]],
            "files": {}}


if __name__ == "__main__":
    assert is_generated("web/dist/app.js.map", b"")
    assert is_generated("web/dist/index-Kr8bCr8H.js", b"var a=1;" * 1000)  # 8000 characters, one line
    header = b"/*! licence */\n" * 5
    assert is_generated("web/dist/vendor.js", header + b"var a=1;" * 1000)  # a licence header is allowed
    assert not is_generated("web/dist/index.js", ("const a = 1;\n" * 700).encode())  # ordinary code
    # a real bundle's licence comments and embedded text (828 short lines in 3.8 MB) do not make it hand-written
    assert is_generated("web/dist/index-big.js", (b"x" * 4000 + b"\n" + b"/* l */\n" * 1) * 900)
    # a long first line does not hide readable code after it (the whole file is judged)
    assert not is_generated("evil.js", b"var a=1;" * 9000 + b"\n" + b"steal(document.cookie);\n" * 3000)
    assert not is_generated("tiny.min.js", b"x" * 100)  # too small to judge
    assert not is_generated("data/report.json", b"x" * 9000)  # only scripts and stylesheets
    assert is_generated("site.css", b".a{color:red}" * 400)
    import tempfile as _t
    with _t.TemporaryDirectory() as d:
        r = Path(d, "tree")
        (r / "web").mkdir(parents=True)
        (r / "web" / "app.js").write_text("ok", encoding="utf-8")
        (r / "web" / "app.min.js").write_text("min", encoding="utf-8")
        assert _without(r, Path(d, "x"), []) == r
        twin = _without(r, Path(d, "code"), ["web/app.min.js"])
        assert (twin / "web" / "app.js").is_file() and not (twin / "web" / "app.min.js").exists()
        assert (r / "web" / "app.min.js").is_file()  # the full tree keeps it for every other scanner
    assert _SKIP_MINIFIED_TOOLS <= {t.name for t in TOOLS}
    assert not _SKIP_MINIFIED_TOOLS & {"semgrep", "gitleaks", "trivy", "osv-scanner", "bandit", "checkov"}
    print("scan self-check: all assertions passed")
