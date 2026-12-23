"""The MCP server's L1 smoke, run by `codescan smoke` after the scanner checks, in the image and offline.

Over stdio, the way an app talks to the server:
- `tools/list` is exactly scan and report;
- a scan of a git checkout of the vulnerable fixture sends progress and reports what the CLI reported on
  the same files; its tracked secret says "rotate it"; a git-ignored .env is never scanned;
- `report` (from the cached scan) is an ASCII page with the lockup, the footer and the score;
- a cancelled scan kills its scanners, and end of input ends the server, each within STOP_SECONDS;
- an empty folder gets the plain error.
In process: an unreadable file is skipped and counted, the walk honours .gitignore, and a clean scan has
nothing to fix. And the report page is the same bytes under any PYTHONHASHSEED (it starts interpreters,
so it lives here rather than in report's self-check)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ratifyr_report.smoke import STOP_SECONDS, StdioClient, run_checks, source_path

SCAN_SECONDS = 1800
PAGE_BYTES = 16_000
_GIT = shutil.which("git") or "/usr/bin/git"
_GIT_ENV = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}


def _client(root: Path) -> StdioClient:
    """`codescan mcp --root <root>` started, and a client on its stdio."""
    proc = subprocess.Popen([sys.executable, "-m", "codescan", "mcp", "--root", str(root)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    return StdioClient(proc, "codescan-smoke")


def _git(tree: Path, *args: str) -> None:
    """git in `tree` with no system or global config."""
    subprocess.run([_GIT, "-C", str(tree), "-c", "user.name=smoke", "-c", "user.email=smoke@example.invalid",
                    "-c", "commit.gpgsign=false", *args], check=True, capture_output=True, env=_GIT_ENV)


def _checkout(fixture: Path, tmp: Path) -> Path:
    """The fixture as a git checkout: everything committed (with a planted secret), plus a .env that git
    ignores through .git/info/exclude, so the file set equals the CLI's copy of the fixture."""
    from .smoke import _fake_token, _plant_secret

    tree = tmp / "vuln-git"
    shutil.copytree(fixture, tree)
    _plant_secret(tree)
    _git(tree, "init", "-q")
    _git(tree, "add", "-A")
    _git(tree, "commit", "-q", "-m", "fixture")
    (tree / ".git" / "info" / "exclude").write_text(".env\n", encoding="utf-8")
    (tree / ".env").write_text(f"GITHUB_TOKEN={_fake_token()}\n", encoding="utf-8")
    return tree


def _counts(result: dict[str, Any]) -> Counter[tuple[str, str]]:
    """(severity, rule as the server shows it) of every finding in a CLI result: findings plus gating, by key."""
    from .mcp_server import rule_text

    seen = {f["finding_key"]: f for f in [*result["findings"], *result["gating_findings"]]}
    return Counter((f["severity"], rule_text(f["rule_id"])) for f in seen.values())


def _scanner_pids(server: int) -> list[int]:
    """Live processes other than this one, its ancestors and the server: the scanners still running."""
    keep = {server}
    pid = os.getpid()
    while pid > 0:
        keep.add(pid)
        with open(f"/proc/{pid}/stat", encoding="utf-8") as fh:
            pid = int(fh.read().rsplit(")", 1)[1].split()[1])
    alive = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit() or int(entry) in keep:
            continue
        try:
            with open(f"/proc/{entry}/stat", encoding="utf-8") as fh:
                state = fh.read().rsplit(")", 1)[1].split()[0]
        except OSError:
            continue
        if state != "Z":
            alive.append(int(entry))
    return alive


def _scan_checks(c: StdioClient, cli: dict[str, Any]) -> list[str]:
    """tools/list, then a full scan (against the CLI's counts) and the report page from it."""
    names = sorted(t["name"] for t in c.call("tools/list")["tools"])
    fails = [] if names == ["report", "scan"] else [f"tools/list: {names} (want ['report', 'scan'])"]
    error, texts = c.tool("scan", progress="full", timeout=SCAN_SECONDS)
    sent: list[dict[str, Any]] = []
    while not error and (view := json.loads(texts[0]))["still_running"]:  # rounds: collect until every scanner is done
        sent += view["findings"]
        error, texts = c.tool("scan", timeout=SCAN_SECONDS)
    if error:
        return [*fails, f"scan failed: {texts}"]
    view["findings"] = sent + view["findings"]
    return fails + _view_checks(view, cli, c.notes) + _report_checks(c)


def _view_checks(view: dict[str, Any], cli: dict[str, Any], notes: list[dict[str, Any]]) -> list[str]:
    """The scan's answer: the CLI's findings, progress sent, the secret texts, no ignored file."""
    fails = []
    shown, want = Counter((f["severity"], f["rule"]) for f in view["findings"]), _counts(cli)
    if len(view["findings"]) + view["more"] != sum(want.values()) or (not view["more"] and shown != want):
        fails.append(f"scan: {len(view['findings'])} findings (+{view['more']} more) differ from the CLI's "
                     f"{sum(want.values())}: {sorted((shown - want) + (want - shown))}")
    if not any(n.get("method") == "notifications/progress" and n["params"].get("progressToken") == "full" for n in notes):
        fails.append("scan: no progress notification")
    secrets = [f for f in view["findings"] if f["file"] == "app/settings.js" and "rotate it" in f["fix"]]
    if not secrets:
        fails.append("scan: the tracked secret in app/settings.js does not say 'rotate it'")
    if any(f["file"] == ".env" for f in view["findings"]):
        fails.append("scan: the git-ignored .env was scanned")
    return fails


def _report_checks(c: StdioClient) -> list[str]:
    """`report` from the cached scan: an ASCII page under the bound with the lockup, footer and score."""
    fails = []
    error, texts = c.tool("report", timeout=60)  # no file changed: the cached scan, so well within a minute
    page = texts[-1] if texts else ""
    wanted = ("data:image/svg+xml;base64,", "Built by Bancroftway Systems", "Code Health")
    if error or not page.isascii() or len(page) > PAGE_BYTES or not all(w in page for w in wanted):
        fails.append(f"report: error={error}, ascii={page.isascii()}, {len(page)} bytes, "
                     f"missing {[w for w in wanted if w not in page]}")
    return fails


def _cancel_checks(c: StdioClient) -> list[str]:
    """A scan cancelled after its first finished scanner: no scanner left within STOP_SECONDS, and `report`
    still answers from the earlier full scan, never from the stopped one (its tools all 'failed')."""
    rid = c.send("tools/call", {"name": "scan", "arguments": {}, "_meta": {"progressToken": "cancel"}})
    c.wait(lambda m: m.get("method") == "notifications/progress" and m["params"].get("progressToken") == "cancel",
           SCAN_SECONDS)
    c.send("notifications/cancelled", {"requestId": rid, "reason": "smoke"}, notify=True)
    deadline = time.monotonic() + STOP_SECONDS
    while (left := _scanner_pids(c.proc.pid)) and time.monotonic() < deadline:
        time.sleep(0.2)
    if left:
        return [f"cancel: scanners still running after {STOP_SECONDS} s: {left}"]
    time.sleep(2)  # the abandoned worker returns once its scanners are gone
    error, texts = c.tool("report", timeout=60)
    page = texts[-1] if texts else ""
    return [f"report after cancel: error={error}, the stopped scan's failed tools shown"] if (
        error or "Tools that failed" in page) else []


def _in_process_checks(tmp: Path, clean: dict[str, Any]) -> list[str]:
    """prepare's unreadable count and .gitignore walk; the clean scan's view."""
    from .mcp_server import scan_view
    from .scan import prepare

    fails = []
    tree = tmp / "walk"
    tree.mkdir()
    for name, text in (("a.py", "x = 1\n"), ("b.py", "y = 2\n"), (".env", "K=v\n"), (".gitignore", ".env\n")):
        (tree / name).write_text(text, encoding="utf-8")
    (tree / "b.py").chmod(0)
    work = tmp / "walk-work"
    work.mkdir()
    got = prepare(tree, work)
    want_unreadable = 0 if os.geteuid() == 0 else 1  # root reads a mode-0 file
    if ".env" in got.paths or got.unreadable != want_unreadable:
        fails.append(f"prepare: paths {got.paths}, {got.unreadable} unreadable (want no .env, {want_unreadable})")
    view = scan_view(clean, datetime.now(timezone.utc))
    if view["findings"] or not view["next_step"].startswith("Nothing to fix"):
        fails.append(f"clean: {len(view['findings'])} findings, next_step {view['next_step']!r}")
    return fails + _listing_checks(tmp)


def _listing_checks(tmp: Path) -> list[str]:
    """A sub-folder of a checkout is listed by git under the root's .gitignore; an index entry under a
    folder that became a symlink (here to /etc) is never listed."""
    from .scan import file_list

    fails = []
    repo = tmp / "listing"
    for name, text in ((".gitignore", ".env\n"), ("sub/.env", "K=v\n"), ("sub/a.py", "x = 1\n"), ("d/passwd", "p\n")):
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text, encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "listing")
    if (got := file_list(repo / "sub", repo)) != ["a.py"]:
        fails.append(f"sub-folder listing: {got} (want ['a.py']: the root .gitignore drops .env)")
    shutil.rmtree(repo / "d")
    (repo / "d").symlink_to("/etc")
    if "d/passwd" in (got := file_list(repo)):
        fails.append(f"listing through a symlinked folder: {got}")
    return fails + _bare_layout_checks(tmp) + _resolved_tree_checks(tmp)


def _plant_bare_layout(folder: Path) -> None:
    """The paths that make `folder` a git dir to git's discovery (HEAD, objects/, refs/), with a config that
    names `folder` its own work tree and an info/exclude of `*`: an empty index then lists nothing."""
    for name, text in (("HEAD", "ref: refs/heads/main\n"), ("objects/.keep", ""), ("refs/.keep", ""),
                       ("config", "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = .\n"),
                       ("info/exclude", "*\n")):
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text, encoding="utf-8")


def _bare_layout_checks(tmp: Path) -> list[str]:
    """A scanned tree never chooses its own file set through a planted bare-repository layout: at the root of
    a folder with no .git (the walk lists the real files), nor committed in a checkout's sub-folder (git
    lists that folder from the checkout's .git, a tracked file its .gitignore names included)."""
    from .scan import file_list

    fails = []
    plain = tmp / "bare-root"
    (plain / "app.py").parent.mkdir(parents=True)
    (plain / "app.py").write_text("x = 1\n", encoding="utf-8")
    _plant_bare_layout(plain)
    if "app.py" not in (got := file_list(plain)):
        fails.append(f"bare layout at the root: {got} (want app.py: no .git, so the walk)")
    repo = tmp / "bare-sub"
    for name, text in (("sub/app.py", "x = 1\n"), ("sub/hidden.py", "y = 2\n"), ("sub/.gitignore", "hidden.py\n")):
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text, encoding="utf-8")
    _plant_bare_layout(repo / "sub")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "add", "-f", "sub/hidden.py")
    _git(repo, "commit", "-q", "-m", "bare layout")
    if not {"app.py", "hidden.py"} <= set(got := file_list(repo / "sub", repo)):
        fails.append(f"bare layout in a sub-folder: {got} (want app.py and the tracked hidden.py)")
    return fails


def _resolved_tree_checks(tmp: Path) -> list[str]:
    """gitleaks reads every file the project would commit, vendored code and build output included, and the
    secret gates there; the other scanners count only the application's files. --resolved-tree (ratifyr's
    box: the tree already is the commit's files) adds the files committed past a .gitignore; without it the
    walk leaves them out. gitleaks' own default allowlist would skip node_modules and vendor/github.com, and an
    unanchored agent-work exclusion a nested src/agent-work/ (gitleaks_base.py)."""
    from .scan import BoxMode, scan
    from .smoke import _fake_token

    tree = tmp / "resolved"
    shared = ["node_modules/x/index.js", "src/agent-work/k.js", "vendor/github.com/x/y.go", "vendor/lib.js"]
    for name, text in (("app.py", "x = 1\n"), (".gitignore", "*.env\ndist/\n"), ("prod.env", f"GITHUB_TOKEN={_fake_token()}\n"),
                       *((n, f'module.exports = "{_fake_token()}";\n') for n in [*shared, "src/dist/cfg.js"])):
        (tree / name).parent.mkdir(parents=True, exist_ok=True)
        (tree / name).write_text(text, encoding="utf-8")
    fails = []
    for resolved, want, app in ((True, sorted([*shared, "prod.env", "src/dist/cfg.js"]), 3), (False, shared, 2)):
        result = scan(tree, tools=["gitleaks"], box=BoxMode(resolved_tree=resolved))
        got = sorted(f["file"] for f in result["raw_findings"] if f["tool"] == "gitleaks")
        gating = sorted(f["file"] for f in result["gating_findings"])
        if got != want or gating != want or result["files"]["scanned"] != app:
            fails.append(f"resolved_tree={resolved}: gitleaks found {got}, gating {gating}, {result['files']['scanned']} "
                         f"application files (want {want} for both, {app})")
    return fails


def _hash_seed_checks() -> list[str]:
    """The report page is the same bytes under any PYTHONHASHSEED, and equals this process's."""
    import ratifyr_report

    from . import report

    digests = {
        subprocess.run([sys.executable, "-c", "from codescan.report import _demo_digest; print(_demo_digest())"],
                       env={**os.environ, "PYTHONHASHSEED": seed, "PYTHONPATH": source_path(report, ratifyr_report)}, capture_output=True, text=True,
                       check=True).stdout.strip()
        for seed in ("0", "1", "4242")
    }
    return [] if digests == {report._demo_digest()} else [f"the page depends on PYTHONHASHSEED: {sorted(digests)}"]


def check(smoke_dir: Path, vuln: dict[str, Any], clean: dict[str, Any]) -> list[str]:
    """Every MCP check; returns the failures (and prints an ok line per group that passed)."""
    with tempfile.TemporaryDirectory(prefix="codescan-mcp-") as tmp_name:
        tmp = Path(tmp_name)
        groups: list[tuple[str, Callable[[], list[str]]]] = []

        def over_stdio() -> list[str]:
            """The handshake, the scan and report checks, cancel, and end of input on one server."""
            c = _client(_checkout(smoke_dir / "vuln", tmp))
            try:
                info = c.start()["serverInfo"]
                found = [f"initialize: server name {info['name']!r}"] if info["name"] != "ratifyr codescan" else []
                found += _scan_checks(c, vuln) + _cancel_checks(c)
            finally:
                seconds = c.close()
            return found + ([f"end of input: server still running after {STOP_SECONDS} s"] if seconds > STOP_SECONDS else [])

        def empty_folder() -> list[str]:
            """A scan of an empty folder is a tool error with the plain message."""
            (tmp / "empty").mkdir()
            c = _client(tmp / "empty")
            try:
                c.start()
                error, texts = c.tool("scan", timeout=60)
            finally:
                c.close()
            return [] if error and "sees no files" in " ".join(texts) else [f"empty folder: error={error}, {texts}"]

        groups += [("mcp/stdio", over_stdio), ("mcp/empty", empty_folder),
                   ("mcp/in-process", lambda: _in_process_checks(tmp, clean)), ("report/hash-seeds", _hash_seed_checks)]
        return run_checks(groups)
