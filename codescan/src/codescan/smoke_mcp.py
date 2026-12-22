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
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

STOP_SECONDS = 10
SCAN_SECONDS = 1800
PAGE_BYTES = 16_000
_GIT = shutil.which("git") or "/usr/bin/git"
_GIT_ENV = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}


class _Client:
    """A bare MCP client on the server's stdio: newline-delimited JSON-RPC; notifications kept in order."""

    def __init__(self, root: Path) -> None:
        """Start `codescan mcp --root <root>` and a thread reading its output."""
        self.proc = subprocess.Popen([sys.executable, "-m", "codescan", "mcp", "--root", str(root)],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.notes: list[dict[str, Any]] = []
        self._inbox: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._last_id = 0
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        """Queue every message the server writes; None at end of its output."""
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self._inbox.put(json.loads(line))
        self._inbox.put(None)

    def send(self, method: str, params: dict[str, Any] | None = None, *, notify: bool = False) -> int:
        """Write one request (or notification); returns the request id."""
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        if not notify:
            self._last_id += 1
            msg["id"] = self._last_id
        assert self.proc.stdin is not None
        self.proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
        self.proc.stdin.flush()
        return self._last_id

    def wait(self, until: Callable[[dict[str, Any]], bool], timeout: float) -> dict[str, Any]:
        """Read until a message satisfies `until`; notifications on the way are kept in self.notes."""
        deadline = time.monotonic() + timeout
        while True:
            try:
                msg = self._inbox.get(timeout=max(0.0, deadline - time.monotonic()))
            except queue.Empty:
                raise TimeoutError(f"no answer within {timeout} s") from None
            if msg is None:
                raise EOFError("the server closed its output")
            if "id" not in msg:
                self.notes.append(msg)
            if until(msg):
                return msg

    def call(self, method: str, params: dict[str, Any] | None = None, timeout: float = 60) -> dict[str, Any]:
        """One request and its result."""
        rid = self.send(method, params)
        msg = self.wait(lambda m: m.get("id") == rid and "method" not in m, timeout)
        if "error" in msg:
            raise RuntimeError(f"{method}: {msg['error']}")
        return msg["result"]

    def tool(self, name: str, progress: str | None = None, timeout: float = SCAN_SECONDS) -> tuple[bool, list[str]]:
        """(is an error, the text parts) of one tool call, with `progress` as its progress token when given."""
        params: dict[str, Any] = {"name": name, "arguments": {}}
        if progress:
            params["_meta"] = {"progressToken": progress}
        result = self.call("tools/call", params, timeout)
        return bool(result.get("isError")), [c["text"] for c in result["content"]]

    def start(self) -> dict[str, Any]:
        """The MCP handshake; returns the server's initialize result."""
        from mcp.types import LATEST_PROTOCOL_VERSION

        info = self.call("initialize", {"protocolVersion": LATEST_PROTOCOL_VERSION, "capabilities": {},
                                        "clientInfo": {"name": "codescan-smoke", "version": "1"}})
        self.send("notifications/initialized", notify=True)
        return info

    def close(self) -> float:
        """End the input (the app closed the session); seconds until the server exited, inf if it did not."""
        assert self.proc.stdin is not None
        self.proc.stdin.close()
        began = time.monotonic()
        try:
            self.proc.wait(timeout=STOP_SECONDS)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            return float("inf")
        return time.monotonic() - began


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


def _scan_checks(c: _Client, cli: dict[str, Any]) -> list[str]:
    """tools/list, then a full scan (against the CLI's counts) and the report page from it."""
    names = sorted(t["name"] for t in c.call("tools/list")["tools"])
    fails = [] if names == ["report", "scan"] else [f"tools/list: {names} (want ['report', 'scan'])"]
    error, texts = c.tool("scan", progress="full")
    sent: list[dict[str, Any]] = []
    while not error and (view := json.loads(texts[0]))["still_running"]:  # rounds: collect until every scanner is done
        sent += view["findings"]
        error, texts = c.tool("scan")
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


def _report_checks(c: _Client) -> list[str]:
    """`report` from the cached scan: an ASCII page under the bound with the lockup, footer and score."""
    fails = []
    error, texts = c.tool("report", timeout=60)  # no file changed: the cached scan, so well within a minute
    page = texts[-1] if texts else ""
    wanted = ("data:image/svg+xml;base64,", "Built by Bancroftway Systems", "Code Health")
    if error or not page.isascii() or len(page) > PAGE_BYTES or not all(w in page for w in wanted):
        fails.append(f"report: error={error}, ascii={page.isascii()}, {len(page)} bytes, "
                     f"missing {[w for w in wanted if w not in page]}")
    return fails


def _cancel_checks(c: _Client) -> list[str]:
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
    return fails


def _hash_seed_checks() -> list[str]:
    """The report page is the same bytes under any PYTHONHASHSEED, and equals this process's."""
    import ratifyr_report

    from . import report

    # Both packages' parent directories: one in the image's venv, two in a checkout (src, ../report/src).
    root = os.pathsep.join(dict.fromkeys(str(Path(str(m.__file__)).resolve().parent.parent) for m in (report, ratifyr_report)))
    digests = {
        subprocess.run([sys.executable, "-c", "from codescan.report import _demo_digest; print(_demo_digest())"],
                       env={**os.environ, "PYTHONHASHSEED": seed, "PYTHONPATH": root}, capture_output=True, text=True,
                       check=True).stdout.strip()
        for seed in ("0", "1", "4242")
    }
    return [] if digests == {report._demo_digest()} else [f"the page depends on PYTHONHASHSEED: {sorted(digests)}"]


def check(smoke_dir: Path, vuln: dict[str, Any], clean: dict[str, Any]) -> list[str]:
    """Every MCP check; returns the failures (and prints an ok line per group that passed)."""
    fails: list[str] = []
    with tempfile.TemporaryDirectory(prefix="codescan-mcp-") as tmp_name:
        tmp = Path(tmp_name)
        groups: list[tuple[str, Callable[[], list[str]]]] = []

        def over_stdio() -> list[str]:
            """The handshake, the scan and report checks, cancel, and end of input on one server."""
            c = _Client(_checkout(smoke_dir / "vuln", tmp))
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
            c = _Client(tmp / "empty")
            try:
                c.start()
                error, texts = c.tool("scan", timeout=60)
            finally:
                c.close()
            return [] if error and "sees no files" in " ".join(texts) else [f"empty folder: error={error}, {texts}"]

        groups += [("mcp/stdio", over_stdio), ("mcp/empty", empty_folder),
                   ("mcp/in-process", lambda: _in_process_checks(tmp, clean)), ("report/hash-seeds", _hash_seed_checks)]
        for label, run in groups:
            try:
                found = run()
            except Exception as exc:  # noqa: BLE001 -- a broken server is a smoke failure, not a crash
                found = [f"{type(exc).__name__}: {exc}"]
            fails += [f"{label}: {msg}" for msg in found]
            if not found:
                print(f"ok   {label}")
    return fails
