"""The MCP server's smoke: the server over stdio, the way an app talks to it, with scan's checks stubbed (no
ZAP, Lighthouse or browser needed), so it runs from a checkout (`python -m appscan.smoke_mcp` with PYTHONPATH
src:../report/src) and in the image (`appscan smoke` calls check()).

- initialize names the server and its version; tools/list is exactly the six tools, none taking a host list;
- a scan answers every check with one progress notification each; ZAP is passive by default and attacks with
  active=true; [::1] and host.docker.internal are scanned; `report` then answers with the Markdown;
- every URL in mcp_server.REFUSED is a tool error saying why, through `scan`, and a bad URL through each other
  tool; an extra allow_host argument changes nothing; a route that is not a path is refused;
- a server started with --allow-host scans that host, passively even with active=true, and refuses its
  subdomains;
- each program a scan starts gets its containment (scan._App answering for the image): curl follows no
  redirect itself, Lighthouse's --chrome-flags and the node scripts' APPSCAN_PROXY_* send every host but the
  allowed ones to the dead proxy, ZAP gets the same through -config; a refused URL starts no program;
- a cancelled scan kills the program its check runs (a heartbeat came first), is never kept for `report`, and
  the next scan starts within STOP_SECONDS;
- end of input ends the server within STOP_SECONDS.
In process, with real curl (skipped where none is installed): under the containment a redirect to another host
is never requested (without it, it is: the control), and it is listed in redirects_not_followed, not blocking.

A real browser and a real ZAP are not started here: the image's smoke must show that a redirect to 127.0.0.2
is never requested by them.

`python -m appscan.smoke_mcp --serve [--allow-host H] [--slow] [--record FILE]` is the stubbed server the
checks start.
"""
from __future__ import annotations

import argparse
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ratifyr_report.smoke import CALL_SECONDS, STOP_SECONDS, StdioClient, run_checks, source_path

TOOLS = ["lighthouse", "probe_routes", "report", "scan", "ui_probe", "zap"]


def _client(*flags: str) -> StdioClient:
    """`python -m appscan.smoke_mcp --serve <flags>` started, and a client on its stdio."""
    import ratifyr_report

    from . import report

    proc = subprocess.Popen([sys.executable, "-m", "appscan.smoke_mcp", "--serve", *flags], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, env={**os.environ, "PYTHONPATH": source_path(report, ratifyr_report)})
    return StdioClient(proc, "appscan-smoke")


def _tool(c: StdioClient, name: str, args: dict[str, Any], progress: str | None = None) -> tuple[bool, str]:
    """(is an error, the text) of one tool call."""
    error, texts = c.tool(name, args, progress)
    return error, "".join(texts)


def _session(*flags: str, run: Callable[[StdioClient], list[str]]) -> list[str]:
    """`run` on a fresh stubbed server (initialize names it and its version), then end of input, which must end
    the server within STOP_SECONDS."""
    from . import mcp_server

    c = _client(*flags)
    try:
        info = c.start()["serverInfo"]
        fails = [] if info["name"] in ("ratifyr appscan", "appscan") and info["version"] == mcp_server.VERSION else [
            f"initialize: {info}"]
        fails += run(c)
    finally:
        seconds = c.close()
    return fails + ([f"end of input: server still running after {STOP_SECONDS} s"] if seconds > STOP_SECONDS else [])


def _view(c: StdioClient, fails: list[str], label: str, args: dict[str, Any], progress: str | None = None) -> dict[str, Any]:
    """A scan's answer as JSON; a tool error is recorded in `fails` (and an empty view returned)."""
    error, text = _tool(c, "scan", args, progress)
    if error:
        fails.append(f"{label}: tool error {text[:300]}")
        return {"summary": {"checks": {}}}
    return dict(json.loads(text))


def _tools_checks(c: StdioClient) -> list[str]:
    """tools/list: exactly the six tools, and no tool argument that could name a host."""
    tools = c.call("tools/list")["tools"]
    names = sorted(t["name"] for t in tools)
    params = sorted(p for t in tools for p in t["inputSchema"].get("properties", {}))
    return ([f"tools/list: {names} (want {TOOLS})"] if names != TOOLS else []) + (
        [f"a tool takes a host list: {params}"] if any("host" in p or "allow" in p for p in params) else [])


def _scan_checks(c: StdioClient) -> list[str]:
    """Handshake, tools/list, scans (progress, ZAP's mode, the local names) and report."""
    from . import mcp_server, scan

    fails = _tools_checks(c)
    full = _view(c, fails, "scan", {"target_url": "http://localhost:1"}, progress="full")
    if sorted(full["summary"]["checks"]) != sorted(scan.CHECKS) or mcp_server.PASSIVE not in full["summary"]["checks"].get("zap", ""):
        fails.append(f"scan: checks {full['summary']['checks']} (want every check, ZAP passive)")
    sent = [n for n in c.notes if n.get("method") == "notifications/progress" and n["params"].get("progressToken") == "full"]
    if len(sent) != len(scan.CHECKS) or [n["params"]["progress"] for n in sent] != list(range(1, len(scan.CHECKS) + 1)):
        fails.append(f"scan: progress {[n['params'] for n in sent]} (want one per check)")
    attack = _view(c, fails, "scan active", {"target_url": "http://127.0.0.1:1", "checks": ["zap"], "active": True})
    if attack["summary"]["checks"].get("zap") != "ok":
        fails.append(f"active=true on this machine: zap {attack['summary']['checks'].get('zap')!r} (want it to attack)")
    for url in ("http://[::1]:1", "http://host.docker.internal:1/app"):
        _view(c, fails, f"scan {url}", {"target_url": url, "checks": ["routes"]})
    error, text = _tool(c, "report", {})
    if error or not text.startswith("# appscan: http://host.docker.internal:1/app") or mcp_server.REPORT_COMMAND not in text:
        fails.append(f"report: error={error}, {text[:200]!r}")
    return fails


def _refusal_checks(c: StdioClient) -> list[str]:
    """Every refused URL through scan; one bad URL through each other tool; an extra allow_host argument; a
    route that is not a path."""
    from .mcp_server import REFUSED

    fails = []
    calls: list[tuple[str, dict[str, Any], str]] = [("scan", {"target_url": url}, why) for url, why in REFUSED]
    calls += [("scan", {"target_url": "http://evil.example.com", "allow_host": "evil.example.com"}, "evil.example.com is not"),
              ("lighthouse", {"url": "http://127.0.0.2/"}, "127.0.0.2 is not"),
              ("zap", {"url": "http://localhost.evil.com", "active": True}, "localhost.evil.com is not"),
              ("probe_routes", {"base_url": "http://2130706433", "routes": ["/"]}, "2130706433 is not"),
              ("ui_probe", {"url": "http://localhost@evil.com/"}, "user name or password"),
              ("probe_routes", {"base_url": "http://localhost:1", "routes": ["@evil.com"]}, "routes[0].path: must match")]
    for name, args, why in calls:
        error, text = _tool(c, name, args)
        if not error or why not in text:
            fails.append(f"{name} {args}: error={error}, {text[:200]!r} (want a refusal with {why!r})")
    return fails


def _allow_host_checks(c: StdioClient) -> list[str]:
    """A host from --allow-host: scanned, passively even with active=true; its subdomains refused."""
    from .mcp_server import PASSIVE

    fails: list[str] = []
    view = _view(c, fails, "allowed host", {"target_url": "https://staging.example.test", "checks": ["zap"], "active": True})
    if PASSIVE not in view["summary"]["checks"].get("zap", ""):
        fails.append(f"--allow-host host: zap {view['summary']['checks'].get('zap')!r} (want passive)")
    error, text = _tool(c, "scan", {"target_url": "https://a.staging.example.test"})
    if not error or "a.staging.example.test is not" not in text:
        fails.append(f"a subdomain of an allowed host: error={error}, {text[:200]!r}")
    return fails


def _cancel_checks(c: StdioClient) -> list[str]:
    """A scan whose ZAP stub sleeps in a real program: a heartbeat, then cancel; the program is killed (the next
    scan starts within STOP_SECONDS) and the stopped scan is never kept for `report`."""
    rid = c.send("tools/call", {"name": "scan", "arguments": {"target_url": "http://localhost:1"},
                                "_meta": {"progressToken": "cancel"}})
    c.wait(lambda m: m.get("method") == "notifications/progress" and m["params"].get("progressToken") == "cancel"
           and "still running" in (m["params"].get("message") or ""), CALL_SECONDS)
    c.send("notifications/cancelled", {"requestId": rid, "reason": "smoke"}, notify=True)
    began = time.monotonic()
    while True:
        error, text = _tool(c, "scan", {"target_url": "http://localhost:1", "checks": ["routes"]}) if (
            time.monotonic() - began < STOP_SECONDS) else (True, "timed out")
        if not error or "already running" not in text:
            break
        time.sleep(0.2)
    fails = [] if not error else [f"after cancel: the next scan {text[:200]!r} (the sleeping program was not killed)"]
    return fails


BYPASS = "<-loopback>;127.0.0.1;[::1];host.docker.internal;localhost;staging.example.test"
ZAP_EXCLUDED = {r"127\.0\.0\.1", r"\[?::1\]?", r"host\.docker\.internal", "localhost", r"staging\.example\.test"}


def _browser_contained(argv: list[str]) -> bool:
    """Lighthouse's one --chrome-flags sends every host but the allowed ones to the dead proxy."""
    from .mcp_server import DEAD_PROXY

    chrome = [a for a in argv if a.startswith("--chrome-flags=")]
    return len(chrome) == 1 and chrome[0].endswith(f" --proxy-server={DEAD_PROXY} --proxy-bypass-list={BYPASS}")


def _zap_contained(argv: list[str]) -> bool:
    """ZAP's -config options turn the dead proxy on and exclude exactly the allowed hosts from it."""
    key = "network.connection.httpProxy"
    options = [argv[i + 1] for i, a in enumerate(argv) if a == "-config"]
    return ({f"{key}.enabled=true", f"{key}.host=127.0.0.1", f"{key}.port=9"} <= set(options)
            and {o.split("=", 1)[1] for o in options if ").host=" in o} == ZAP_EXCLUDED)


def _launched(name: str, argv: list[str], env: dict[str, str]) -> list[str]:
    """What is wrong with one recorded program's command and APPSCAN_* environment."""
    from .mcp_server import DEAD_PROXY

    wrong = {
        "environment": env != {"APPSCAN_PROXY_SERVER": DEAD_PROXY, "APPSCAN_PROXY_BYPASS": BYPASS},
        "curl follows redirects itself": name == "curl" and (
            "-L" in argv or "--max-redirs" in argv or not argv[argv.index("-w") + 1].endswith("%{redirect_url}")),
        "browser flags": name == "lighthouse" and not _browser_contained(argv),
        "proxy options": name == "zap.sh" and not _zap_contained(argv),
    }
    return [f"{name}: {what}: {argv} {env}" for what, bad in wrong.items() if bad]


def _launcher_checks(c: StdioClient, record: Path) -> list[str]:
    """What each program a scan starts receives (scan._App stands in for the image, recording each command):
    curl follows no redirect itself, Lighthouse's browser and the node scripts get the dead proxy with exactly
    the allowed hosts bypassing it, ZAP gets it through -config; a refused URL starts nothing at all."""
    fails: list[str] = []
    view = _view(c, fails, "recorded scan", {"target_url": "http://127.0.0.1:1", "active": True})
    checks = dict(view["summary"]["checks"])
    if not checks.pop("routes_signed_out", "").startswith("not_applicable") or set(checks.values()) != {"ok"}:
        fails.append(f"recorded scan: {view['summary']['checks']} (want every check ok; no route needs sign-in)")
    ran = [json.loads(line) for line in record.read_text(encoding="utf-8").splitlines()]
    names = {r["name"] for r in ran}
    if names != {"curl", "lighthouse", "ui-probe.mjs", "zap.sh"}:
        fails.append(f"programs started: {sorted(names)}")
    for r in ran:
        fails += _launched(r["name"], r["argv"], r["env"])
    record.write_text("", encoding="utf-8")
    for name, args in (("scan", {"target_url": "http://127.0.0.2:1"}), ("zap", {"url": "http://a.staging.example.test", "active": True}),
                       ("lighthouse", {"url": "http://localhost.evil.com/"}), ("ui_probe", {"url": "http://0x7f.0.0.1/"}),
                       ("probe_routes", {"base_url": "http://localhost@evil.com", "routes": ["/"]})):
        error, _texts = c.tool(name, args)
        if not error:
            fails.append(f"{name} {args}: not refused")
    if record.read_text(encoding="utf-8"):
        fails.append(f"a refused URL started a program: {record.read_text(encoding='utf-8')[:300]}")
    return fails


def _containment_checks() -> list[str]:
    """Real curl through the route check: a redirect from the app to 127.0.0.2 (another host to the allow-list)
    is never requested when contained, is listed and does not block; uncontained, it is requested."""
    from . import mcp_server, runner, scan

    if not shutil.which("curl"):
        print("skip containment: no curl here")
        return []
    hits: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        """The app and the other host, told apart by their server."""

        def do_GET(self) -> None:  # noqa: N802 -- the stdlib's name
            """/away redirects to the other host; that host records every request."""
            if self.server is other:
                hits.append(self.path)
                self.send_response(200)
            elif self.path == "/away":
                self.send_response(302)
                self.send_header("Location", away_url)
            else:
                self.send_response(200)
            self.end_headers()

        def log_message(self, *args: Any) -> None:
            """Quiet."""

    try:
        other = http.server.ThreadingHTTPServer(("127.0.0.2", 0), Handler)
    except OSError as exc:  # macOS has no 127.0.0.2 until an alias is added
        print(f"skip containment: cannot listen on 127.0.0.2 ({exc})")
        return []
    app = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    away_url = f"http://127.0.0.2:{other.server_address[1]}/stolen"
    for srv in (other, app):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    doc = {"schema_version": 1, "targets": [{"url": f"http://127.0.0.1:{app.server_address[1]}"}],
           "routes": [{"path": "/away"}], "checks": ["routes"]}
    try:
        kept = scan.run(doc, runner=mcp_server.contained(runner.local, mcp_server.LOCAL_HOSTS))
        fails = [f"contained: the other host was requested: {hits}"] if hits else []
        view = mcp_server.result_view(kept, mcp_server.LOCAL_HOSTS)
        if view["summary"].get("redirects_not_followed") != [away_url] or view["summary"]["blocking"]:
            fails.append(f"contained: {view['summary']}, findings {view['findings']}")
        scan.run(doc)
        if not hits:
            fails.append("control: uncontained, the redirect was not followed either, so the check proves nothing")
    finally:
        for srv in (other, app):
            srv.shutdown()
            srv.server_close()
    return fails


def check() -> list[str]:
    """Every MCP check; returns the failures and prints an ok line per group that passed."""
    with tempfile.TemporaryDirectory() as tmp:
        record = Path(tmp, "ran.jsonl")
        record.write_text("", encoding="utf-8")
        groups: list[tuple[str, Callable[[], list[str]]]] = [
            ("mcp/stdio", lambda: _session(run=lambda c: _scan_checks(c) + _refusal_checks(c))),
            ("mcp/allow-host", lambda: _session("--allow-host", "staging.example.test", run=_allow_host_checks)),
            ("mcp/launchers", lambda: _session("--allow-host", "staging.example.test", "--record", str(record),
                                               run=lambda c: _launcher_checks(c, record))),
            ("mcp/cancel", lambda: _session("--slow", run=_cancel_checks)),
            ("mcp/containment", _containment_checks),
        ]
        return run_checks(groups)


def _serve(argv: list[str]) -> int:
    """The server with scan's checks stubbed (scan._leaky's records). --record FILE: the real checks instead,
    with every program answered by scan._App and its command and APPSCAN_* environment added to FILE. --slow:
    ZAP's stub sleeps in a real program and the heartbeat comes every half second."""
    from . import mcp_server, runner, scan

    ap = argparse.ArgumentParser(prog="smoke_mcp --serve")
    ap.add_argument("--allow-host", action="append", default=[])
    ap.add_argument("--slow", action="store_true")
    ap.add_argument("--record", type=Path)
    args = ap.parse_args(argv)
    if args.record:
        app, record = scan._App(), args.record

        def recorded(argv: Any, *, stdin: bytes | None = None, timeout: float | None = None, env: Any = None) -> Any:
            """scan._App's answer, the command written down first."""
            name = os.path.basename(argv[1] if argv[0] == "node" else argv[0])
            line = {"name": name, "argv": list(argv), "env": {k: v for k, v in (env or {}).items() if k.startswith("APPSCAN_")}}
            with record.open("a", encoding="utf-8") as out:
                out.write(json.dumps(line) + "\n")
            return app(argv, stdin=stdin, timeout=timeout, env=env)
        runner.local = recorded  # type: ignore[assignment]
    else:
        scan.EXECUTORS.update(scan._leaky())
    if args.slow:
        def sleeping(s: scan.Scan) -> tuple[str, Any, str]:
            """Sleeps in a program until the scan is stopped (runner.local itself: no containment refuses it)."""
            ran = runner.local([sys.executable, "-c", "import time; time.sleep(120)"], timeout=300)
            return "failed", None, f"the sleeper exited {ran.returncode}"
        scan.EXECUTORS["zap"] = sleeping
        mcp_server.HEARTBEAT_SECONDS = 0.5
    return mcp_server.main(args.allow_host)


def main() -> int:
    """`--serve`: the stubbed server; otherwise every check, exit 1 on a failure."""
    if sys.argv[1:2] == ["--serve"]:
        return _serve(sys.argv[2:])
    fails = check()
    for line in fails:
        print(f"FAIL {line}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
