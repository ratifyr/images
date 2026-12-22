"""L1 smoke (design section U): every check against a real app, inside the image, offline. `<dir>/vuln` and
`<dir>/clean` are two static sites (site.json: routes to files, status and headers); each is served on loopback
by a stdlib HTTP server in this process and scanned with every check. The vulnerable twin's `/account` answers
200 signed out (routes_signed_out), it sends no security header (ZAP's passive rules), its home page text is
light grey on white (Lighthouse's color-contrast) and `/wide` holds a 900px box (the UI probe's overflow); the
clean twin fixes each. `<dir>/expectations.json` holds what a real run reported, per twin: the exit code, and per
check its status, finding count, gating count, rule ids and gating rule ids, all exact -- except ZAP's counts
(VARYING): its passive alerts for one rule land on a different subset of the same pages from run to run (the
Server-header and CSP rules: 2 to 5 of 5 pages over six runs, 2026-12-21), so ZAP's rule ids stay exact and its
counts only have a floor of one finding per rule. A twin's gating total is exact when no ZAP finding counts in it.
A change fails until a human re-records the file (`appscan smoke --record`) and commits it with a reason. The
SARIF, Markdown and HTML writers render each result once, so a broken writer fails the smoke too.

Then redirect containment (`appscan mcp`'s, no expectations file: an invariant). An app whose `/away` answers 302
to a recorder on 127.0.0.2, and whose page loads a stylesheet, script, image, frame and fetch from it, is scanned
one check at a time through mcp_server.contained (curl hop by hop, Chromium's and ZAP's upstream proxy), plus
Lighthouse once with a saved session (js/lighthouse.mjs). Each must reach the app and send the recorder nothing.
An uncontained route check must reach the recorder, or the case proves nothing."""
from __future__ import annotations

import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

TWINS = ("vuln", "clean")
AWAY_HOST = "127.0.0.2"  # loopback, but not a host `appscan mcp` may scan (mcp_server.LOCAL_HOSTS)
VARYING = frozenset({"zap"})  # checks whose finding counts move between identical runs (module docstring)
NOT_FOUND = b"<!doctype html>\n<html lang=\"en\"><head><title>Not found</title></head><body><p>Not found</p></body></html>\n"


class _Server(ThreadingHTTPServer):
    """A smoke server: no traceback when a client drops its connection (ZAP and a blocked Chromium do)."""

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Every other error still prints."""
        if not isinstance(sys.exc_info()[1], ConnectionError):
            super().handle_error(request, client_address)


def _handler(site: Path) -> type[BaseHTTPRequestHandler]:
    """A request handler serving one twin: GET and HEAD of the routes site.json maps to files (with its status
    and headers), 404 for every other path, 405 for every other method."""
    conf = json.loads((site / "site.json").read_text(encoding="utf-8"))

    class Handler(BaseHTTPRequestHandler):
        """One twin's site."""

        def version_string(self) -> str:
            """The Server header: site.json's `server`, else http.server's own (which names its version)."""
            return str(conf.get("server") or super().version_string())

        def _send(self, status: int, data: bytes, kind: str, body: bool, extra: dict[str, str] | None = None) -> None:
            """The response: status, the twin's headers, then the body unless HEAD."""
            self.send_response(status)
            for name, value in {"Content-Type": f"{kind}; charset=utf-8", "Content-Length": str(len(data)),
                                **conf["headers"], **(extra or {})}.items():
                self.send_header(name, value)
            self.end_headers()
            if body:
                self.wfile.write(data)

        def _page(self, body: bool) -> None:
            """GET or HEAD: the mapped file with its status, or 404."""
            name = conf["routes"].get(self.path.split("?", 1)[0].split("#", 1)[0])
            if not name:
                self._send(404, NOT_FOUND, "text/html", body)
                return
            kind = "text/css" if name.endswith(".css") else "text/html"
            self._send(conf["status"].get(self.path.split("?", 1)[0], 200), (site / name).read_bytes(), kind, body)

        def do_GET(self) -> None:
            """GET."""
            self._page(True)

        def do_HEAD(self) -> None:
            """HEAD."""
            self._page(False)

        def do_POST(self) -> None:
            """Every other method: 405."""
            self._send(405, NOT_FOUND, "text/html", True, {"Allow": "GET, HEAD"})

        do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_POST

        def log_message(self, *args: Any) -> None:
            """Quiet: ZAP's requests would bury the smoke's output."""

    return Handler


def _contain_handler(hits: list[str], away: str) -> type[BaseHTTPRequestHandler]:
    """The containment case's servers: each request's path goes into `hits`. With `away` (the app), /away and
    anything under it answer 302 to `away`, and every other path a page that loads five things from `away`;
    without (the recorder), every path answers a small page."""
    page = (f'<!doctype html><html lang="en"><head><title>contain</title><link rel="stylesheet" href="{away}/css">'
            f'<script src="{away}/js"></script></head><body><main><h1>contain</h1><a href="/away">away</a>'
            f'<img alt="away" src="{away}/img"><iframe title="away" src="{away}/frame"></iframe>'
            f'<script>fetch("{away}/fetch").catch(() => 0)</script></main></body></html>').encode()

    class Handler(BaseHTTPRequestHandler):
        """One of the two servers."""

        def _any(self) -> None:
            """Every method: record the path, then redirect or answer."""
            hits.append(self.path)
            redirect = bool(away) and self.path.startswith("/away")
            body = b"" if redirect else page if away else b"<!doctype html><title>recorder</title>"
            self.send_response(302 if redirect else 200)
            self.send_header("Location" if redirect else "Content-Type", f"{away}/landed" if redirect else "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _any

        def log_message(self, *args: Any) -> None:
            """Quiet."""

    return Handler


def _containment() -> list[str]:
    """The redirect containment case (module docstring): its failures, an ok line per contained check."""
    from . import mcp_server, runner, scan

    app_hits: list[str] = []
    away_hits: list[str] = []
    recorder = _Server((AWAY_HOST, 0), _contain_handler(away_hits, ""))
    app = _Server(("127.0.0.1", 0), _contain_handler(app_hits, f"http://{AWAY_HOST}:{recorder.server_address[1]}"))
    for server in (recorder, app):
        threading.Thread(target=server.serve_forever, name="smoke-contain", daemon=True).start()
    doc = {**_doc(f"http://127.0.0.1:{app.server_address[1]}"), "identity": {},
           "routes": [{"path": "/", "access": "anonymous"}, {"path": "/away", "access": "signed_in"}]}
    saved = {"credentials": [{"tier": "ui", "storage_state": {"cookies": [], "origins": []}}]}
    cases: list[tuple[str, dict[str, Any]]] = [(c, {"checks": [c]}) for c in scan.CHECKS] + [("lighthouse (saved session)", {"checks": ["lighthouse"], **saved})]
    contained = mcp_server.contained(runner.local, mcp_server.LOCAL_HOSTS)
    fails = []
    try:
        for name, extra in cases:
            app_hits.clear()
            away_hits.clear()
            result = scan.run({**doc, **extra}, runner=contained, allow_remote=True,
                              executors={**scan.EXECUTORS, "zap": mcp_server._zap(True)})
            line = (f"contained/{name}: {result['checks'][extra['checks'][0]]['status']}, {len(app_hits)} requests to the "
                    f"app, {len(away_hits)} to {AWAY_HOST}")
            if away_hits or not app_hits:
                fails.append(f"{line} {away_hits[:5]}")
            else:
                print(f"ok   {line}")
        away_hits.clear()
        scan.run({**doc, "checks": ["routes"]})
        if away_hits:
            print(f"ok   open/routes: curl -L reached {AWAY_HOST} ({len(away_hits)} requests), so the case can fail")
        else:
            fails.append(f"open/routes: curl -L never reached {AWAY_HOST}: the containment case proves nothing")
    finally:
        for server in (app, recorder):
            server.shutdown()
            server.server_close()
    return fails


def _doc(base: str) -> dict[str, Any]:
    """The input document for one twin served at `base`: two public pages and one that needs sign-in. The IdP
    origin makes the browser checks score the public pages only (lighthouse_routes); ZAP's phases are cut to a
    minute each."""
    return {"schema_version": 1, "targets": [{"name": "smoke", "url": base, "tier": "ui"}],
            "routes": [{"path": "/", "access": "anonymous"}, {"path": "/wide", "access": "anonymous"},
                       {"path": "/account", "access": "signed_in"}],
            "identity": {"idp_origin": "http://127.0.0.1:9"},
            "settings": {"zap": {"minutes": {"spider": 1, "passive_wait": 1, "active": 1}, "budget_seconds": 600}}}


def _observe(result: dict[str, Any]) -> dict[str, Any]:
    """Per twin: the exit code and gating count; per check: status, finding count, gating count, rule ids and
    gating rule ids."""
    from .scan import exit_code

    findings = result["findings"]
    checks = {}
    for check, entry in result["checks"].items():
        mine = [f for f in findings if f["tool"] == check]
        checks[check] = {"status": entry["status"], "count": len(mine), "gating": sum(f["gating"] for f in mine),
                         "rule_ids": sorted({f["rule_id"] for f in mine}),
                         "gating_rule_ids": sorted({f["rule_id"] for f in mine if f["gating"]})}
    return {"exit": exit_code(result), "gating": result["summary"]["gating"], "checks": checks}


def _run(site: Path) -> dict[str, Any]:
    """Serve one twin on a free loopback port, scan it with every check, render every writer once."""
    from . import report, scan

    server = _Server(("127.0.0.1", 0), _handler(site))
    threading.Thread(target=server.serve_forever, name=f"smoke-{site.name}", daemon=True).start()
    try:
        result = scan.run(_doc(f"http://127.0.0.1:{server.server_address[1]}"))
    finally:
        server.shutdown()
        server.server_close()
    assert report.sarif(result).get("runs") is not None, "SARIF writer produced no runs"
    assert report.markdown(result).startswith("# "), "Markdown writer broke"
    assert "<!doctype html>" in report.report_html(result, project=f"smoke-{site.name}"), "HTML writer broke"
    for check, entry in result["checks"].items():
        if entry["reason"]:
            print(f"note {site.name}/{check}: {entry['status']}: {entry['reason'][:300]}")
    return _observe(result)


def _record(observed: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Expectations from an observed run: exact, but for a VARYING check's counts, which become floors of one
    finding per rule id (and per gating rule id)."""
    out: dict[str, Any] = {"recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    for twin, obs in observed.items():
        checks = {}
        for name, c in obs["checks"].items():
            if name in VARYING and c["count"]:
                c = {"status": c["status"], "count_min": len(c["rule_ids"]), "gating_min": len(c["gating_rule_ids"]),
                     "rule_ids": c["rule_ids"], "gating_rule_ids": c["gating_rule_ids"]}
            checks[name] = c
        exact = not any(n in VARYING and c["count"] for n, c in obs["checks"].items())
        out[twin] = {"exit": obs["exit"], **({"gating": obs["gating"]} if exact else {}), "checks": checks}
    return out


def _differences(got: dict[str, Any], want: dict[str, Any]) -> list[str]:
    """Each expected key the observation misses: `<key>_min` a floor on `<key>`, any other key exact."""
    return [f"{k[:-4]} {got.get(k[:-4])} (want >= {v})" if k.endswith("_min") else f"{k} {got.get(k)} (want {v})"
            for k, v in want.items() if (got.get(k[:-4], 0) < v if k.endswith("_min") else got.get(k) != v)]


def _check(twin: str, got: dict[str, Any], want: dict[str, Any]) -> list[str]:
    """Every difference between one twin's run and its expectations; an ok line per check that matches."""
    fails = [f"{twin}: {d}" for d in _differences(got, {k: v for k, v in want.items() if k != "checks"})]
    for check in sorted(set(got["checks"]) | set(want["checks"])):
        g, w = got["checks"].get(check), want["checks"].get(check)
        if g is None or w is None:
            fails.append(f"{twin}/{check}: {'did not run' if g is None else 'has no expectation'}")
        elif diff := _differences(g, w):
            fails.append(f"{twin}/{check}: " + "; ".join(diff))
        else:
            print(f"ok   {twin}/{check}: {g['status']}, {g['count']} findings, {g['gating']} gating")
    return fails


def main(directory: str, record: bool = False) -> int:
    """`appscan smoke`: scan both twins and check them against expectations.json (or print new expectations
    with `record`); exit 0 only when every expectation holds."""
    d = Path(directory)
    observed = {twin: _run(d / twin) for twin in TWINS}
    if record:
        sys.stdout.write(json.dumps(_record(observed), indent=1) + "\n")
        return 0
    exp_path = d / "expectations.json"
    if not exp_path.is_file():
        print(f"no expectations at {exp_path} (run `appscan smoke --record` to write them)")
        return 1
    exp = json.loads(exp_path.read_text(encoding="utf-8"))
    fails = [msg for twin in TWINS for msg in (_check(twin, observed[twin], exp[twin]) if twin in exp
                                               else [f"{twin}: no expectations recorded"])]
    fails += _containment()
    for msg in fails:
        print(f"FAIL {msg}")
    print("smoke OK" if not fails else f"smoke FAILED ({len(fails)})")
    return 0 if not fails else 1


def _demo() -> None:
    """Self-check of record and check (no scan): exact counts hold exactly, ZAP's only as floors."""
    def obs(zap_count: int, zap_gating: int, ui: int) -> dict[str, Any]:
        """An observed run: ZAP's count and gating, and `ui` blocking UI findings."""
        zap = {"status": "ok", "count": zap_count, "gating": zap_gating, "rule_ids": ["10020", "10036"],
               "gating_rule_ids": ["10020"]}
        return {"exit": 1, "gating": zap_gating + ui, "checks": {
            "zap": zap, "ui": {"status": "ok", "count": ui, "gating": ui, "rule_ids": ["ui/overflow"], "gating_rule_ids": ["ui/overflow"]}}}

    want = _record({"vuln": obs(9, 4, 2)})["vuln"]
    assert "gating" not in want and want["checks"]["zap"]["count_min"] == 2 and want["checks"]["ui"]["count"] == 2, want
    assert _check("vuln", obs(5, 3, 2), want) == [], "ZAP's counts are floors"
    assert _check("vuln", obs(1, 0, 2), want) == ["vuln/zap: count 1 (want >= 2); gating 0 (want >= 1)"]
    assert _check("vuln", obs(9, 4, 3), want) == ["vuln/ui: count 3 (want 2); gating 3 (want 2)"]
    clean = {"exit": 0, "gating": 0, "checks": {"zap": {"status": "ok", "count": 0, "gating": 0, "rule_ids": [], "gating_rule_ids": []}}}
    want = _record({"clean": clean})["clean"]
    assert want["gating"] == 0 and want["checks"]["zap"]["count"] == 0, "no ZAP finding: exact"
    assert _check("clean", {**clean, "exit": 1}, want) == ["clean: exit 1 (want 0)"]
    print("smoke self-check: ok")


if __name__ == "__main__":
    _demo()
