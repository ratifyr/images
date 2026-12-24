"""The runtime UI probe: every route at every responsive viewport in a real browser (js/ui-probe.mjs), and what
a user would see go wrong -- layout escaping the viewport, clipped text, overlapping controls -- plus whether
the page wears the brand in `design` (moved from ratifyr's e2e_nodes).

A finding on a route marked touched blocks; anywhere else it is advisory (the script decides, from the
`touched` flag it is given), and `color` never blocks. Which routes are touched, the screenshots of failing
pages and the static design checks are the caller's.

The probe refuses a signed-in route that redirects (a dead session redirects too), so landed_routes first asks
where each signed-in route lands: the same script in its land mode opens each in the browser with its saved
session, as the scan will (a client-side router redirect and a localStorage session included), and reports the
page's final URL.

The record (ratifyr's `ui_probe`, without run_id and lap): {status passed|failed|not_measured, reason,
blocking, advisory, viewports[{viewport, status, measured, blocking, advisory}], screenshots, errors,
routes_checked, over_cap, notices}. A probe that measured nothing is not_measured with the reason, never a
pass.

`python -m appscan.ui_probe`.
"""

from __future__ import annotations

import json
import os
import urllib.parse
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from ratifyr_report import redaction

from . import settings
from .probe import Ran, Runner
from .routes import is_plumbing, matches_patterns
from .zap_plan import is_local_host
from .zap_report import truncate_middle

# (width, height, mobile): ratifyr's design_static_checks.RESPONSIVE_VIEWPORTS.
VIEWPORTS = ((320, 640, True), (768, 1024, True), (1280, 800, False))
FINDINGS_MAX = 12  # the findings the probe returns, blocking first
CLOSE_SECONDS = 5  # the probe's own CLOSE_TIMEOUT_MS, paid on top of the budget at each route and viewport
EXEC_MARGIN_SECONDS = 60  # node and the browser starting and stopping around the scan


def _same_app(url: urllib.parse.SplitResult, base: urllib.parse.SplitResult) -> bool:
    """Whether `url` is on the app at `base`: the same port, and the same host or both this machine (127.0.0.1
    and localhost are one app). Pure."""
    host, home = url.hostname or "", base.hostname or ""
    return url.port == base.port and (host == home or (is_local_host(host) and is_local_host(home)))


def landed_route(route: str, page_url: str | None, base: str, public: list[str]) -> str:
    """The path a signed-in `route` of the app at `base` should be scanned as. The probe refuses a signed-in
    route that redirects, since a dead session redirects too, so `/` landing on `/dashboard` goes in as
    `/dashboard`. Stays `route` when the page left this app (the IdP) or landed on sign-in plumbing or a public
    page (`public`: a dead session's sign-in page), which the probe then reports. Pure."""
    url = urllib.parse.urlsplit(page_url or "")
    path = url.path.rstrip("/") or "/"
    if not _same_app(url, urllib.parse.urlsplit(base)) or is_plumbing(path) or matches_patterns(path, public):
        return route
    return route if path == (route.split("?")[0].rstrip("/") or "/") else path


def landed_routes(run: Runner, scan_id: str, *, base: str, routes: list[str],
                  storage_states: Mapping[str, dict[str, Any]] | None, public: list[str],
                  ignore_tls_errors: bool = False) -> dict[str, str]:
    """Where each signed-in route among the first E2E_ROUTES_MAX lands (landed_route): js/ui-probe.mjs in its land
    mode opens each with its saved session as the scan will (navigation, then network idle, bounded) and reports
    the page's final URL, masked with `scan_id`'s secrets. A route it could not open, or every route when the
    probe fails or prints no report, keeps its own path: the scan then reports a redirect itself."""
    states = storage_states or {}
    signed_in = [r for r in routes[:settings.E2E_ROUTES_MAX] if states.get(r)]
    if not signed_in:
        return {}
    payload = {"mode": "land", "baseUrl": base.rstrip("/"), "routes": [{"path": r, "storageState": states[r]} for r in signed_in],
               "perRouteTimeoutMs": settings.UI_PROBE_TIMEOUT_SECONDS * 1000, "ignoreHTTPSErrors": ignore_tls_errors}
    try:
        _ran, output = _run_probe(run, lambda text: redaction.mask_known(text, redaction.secrets_for(scan_id)), payload)
    except Exception:  # noqa: BLE001 -- a landing fault only loses the landing
        return {}
    finals = (output or {}).get("landed")
    if not isinstance(finals, dict):
        return {}
    return {r: landed_route(r, finals[r], base, public) for r in signed_in if isinstance(finals.get(r), str)}


def probe_routes(routes: list[str], sessions: Mapping[str, Any], landed: dict[str, str],
                 touched: set[str]) -> list[dict[str, Any]]:
    """The probe's `routes`: each path once, under the path it opens on, touched when any route that lands
    there is. Pure."""
    out: dict[str, dict[str, Any]] = {}
    for route in routes:
        path = landed.get(route, route)
        entry = out.setdefault(path, {"path": path, "storageState": sessions.get(route), "touched": False})
        entry["touched"] = entry["touched"] or route in touched or path in touched
    return list(out.values())


def probe_input(base: str, routes: list[dict[str, Any]], design: dict[str, Any] | None,
                ignore_tls_errors: bool = False) -> dict[str, Any]:
    """js/ui-probe.mjs' input; certificate checks stay on unless `ignore_tls_errors` (every host is this
    machine). Pure, but for its live setting."""
    return {
        "baseUrl": base.rstrip("/"),
        "routes": routes,
        "viewports": [{"width": w, "height": h, "mobile": m} for w, h, m in VIEWPORTS],
        "perRouteTimeoutMs": settings.UI_PROBE_TIMEOUT_SECONDS * 1000,
        "findingsMax": FINDINGS_MAX,
        "ignoreHTTPSErrors": ignore_tls_errors,
        "design": design,
    }


def exec_timeout(payload: dict[str, Any]) -> float:
    """The command's bound, past the probe's own worst case: it prints only at the end, so a kill here loses
    every finding. The land mode opens each route once. Pure."""
    scans = len(payload["routes"]) * max(len(payload.get("viewports") or ()), 1)
    return scans * (payload["perRouteTimeoutMs"] / 1000 + CLOSE_SECONDS) + EXEC_MARGIN_SECONDS


def probe_output(stdout: str) -> dict[str, Any] | None:
    """The probe's one line of JSON, or None when it printed none. Pure."""
    try:
        output = json.loads(stdout.strip().rsplit("\n", 1)[-1])
    except json.JSONDecodeError:
        return None
    return output if isinstance(output, dict) else None


def probe_status(output: dict[str, Any], blocking: list[dict[str, Any]]) -> tuple[str, str]:
    """(status, reason). Never a pass on nothing: a probe that scanned no route measured nothing, so it is
    not_measured, not passed. Pure."""
    if not int(output.get("routesChecked") or 0):
        errors = [str(e) for e in output.get("errors") or []]
        return "not_measured", "no route could be scanned" + (f": {errors[0]}" if errors else "")
    return ("failed" if blocking else "passed"), ""


def probe_viewports(viewports: list[dict[str, Any]], measured: dict[str, int], blocking: list[dict[str, Any]],
                    advisory: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Each viewport's verdict from the routes the probe really scanned there (`measured`, its
    viewportsChecked). None scanned is never a pass. Pure."""
    rows = []
    for v in viewports:
        name = f"{v['width']}x{v['height']}"
        blocked, scanned = sum(f.get("viewport") == name for f in blocking), int(measured.get(name) or 0)
        rows.append({"viewport": name, "status": "failed" if blocked else "passed" if scanned else "not_measured",
                     "measured": scanned, "blocking": blocked, "advisory": sum(f.get("viewport") == name for f in advisory)})
    return rows


def _run_probe(run: Runner, masked: Any, payload: dict[str, Any]) -> tuple[Ran, dict[str, Any] | None]:
    """Runs js/ui-probe.mjs with its input on stdin (saved sessions included, so nothing lands in a file) and
    returns what it left with its masked report (None when it printed none)."""
    ran = run(["node", f"{settings.JS_DIR}/ui-probe.mjs"], stdin=json.dumps(payload).encode(),
              timeout=exec_timeout(payload), env={"NODE_PATH": settings.NODE_MODULES_DIR})
    return ran, probe_output(masked(ran.stdout or ""))


def _measured(output: dict[str, Any], viewports: list[dict[str, Any]]) -> dict[str, Any]:
    """The record's status, reason and measured fields from the probe's report over `viewports`. Pure."""
    findings = [f for f in output.get("findings") or [] if isinstance(f, dict)]
    blocking = [f for f in findings if f.get("severity") == "blocking"]
    advisory = [f for f in findings if f.get("severity") != "blocking"]
    status, reason = probe_status(output, blocking)
    return {"status": status, "reason": reason, "blocking": blocking, "advisory": advisory,
            "errors": [str(e) for e in output.get("errors") or []],
            "viewports": probe_viewports(viewports, output.get("viewportsChecked") or {}, blocking, advisory),
            "routes_checked": int(output.get("routesChecked") or 0)}


def measure_ui_probe(run: Runner, scan_id: str, *, base: str, routes: list[str],
                     storage_states: Mapping[str, dict[str, Any]] | None = None, landed: dict[str, str] | None = None,
                     touched: Iterable[str] = (), design: dict[str, Any] | None = None,
                     notices: Iterable[str] = (), ignore_tls_errors: bool = False) -> dict[str, Any]:
    """Probe the app at `base` over the first E2E_ROUTES_MAX `routes` (the caller puts touched ones first; the
    rest is counted in `over_cap`) and return the record. `storage_states` maps a route to its saved session (a
    Playwright storage state; certificate errors are ignored only with `ignore_tls_errors`),
    `landed` a signed-in route to the path it opens on (landed_route), `touched` names the routes whose
    findings block, `design` turns the brand checks on, `notices` are the caller's design notes. Everything
    the probe prints is masked with the secrets registered under `scan_id`."""
    scanned = routes[:settings.E2E_ROUTES_MAX]

    def masked(text: str) -> str:
        """`text` with this scan's known secrets masked."""
        return redaction.mask_known(text, redaction.secrets_for(scan_id))

    def record(status: str, reason: str = "", **measured: Any) -> dict[str, Any]:
        """The record: status, reason, any measured fields, and the masked notices."""
        return {"status": status, "reason": reason, "blocking": [], "advisory": [], "viewports": [], "screenshots": [],
                "errors": [], "routes_checked": 0, "over_cap": len(routes) - len(scanned),
                "notices": [masked(n) for n in notices], **measured}

    if not scanned:
        return record("not_measured", "no route could be opened: none is public, and no test persona signed in")
    try:
        sessions = {route: (storage_states or {}).get(route) for route in scanned}
        payload = probe_input(base, probe_routes(scanned, sessions, landed or {}, set(touched)), design, ignore_tls_errors)
        ran, output = _run_probe(run, masked, payload)
    except Exception as exc:  # noqa: BLE001 -- a probe fault is a measurement gap, never a crash
        return record("not_measured", f"the UI probe could not run: {masked(str(exc))}")
    if output is None:
        detail = truncate_middle(masked(f"{ran.stdout or ''}{ran.stderr or ''}"), settings.E2E_BOOT_FAILURE_LOG_HEAD_CHARS,
                                 settings.E2E_BOOT_FAILURE_LOG_TAIL_CHARS)
        return record("not_measured", f"the UI probe printed no report (exit {ran.returncode}): {detail}")
    return record(**_measured(output, payload["viewports"]))


# ---- self-check ----

def _finding(check: str, severity: str = "advisory", route: str = "/about", viewport: str = "320x640") -> dict[str, Any]:
    """One probe finding as the probe script prints it."""
    return {"check": check, "route": route, "viewport": viewport, "severity": severity, "selector": "main", "rect": None,
            "message": f"{check} here.", "fix": "Fix it.",
            "cause": {"sourceURL": "http://localhost:3000/css/site.css", "line": 4, "property": "width", "value": "900px"}}


class _Probe:
    """A Runner stand-in for js/ui-probe.mjs: keeps the input it was given on stdin, then prints `stdout` or
    raises `raises`."""

    def __init__(self, stdout: str = "", raises: Exception | None = None) -> None:
        """Keeps what to print or raise."""
        self.stdout, self.raises = stdout, raises
        self.calls: list[dict[str, Any]] = []
        self.payload: dict[str, Any] = {}

    def __call__(self, argv: Sequence[str], *, stdin: bytes | None = None, timeout: float | None = None,
                 env: Mapping[str, str] | None = None) -> Ran:
        """Records the call, reads its input, and answers."""
        self.calls.append({"argv": list(argv), "timeout": timeout, "env": env})
        self.payload = json.loads(stdin or b"{}")
        if self.raises:
            raise self.raises
        return Ran(0, self.stdout, "")


def _demo_input() -> dict[str, Any]:
    """A signed-in route that redirects goes in as the page it lands on; the probe's input. Returns the
    payload."""
    from unittest import mock

    app = "http://127.0.0.1:3000"
    assert landed_route("/", "http://localhost:3000/dashboard?tab=1", app, []) == "/dashboard", "localhost is 127.0.0.1"
    assert landed_route("/", "http://localhost:3000/", app, []) == "/"
    assert landed_route("/notes/", "http://localhost:3000/notes", app, []) == "/notes/", "the same page keeps its own spelling"
    assert landed_route("/", "https://localhost:9400/t/authorize", app, []) == "/", "the IdP: the probe reports it"
    assert landed_route("/", "http://localhost:3000/signin", app, []) == "/", "plumbing"
    assert landed_route("/admin", "http://localhost:3000/login", app, ["/login"]) == "/admin", "a public page says nothing"
    assert landed_route("/", None, app, []) == "/" and landed_route("/", "", app, []) == "/"
    assert landed_route("/", "https://login.example.com/authorize", "https://app.example.com", []) == "/", "another host"
    assert landed_route("/", "https://app.example.com/home", "https://app.example.com", []) == "/home"
    merged = probe_routes(["/", "/dashboard", "/about"], {"/": {"cookies": []}, "/dashboard": {"cookies": []}, "/about": None},
                          {"/": "/dashboard", "/dashboard": "/dashboard"}, {"/"})
    assert merged == [{"path": "/dashboard", "storageState": {"cookies": []}, "touched": True},
                      {"path": "/about", "storageState": None, "touched": False}], merged
    with mock.patch.dict(os.environ, {"AIDW_UI_PROBE_TIMEOUT_SECONDS": "20"}):
        payload = probe_input("http://localhost:3100/", merged, None)
    assert payload["baseUrl"] == "http://localhost:3100" and payload["perRouteTimeoutMs"] == 20_000 and payload["findingsMax"] == 12
    assert payload["ignoreHTTPSErrors"] is False and probe_input("http://h", [], None, True)["ignoreHTTPSErrors"] is True
    assert [(v["width"], v["height"], v["mobile"]) for v in payload["viewports"]] == [(320, 640, True), (768, 1024, True), (1280, 800, False)]
    assert exec_timeout(payload) == 2 * 3 * (20 + CLOSE_SECONDS) + EXEC_MARGIN_SECONDS
    return payload


def _demo_status(payload: dict[str, Any]) -> None:
    """Status: never a pass on nothing; the report line; each viewport's row."""
    assert probe_status({"routesChecked": 0, "errors": ["/ at 320x640: HTTP 500"]}, []) == ("not_measured", "no route could be scanned: / at 320x640: HTTP 500")
    assert probe_status({}, [])[0] == "not_measured" and probe_status({"routesChecked": 2}, []) == ("passed", "")
    assert probe_status({"routesChecked": 2}, [_finding("overflow")])[0] == "failed"
    assert probe_output('warning: x\n{"findings": [], "routesChecked": 1}\n') == {"findings": [], "routesChecked": 1}
    assert probe_output("") is None and probe_output("not json") is None and probe_output("[1]") is None
    rows = probe_viewports(payload["viewports"], {"320x640": 2, "768x1024": 1}, [_finding("overflow")],
                           [_finding("color", viewport="768x1024")])
    assert [(r["viewport"], r["status"], r["measured"], r["blocking"], r["advisory"]) for r in rows] == [
        ("320x640", "failed", 2, 1, 0), ("768x1024", "passed", 1, 0, 1), ("1280x800", "not_measured", 0, 0, 0)], rows
    assert {r["status"] for r in probe_viewports(payload["viewports"], {}, [], [])} == {"not_measured"}


def _demo_measure() -> None:
    """The run: the input on stdin, the argv, the record; the cap counted;
    secrets masked; whatever measured nothing is not_measured with its reason."""
    from unittest import mock

    found = json.dumps({"findings": [_finding("overflow", "blocking", "/polls/1"), _finding("color")], "routesChecked": 2,
                        "errors": ["/x at 320x640: HTTP 500 near SECRET-1234"], "viewportsChecked": {"320x640": 2, "768x1024": 2}})
    probe = _Probe("node: warning\n" + found)
    redaction.register_secrets("s-ui", "SECRET-1234")
    try:
        with mock.patch.dict(os.environ, {"AIDW_E2E_ROUTES_MAX": "2"}):
            out = measure_ui_probe(probe, "s-ui", base="http://localhost:3100", routes=["/polls/1", "/about", "/a", "/b"],
                                   storage_states={"/polls/1": {"cookies": []}}, touched=["/polls/1"], notices=["note SECRET-1234"])
    finally:
        redaction.forget_secrets("s-ui")
    assert (out["status"], out["reason"], out["routes_checked"], out["over_cap"]) == ("failed", "", 2, 2), out
    assert [f["check"] for f in out["blocking"]] == ["overflow"] and [f["check"] for f in out["advisory"]] == ["color"]
    assert out["errors"] == ["/x at 320x640: HTTP 500 near <redacted>"] and out["notices"] == ["note <redacted>"], out
    assert [r["status"] for r in out["viewports"]] == ["failed", "passed", "not_measured"] and out["screenshots"] == []
    assert probe.payload["routes"] == [{"path": "/polls/1", "storageState": {"cookies": []}, "touched": True},
                                       {"path": "/about", "storageState": None, "touched": False}], probe.payload
    call = probe.calls[0]
    assert call["argv"] == ["node", "/opt/ratifyr/appscan/js/ui-probe.mjs"], call
    assert call["env"] == {"NODE_PATH": "/opt/ratifyr/appscan/node/lib/node_modules"}, call
    assert call["timeout"] == exec_timeout(probe.payload), call
    for answer, why in ((_Probe(json.dumps({"findings": [], "routesChecked": 0, "errors": ["/ at 320x640: HTTP 500"]})), "HTTP 500"),
                        (_Probe(json.dumps({"findings": [], "routesChecked": 0, "errors": ["probe failed: browser closed"]})), "browser closed"),
                        (_Probe("Killed"), "printed no report (exit 0): Killed"),
                        (_Probe(raises=TimeoutError("timed out")), "could not run: timed out")):
        gone = measure_ui_probe(answer, "s", base="http://localhost:3000", routes=["/"])
        assert gone["status"] == "not_measured" and why in gone["reason"], gone
        assert all(r["status"] == "not_measured" for r in gone["viewports"]), gone["viewports"]
    none_open = measure_ui_probe(_Probe(), "s", base="http://localhost:3000", routes=[])
    assert none_open["status"] == "not_measured" and "no route" in none_open["reason"], none_open
    plain = _Probe(json.dumps({"findings": [], "routesChecked": 1, "errors": []}))
    assert measure_ui_probe(plain, "s", base="http://localhost:3000", routes=["/"])["status"] == "passed"
    assert plain.payload["design"] is None, "design None: the responsive checks only"


def _demo_landed() -> None:
    """The land mode: one probe run over the signed-in routes within the cap, each with its own session; each
    final URL read by landed_route, masked; a route the probe reports landing on /dashboard merges with
    /dashboard in the scan as before; any probe fault lands nothing."""
    from unittest import mock

    admin: dict[str, Any] = {"origins": [{"origin": "http://127.0.0.1:3100", "localStorage": [{"name": "t", "value": "TOKEN-1"}]}]}
    reader: dict[str, Any] = {"cookies": []}
    states = {"/": admin, "/dashboard": admin, "/reports": reader, "/late": reader}
    stub = _Probe(json.dumps({"findings": [], "routesChecked": 0, "errors": ["/x: net::ERR_ABORTED"], "landed": {
        "/": "http://localhost:3100/dashboard?code=TOKEN-1", "/dashboard": "http://127.0.0.1:3100/dashboard",
        "/reports": "http://127.0.0.1:3100/signin"}}))
    redaction.register_secrets("s-land", "TOKEN-1")
    try:
        with mock.patch.dict(os.environ, {"AIDW_E2E_ROUTES_MAX": "4", "AIDW_UI_PROBE_TIMEOUT_SECONDS": "20"}):
            landed = landed_routes(stub, "s-land", base="http://127.0.0.1:3100/", routes=["/", "/about", "/dashboard", "/reports", "/late"],
                                   storage_states=states, public=[], ignore_tls_errors=True)
    finally:
        redaction.forget_secrets("s-land")
    assert landed == {"/": "/dashboard", "/dashboard": "/dashboard", "/reports": "/reports"}, landed
    assert stub.payload == {"mode": "land", "baseUrl": "http://127.0.0.1:3100", "perRouteTimeoutMs": 20_000, "ignoreHTTPSErrors": True,
                            "routes": [{"path": r, "storageState": states[r]} for r in ("/", "/dashboard", "/reports")]}, stub.payload
    call = stub.calls[0]
    assert call["argv"] == ["node", "/opt/ratifyr/appscan/js/ui-probe.mjs"] and call["env"] == {"NODE_PATH": "/opt/ratifyr/appscan/node/lib/node_modules"}
    assert call["timeout"] == 3 * (20 + CLOSE_SECONDS) + EXEC_MARGIN_SECONDS == exec_timeout(stub.payload), call
    scan = _Probe(json.dumps({"findings": [], "routesChecked": 1, "errors": []}))
    measure_ui_probe(scan, "s", base="http://127.0.0.1:3100", routes=["/", "/dashboard", "/about"], storage_states=states,
                     landed=landed, touched=["/"])
    assert scan.payload["routes"] == [{"path": "/dashboard", "storageState": admin, "touched": True},
                                      {"path": "/about", "storageState": None, "touched": False}], scan.payload["routes"]
    for broken in (_Probe(raises=OSError("node: not found")), _Probe("Killed"), _Probe(json.dumps({"landed": ["/"]}))):
        assert landed_routes(broken, "s", base="http://h", routes=["/"], storage_states=states, public=[]) == {}
    unused = _Probe()
    assert landed_routes(unused, "s", base="http://h", routes=["/about"], storage_states=states, public=[]) == {} and not unused.calls


def _demo() -> None:
    """Self-check: the input, the status and viewport rows, the run, the landing."""
    _demo_status(_demo_input())
    _demo_measure()
    _demo_landed()
    print("ui_probe self-check: ok")


if __name__ == "__main__":
    _demo()
