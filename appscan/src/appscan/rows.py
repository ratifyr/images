"""The running-app report rows and their evidence details (moved from ratifyr's report_scores), and the App Scan
category built from them. Pure: no I/O, no clock.

ratifyr's App Health builds its route security, accessibility, DAST and performance rows with these same
functions (DAST and performance unscored there). The App Scan category scores all four: route security from
the signed-out probe, accessibility and performance from Lighthouse's worst route, and DAST as 100 - 25 per
blocking alert (floored at 0; not measured unless the scan completed).

Row status vocabulary (ratifyr_report.scores): measured, not_applicable (its weight is redistributed),
not_measured (the whole category is not measured: breaking a measurement can never raise a score).

`python -m appscan.rows`.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from ratifyr_report.scores import MEASURED, NOT_APPLICABLE, NOT_APPLICABLE_TEXT, NOT_MEASURED, NOT_MEASURED_TEXT
from ratifyr_report.scores import Category, Row, category, clamped, row

from . import settings, zap_report

# The App Scan rows (key, label), in display order; every one scored.
APP_SCAN_ROWS = (("route_security", "Route security"), ("accessibility", "Accessibility"), ("dast", "DAST"),
                 ("performance", "Performance"))
# What one blocking DAST alert costs the DAST row.
DAST_POINTS_PER_BLOCKING = 25
# The result's check that feeds each row: a check not run (absent, skipped, not_applicable) makes it n/a.
_ROW_CHECKS = {"route_security": "routes_signed_out", "accessibility": "lighthouse", "dast": "zap", "performance": "lighthouse"}
_NOT_RUN = (None, "skipped", "not_applicable")


def route_security(auth_check: dict[str, Any] | None, *, enforced: bool, run_id: str | None = None) -> str:
    """One rule: not_applicable when sign-in is not enforced (the probe does not apply); with a `run_id`
    (ratifyr), not_measured unless the probe carries that run_id; violation on any violating route; error on
    any route that errored signed out (a 5xx, no answer or a redirect loop); protected when the probe passed
    with at least one protected route; otherwise not_measured. `run_id` None (a standalone scan): the record
    is this scan's own."""
    if not enforced:
        return NOT_APPLICABLE
    check = auth_check or {}
    if run_id is not None and (not run_id or check.get("run_id") != run_id):
        return NOT_MEASURED
    verdicts = [v.get("verdict") for v in check.get("verdicts") or [] if isinstance(v, dict)]
    if "violation" in verdicts:
        return "violation"
    if "error" in verdicts:
        return "error"
    if check.get("passed") and "protected" in verdicts:
        return "protected"
    return NOT_MEASURED


_DAST_RISKS = (("High", "High"), ("Medium", "Medium"), ("Low", "Low"), ("Informational", "Info"))


def dast_summary(zap: dict[str, Any]) -> str:
    """A complete ZAP scan's counts: its open alerts by risk, the alerts an admin filter moved, and what weakens
    the scan -- a development boot (its alerts are reported, never blocking) or no signed-in pass. Pure."""
    alerts = [a for a in zap.get("alerts") or [] if isinstance(a, dict)]
    parts = [", ".join(f"{label} {sum(1 for a in alerts if a.get('risk') == risk)}" for risk, label in _DAST_RISKS)]
    if zap.get("filtered"):
        parts.append(f"{len(zap['filtered'])} filtered")
    if zap.get("boot") != "production":
        parts.append("development boot")
    if set(zap.get("passes") or ()) == {"anonymous"}:
        parts.append("anonymous only")
    return "; ".join(parts)


def dast_row(zap: dict[str, Any] | None, applies: bool) -> Row:
    """The DAST row, display only (ratifyr's App Health: its exit criterion judges the scan; this row shows
    its counts). app_scan_category scores it."""
    if not applies:
        return row("dast", "DAST", NOT_APPLICABLE_TEXT, None, NOT_APPLICABLE, scored=False)
    status = (zap or {}).get("status")
    if status == "complete":
        return row("dast", "DAST", dast_summary(zap or {}), None, MEASURED, scored=False)
    return row("dast", "DAST", f"scan {status}" if status else NOT_MEASURED_TEXT, None, NOT_MEASURED, scored=False)


def dast_detail(zap: dict[str, Any] | None, ever_blocking: dict[str, str] | None) -> dict[str, Any] | None:
    """The DAST block's detail for every recorded scan -- a clean one too, so the report shows that ZAP ran:
    its status and the reason it is not complete, the boot, the passes that finished, what it covered
    (targets, seed_count, and from the site-tree export the URLs mapped per origin and the seeds never reached;
    None = not recorded), its open alerts and the alerts a filter moved, each as {risk, name, method, path,
    count}, and the found-but-fixed titles: an alert the fixer was sent that an earlier scan raised and the
    final, complete scan no longer reports. None when no scan was recorded. Pure; strings already masked."""
    if not zap:
        return None
    complete = zap.get("status") == "complete"
    final = set(zap_report.fixable_fingerprints(zap)) if complete else set()  # type: ignore[arg-type]
    # A rule still open anywhere is never "fixed" on another path (an alert on a hashed asset path moves).
    open_rules = {fp.split(" ", 1)[0] for fp in final}
    return {
        "status": zap.get("status") or "failed", "reason": str(zap.get("reason") or ""), "boot": zap.get("boot"),
        "passes": list(zap.get("passes") or []), "targets": list(zap.get("targets") or []),
        "seed_count": zap.get("seed_count"), "mapped": zap.get("mapped"), "unseen": zap.get("unseen"),
        "open": zap_report.alert_rows(zap.get("alerts") or []),
        "filtered": zap_report.alert_rows(zap.get("filtered") or []),
        "resolved": [title for fp, title in (ever_blocking or {}).items()
                     if fp not in final and fp.split(" ", 1)[0] not in open_rules] if complete else [],
    }


def _counts(verdicts: Iterable[Any]) -> dict[str, int]:
    """How many times each verdict occurs, keyed by its string form."""
    out: dict[str, int] = {}
    for verdict in verdicts:
        out[str(verdict)] = out.get(str(verdict), 0) + 1
    return out


def route_probe_detail(auth_check: dict[str, Any] | None, *, enforced: bool, run_id: str | None = None) -> dict[str, Any] | None:
    """The route access block's evidence: every route the signed-out probe sent, with its method, URL, status
    and verdict, the final URL cut to origin + path (an IdP authorize URL carries state, nonce and PKCE
    values), the verdict counts, and the probe's notes. None unless sign-in is enforced and (with a `run_id`)
    the probe is that run's -- route_security's own rule. Pure."""
    check = auth_check or {}
    if not enforced or (run_id is not None and (not run_id or check.get("run_id") != run_id)):
        return None
    rows = []
    for v in check.get("verdicts") or []:
        if not isinstance(v, dict):
            continue
        final = urlsplit(str(v.get("final_url") or ""))
        rows.append({"route": v.get("route"), "method": v.get("method"), "url": v.get("url"), "status": v.get("status"),
                     "verdict": v.get("verdict"), "final": urlunsplit((final.scheme, final.netloc, final.path, "", ""))})
    return {"probed": int(check.get("probed") or len(rows)), "dropped_over_cap": int(check.get("dropped_over_cap") or 0),
            "spa_shell": bool(check.get("spa_shell")), "anonymous_routes": list(check.get("anonymous_routes") or []),
            "counts": _counts(r["verdict"] for r in rows), "rows": rows}


def prod_routes_detail(prod_routes: dict[str, Any] | None) -> dict[str, Any] | None:
    """The production route check block's detail: the check's status and reason, every (tier, route) it
    requested with its source, status, final URL and verdict, the verdict counts, and how many probes were sent
    and how many fell over the cap. None when no check was recorded. Pure; the finals are already cut and
    masked."""
    if not isinstance(prod_routes, dict):
        return None
    rows = [r for r in prod_routes.get("rows") or [] if isinstance(r, dict)]
    return {"status": prod_routes.get("status") or "failed", "reason": str(prod_routes.get("reason") or ""),
            "probed": int(prod_routes.get("probed") or 0), "over_cap": int(prod_routes.get("over_cap") or 0),
            "unchecked_tiers": list(prod_routes.get("unchecked_tiers") or []),
            "counts": _counts(r.get("verdict") for r in rows), "rows": rows}


def ui_probe_detail(ui_probe: dict[str, Any] | None) -> dict[str, Any] | None:
    """The runtime UI probe block's detail: its status and reason, each viewport's verdict, the blocking and
    advisory counts, the failing screenshots, the routes it could not scan and how many fell over the cap. None
    when no probe was recorded. Pure; already masked."""
    if not isinstance(ui_probe, dict):
        return None
    return {"status": ui_probe.get("status") or "not_measured", "reason": str(ui_probe.get("reason") or ""),
            "routes_checked": int(ui_probe.get("routes_checked") or 0), "over_cap": int(ui_probe.get("over_cap") or 0),
            "blocking": len(ui_probe.get("blocking") or []), "advisory": len(ui_probe.get("advisory") or []),
            "viewports": list(ui_probe.get("viewports") or []), "screenshots": list(ui_probe.get("screenshots") or []),
            "errors": list(ui_probe.get("errors") or []), "notices": list(ui_probe.get("notices") or [])}


def route_security_row(route: str) -> Row:
    """The Route security row from route_security()'s verdict."""
    if route == "protected":
        return row("route_security", "Route security", "protected, 0 violations", 100, MEASURED)
    if route == "violation":
        return row("route_security", "Route security", "a route answered signed out", 0, MEASURED)
    if route == "error":
        return row("route_security", "Route security", "a route errored signed out", 0, MEASURED)
    if route == NOT_APPLICABLE:
        return row("route_security", "Route security", NOT_APPLICABLE_TEXT, None, NOT_APPLICABLE)
    return row("route_security", "Route security", NOT_MEASURED_TEXT, None, NOT_MEASURED)


def accessibility_row(ui_app: bool, a11y: Any) -> Row:
    """Accessibility: Lighthouse's worst route; not_applicable for an app with no UI."""
    if not ui_app:
        return row("accessibility", "Accessibility", NOT_APPLICABLE_TEXT, None, NOT_APPLICABLE)
    if isinstance(a11y, (int, float)):
        return row("accessibility", "Accessibility", f"Lighthouse {a11y:g}, worst route", clamped(a11y), MEASURED)
    return row("accessibility", "Accessibility", NOT_MEASURED_TEXT, None, NOT_MEASURED)


def performance_row(ui_app: bool, perf: Any, perf_boot: Any, *, scored: bool = False) -> Row:
    """Performance: Lighthouse's worst route. Unscored (ratifyr's App Health): context that names the boot it
    scored (none recorded = the development boot). Scored (the App Scan): the score alone, as Accessibility."""
    if not ui_app:
        return row("performance", "Performance", NOT_APPLICABLE_TEXT, None, NOT_APPLICABLE, scored=scored)
    if isinstance(perf, (int, float)):
        if scored:
            return row("performance", "Performance", f"Lighthouse {perf:g}, worst route", clamped(perf), MEASURED)
        boot = "production boot" if perf_boot == "production" else "development boot"
        return row("performance", "Performance", f"Lighthouse {perf:g}, worst route, {boot} (not scored)",
                   clamped(perf), MEASURED, scored=False)
    return row("performance", "Performance", NOT_MEASURED_TEXT, None, NOT_MEASURED, scored=scored)


def _check_ran(result: Mapping[str, Any], check: str) -> bool:
    """Whether the result's `check` ran (ok, failed or timed out), as opposed to not run at all."""
    return ((result.get("checks") or {}).get(check) or {}).get("status") not in _NOT_RUN


def _dast_scored(zap: dict[str, Any] | None, applies: bool) -> Row:
    """The DAST row scored: 100 - DAST_POINTS_PER_BLOCKING per blocking alert, floored at 0, for a complete
    scan; dast_row's not_measured or n/a otherwise."""
    shown = dast_row(zap, applies)
    if shown["status"] != MEASURED:
        return {**shown, "scored": True}
    blocking = len(zap_report.blocking(zap))  # type: ignore[arg-type]
    return {**shown, "score": max(0, 100 - DAST_POINTS_PER_BLOCKING * blocking), "scored": True}


def app_scan_weights() -> dict[str, float]:
    """The App Scan leg weights, read live from settings."""
    return {"route_security": settings.APP_SCAN_WEIGHT_ROUTE_SECURITY, "accessibility": settings.APP_SCAN_WEIGHT_ACCESSIBILITY,
            "dast": settings.APP_SCAN_WEIGHT_DAST, "performance": settings.APP_SCAN_WEIGHT_PERFORMANCE}


def app_scan_category(result: Mapping[str, Any], weights: Mapping[str, float] | None = None) -> Category:
    """The App Scan category of an appscan result: Route security (the signed-out probe), Accessibility, DAST
    and Performance, all scored, blended with `weights` (app_scan_weights() when None). A row whose check did
    not run is n/a; one whose check ran without a usable record is not measured. The evidence details ride
    along as `dast`, `route_probe`, `prod_routes` and `ui_probe` when recorded."""
    zap = result.get("zap")
    lighthouse = result.get("lighthouse") or {}
    ui_app = _check_ran(result, "lighthouse")
    probed = _check_ran(result, _ROW_CHECKS["route_security"])
    rows: list[Row] = [
        route_security_row(route_security(result.get("auth_check"), enforced=probed)),
        accessibility_row(ui_app, lighthouse.get("accessibility")),
        _dast_scored(zap, _check_ran(result, "zap")),
        performance_row(ui_app, lighthouse.get("performance"), lighthouse.get("boot"), scored=True),
    ]
    measured = sum(1 for r in rows if r["scored"] and r["status"] == MEASURED)
    out = category("app_scan", "App Scan", rows, weights if weights is not None else app_scan_weights(),
                   f"Weighted mean of {measured} rows")
    details = {"dast": dast_detail(zap, None), "route_probe": route_probe_detail(result.get("auth_check"), enforced=probed),
               "prod_routes": prod_routes_detail(result.get("prod_routes")), "ui_probe": ui_probe_detail(result.get("ui_probe"))}
    out.update({key: value for key, value in details.items() if value is not None})
    return out


# ---- self-check ----

def _alert(rule: str, name: str, risk: str, path: str) -> dict[str, Any]:
    """A canned ZAP alert of `risk` on `path`."""
    return {"rule_id": rule, "name": name, "risk": risk, "confidence": "High", "cwe": None, "solution": "",
            "instances": [{"method": "GET", "url": f"http://127.0.0.1:3000{path}", "path": path,
                           "param": "", "attack": "", "evidence": ""}]}


_SCAN = {"status": "complete", "boot": "production", "passes": ["anonymous", "signed_in"],
         "filtered": [_alert("10020", "Missing Anti-clickjacking Header", "Medium", "/api/x")],
         "alerts": [_alert("40012", "XSS", "High", "/s"), _alert("10038", "CSP Not Set", "Medium", "/a"),
                    _alert("10055", "CSP style-src", "Medium", "/b"), _alert("10036", "Version", "Informational", "/c")]}
_AUTH = {"run_id": "e3a7dd24", "passed": True, "verdicts": [
    {"verdict": "not_applicable"}, {"verdict": "protected"}, {"verdict": "inconclusive"},
    {"verdict": "protected"}, {"verdict": "protected"}]}


def _demo_dast() -> None:
    """The DAST row (display only), its summary and its detail: open and filtered alerts, highest risk first,
    and the found-but-fixed titles."""
    shown = dast_row(_SCAN, True)
    assert (shown["value"], shown["status"], shown["scored"]) == ("High 1, Medium 2, Low 0, Info 1; 1 filtered", MEASURED, False), shown
    assert dast_row({**_SCAN, "status": "failed"}, True)["value"] == "scan failed"
    assert dast_row(None, True)["status"] == NOT_MEASURED and dast_row(_SCAN, False)["status"] == NOT_APPLICABLE
    assert dast_summary({**_SCAN, "boot": "development", "passes": ["anonymous"], "filtered": []}) == (
        "High 1, Medium 2, Low 0, Info 1; development boot; anonymous only")
    det = dast_detail(_SCAN, None)
    assert det and len(det["open"]) == 4 and det["open"][0] == {"risk": "High", "name": "XSS", "method": "GET", "path": "/s", "count": 1}
    assert len(det["filtered"]) == 1 and det["filtered"][0]["name"].startswith("Missing") and det["resolved"] == [], det
    ever = {"99 GET /gone": "Old alert GET /gone", **zap_report.blocking_fingerprints(_SCAN)}  # type: ignore[arg-type]
    assert (dast_detail(_SCAN, ever) or {})["resolved"] == ["Old alert GET /gone"], ever
    clean = {**_SCAN, "alerts": [_alert("10036", "Version", "Informational", "/c")], "filtered": []}
    assert set((dast_detail(clean, ever) or {})["resolved"]) == set(ever.values()), "a clean final scan fixed them all"
    assert dast_detail(None, None) is None


def _demo_dast_coverage() -> None:
    """The DAST detail's coverage and status fields, and which found-but-fixed titles count as fixed."""
    covered = {"targets":[{"origin": "http://127.0.0.1:3000", "tier": "ui"}], "seed_count": 4,
               "mapped": {"http://127.0.0.1:3000": 9}, "unseen": ["http://127.0.0.1:3000/gone"]}
    tidy = dast_detail({**_SCAN, "alerts": [], "filtered": [], **covered}, None) or {}
    assert tidy["open"] == [] and tidy["status"] == "complete" and {k: tidy[k] for k in covered} == covered, tidy
    assert (tidy["boot"], tidy["passes"], tidy["reason"]) == ("production", ["anonymous", "signed_in"], ""), tidy
    part = dast_detail({**_SCAN, "status": "incomplete", "reason": "the signed-in pass did not finish"},
                       {"99 GET /gone": "Old alert GET /gone"}) or {}
    assert part["status"] == "incomplete" and len(part["open"]) == 4 and part["resolved"] == [] and part["mapped"] is None, part
    assert part["seed_count"] is None, "not recorded, never 0 seeds"
    gone = dast_detail({**_SCAN, "status": "failed", "reason": "ZAP wrote no report (exit 1)", "alerts": [], "filtered": []}, None) or {}
    assert gone["status"] == "failed" and gone["reason"].startswith("ZAP wrote no report"), gone
    low = _alert("10021", "X-Content-Type-Options Missing", "Low", "/l")
    with_low = {**_SCAN, "alerts": [*_SCAN["alerts"], low]}
    ever_low = zap_report.fixable_fingerprints(with_low)  # type: ignore[arg-type]
    assert (dast_detail(with_low, ever_low) or {})["resolved"] == [], "a Low still open is not fixed"
    assert (dast_detail(_SCAN, ever_low) or {})["resolved"] == ["X-Content-Type-Options Missing GET /l"]
    moved = {**_SCAN, "alerts": [*_SCAN["alerts"], _alert("10021", "X-Content-Type-Options Missing", "Low", "/_next/b.js")]}
    elsewhere = {**_SCAN, "alerts": [_alert("10021", "X-Content-Type-Options Missing", "Low", "/_next/a.js")]}
    ever_hash = zap_report.fixable_fingerprints(elsewhere)  # type: ignore[arg-type]
    assert (dast_detail(moved, ever_hash) or {})["resolved"] == [], "same rule still open elsewhere"


def _demo_details() -> None:
    """The route probe, production route and UI probe detail blocks."""
    probe = {**_AUTH, "probed": 3, "dropped_over_cap": 1, "spa_shell": False, "anonymous_routes": ["/health"], "verdicts": [
        {"route": "/notes", "url": "http://localhost:3000/notes", "method": "GET", "status": 200,
         "final_url": "https://localhost:9400/t/authorize?state=s3cr3t&nonce=n", "allowlisted": False, "verdict": "protected", "origin": "ui"},
        {"route": "POST /api/notes", "url": "http://localhost:5000/api/notes", "method": "POST", "status": 500,
         "final_url": "http://localhost:5000/api/notes", "allowlisted": False, "verdict": "error", "origin": "api"},
        {"route": "/health", "url": "http://localhost:3000/health", "method": "GET", "status": 200,
         "final_url": "http://localhost:3000/health", "allowlisted": True, "verdict": "anonymous_ok", "origin": "ui"}]}
    rp = route_probe_detail(probe, enforced=True, run_id="e3a7dd24") or {}
    assert rp["counts"] == {"protected": 1, "error": 1, "anonymous_ok": 1}, rp["counts"]
    assert (rp["probed"], rp["dropped_over_cap"], rp["spa_shell"], rp["anonymous_routes"]) == (3, 1, False, ["/health"]), rp
    assert rp["rows"][0] == {"route": "/notes", "method": "GET", "url": "http://localhost:3000/notes", "status": 200,
                             "verdict": "protected", "final": "https://localhost:9400/t/authorize"}, rp["rows"][0]
    assert "s3cr3t" not in repr(rp), "the final URL's query never reaches the report"
    assert route_probe_detail(probe, enforced=False, run_id="e3a7dd24") is None
    assert route_probe_detail({**probe, "run_id": "older000"}, enforced=True, run_id="e3a7dd24") is None, "a stale probe"
    assert route_probe_detail(None, enforced=True, run_id="e3a7dd24") is None
    assert route_probe_detail({**probe, "run_id": "older000"}, enforced=True) == rp, "standalone: the scan's own record"
    checked = {"status": "complete", "boot": "production", "probed": 2, "over_cap": 0, "passed": False, "reason": "",
               "rows": [{"origin": "http://127.0.0.1:3100", "tier": "ui", "path": "/", "source": "launch", "status": 200,
                         "final": "http://127.0.0.1:3100/", "verdict": "ok"},
                        {"origin": "http://127.0.0.1:3100", "tier": "ui", "path": "/boom", "source": "spec", "status": 500,
                         "final": "http://127.0.0.1:3100/boom", "verdict": "error"}]}
    pr = prod_routes_detail(checked) or {}
    assert (pr["status"], pr["probed"], pr["over_cap"], pr["counts"]) == ("complete", 2, 0, {"ok": 1, "error": 1}), pr
    assert pr["rows"] == checked["rows"] and prod_routes_detail(None) is None
    probed = ui_probe_detail({"status": "failed", "routes_checked": 2, "over_cap": 4, "blocking": [{"check": "overflow"}], "advisory": [{}, {}],
                              "viewports": [{"viewport": "320x640", "status": "failed"}], "screenshots": [{"path": "a.png"}], "errors": ["x"]}) or {}
    assert (probed["blocking"], probed["advisory"], probed["routes_checked"], probed["over_cap"]) == (1, 2, 2, 4) and ui_probe_detail(None) is None


def _demo_route_security() -> None:
    """The route-security mapping and its row; the accessibility and performance rows."""
    assert route_security(_AUTH, enforced=True, run_id="e3a7dd24") == "protected"
    assert route_security(_AUTH, enforced=False, run_id="e3a7dd24") == NOT_APPLICABLE
    assert route_security({**_AUTH, "run_id": "older000"}, enforced=True, run_id="e3a7dd24") == NOT_MEASURED, "a stale probe"
    assert route_security({k: v for k, v in _AUTH.items() if k != "run_id"}, enforced=True, run_id="e3a7dd24") == NOT_MEASURED
    assert route_security(_AUTH, enforced=True, run_id="") == NOT_MEASURED
    assert route_security({k: v for k, v in _AUTH.items() if k != "run_id"}, enforced=True) == "protected", "standalone"
    assert route_security({**_AUTH, "verdicts": [{"verdict": "protected"}, {"verdict": "violation"}]}, enforced=True) == "violation"
    assert route_security({**_AUTH, "verdicts": [{"verdict": "inconclusive"}]}, enforced=True) == NOT_MEASURED
    assert route_security({**_AUTH, "verdicts": [{"verdict": "protected"}, {"verdict": "error"}]}, enforced=True) == "error"
    assert route_security({**_AUTH, "verdicts": [{"verdict": "error"}, {"verdict": "violation"}]}, enforced=True) == "violation"
    assert route_security(None, enforced=True) == NOT_MEASURED
    errored = route_security_row("error")
    assert (errored["value"], errored["score"], errored["status"]) == ("a route errored signed out", 0, MEASURED), errored
    assert route_security_row("protected")["score"] == 100 and route_security_row(NOT_APPLICABLE)["status"] == NOT_APPLICABLE
    assert route_security_row(NOT_MEASURED)["status"] == NOT_MEASURED
    assert accessibility_row(True, 100)["value"] == "Lighthouse 100, worst route" and accessibility_row(False, 1)["status"] == NOT_APPLICABLE
    assert accessibility_row(True, None)["status"] == NOT_MEASURED
    perf = performance_row(True, 44, None)
    assert perf["value"] == "Lighthouse 44, worst route, development boot (not scored)" and perf["scored"] is False and perf["score"] == 44
    assert performance_row(True, 44, "production")["value"] == "Lighthouse 44, worst route, production boot (not scored)"
    scored = performance_row(True, 44, "production", scored=True)
    assert (scored["value"], scored["score"], scored["scored"]) == ("Lighthouse 44, worst route", 44, True), scored
    assert performance_row(False, 44, None)["status"] == NOT_APPLICABLE and performance_row(True, None, None, scored=True)["scored"]


def _demo_app_scan() -> None:
    """The App Scan category: four scored rows, the default weights, DAST 100 - 25 per blocking alert (floored,
    not measured unless complete), n/a for a check not run, not measured for one that ran without a record."""
    ran = {c: {"status": "ok"} for c in ("routes_signed_out", "routes", "zap", "lighthouse", "ui")}
    probe = {k: v for k, v in _AUTH.items() if k != "run_id"}
    result = {"checks": ran, "auth_check": probe, "zap": _SCAN, "lighthouse": {"accessibility": 90, "performance": 50}}
    cat = app_scan_category(result)
    assert [(r["key"], r["label"], r["scored"]) for r in cat["rows"]] == [(k, label, True) for k, label in APP_SCAN_ROWS]
    assert [r["score"] for r in cat["rows"]] == [100, 90, 25, 50], cat["rows"]  # 3 blocking alerts (High, 2 Medium)
    assert cat["score"] == 71 and cat["status"] == MEASURED and cat["basis"] == "Weighted mean of 4 rows", cat  # 35 + 22.5 + 6.25 + 7.5
    assert cat["dast"]["open"] and cat["route_probe"]["counts"]["protected"] == 3 and "prod_routes" not in cat
    many = {**_SCAN, "alerts": [_alert(str(n), "x", "High", f"/{n}") for n in range(6)]}
    assert app_scan_category({**result, "zap": many})["rows"][2]["score"] == 0, "floored at 0"
    assert app_scan_category({**result, "zap": {**_SCAN, "boot": "development"}})["rows"][2]["score"] == 100, "dev boot: never blocking"
    _demo_app_scan_gaps(ran, result)


def _demo_app_scan_gaps(ran: dict[str, Any], result: dict[str, Any]) -> None:
    """An incomplete DAST is not measured; a check not run is n/a and its weight goes to the rest; a check that
    ran without a record is not measured; no check at all is n/a."""
    cut = app_scan_category({**result, "zap": {**_SCAN, "status": "incomplete"}})
    assert cut["rows"][2]["status"] == NOT_MEASURED and cut["score"] is None and cut["status"] == NOT_MEASURED, cut
    skipped = {**ran, "zap": {"status": "skipped"}, "routes_signed_out": {"status": "not_applicable"}}
    partial = app_scan_category({**result, "checks": skipped, "zap": None})
    assert [r["status"] for r in partial["rows"]] == [NOT_APPLICABLE, MEASURED, NOT_APPLICABLE, MEASURED], partial["rows"]
    assert partial["score"] == 75, partial  # (0.25*90 + 0.15*50) / 0.40
    assert app_scan_category(result, {"route_security": 1, "accessibility": 0, "dast": 0, "performance": 0})["score"] == 100
    no_lh = app_scan_category({**result, "checks": {**ran, "lighthouse": {"status": "timed_out"}}, "lighthouse": None})
    assert no_lh["rows"][1]["status"] == NOT_MEASURED and no_lh["status"] == NOT_MEASURED
    assert app_scan_category({"checks": {}})["status"] == NOT_APPLICABLE


def _demo() -> None:
    """Self-check: DAST, the detail blocks, route security and the other rows, the App Scan category."""
    _demo_dast()
    _demo_dast_coverage()
    _demo_details()
    _demo_route_security()
    _demo_app_scan()
    print("rows self-check: ok")


if __name__ == "__main__":
    _demo()
