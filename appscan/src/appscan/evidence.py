"""The running-app evidence blocks as displayed (moved from ratifyr's metrics_report): the signed-out route
probe, the production route check, the runtime UI probe and the DAST scan, each with a one-line summary shown
collapsed and rendered even when everything passed -- the reader sees every route the probe sent, every route
the production boot answered, each viewport the UI probe opened, and that ZAP ran and what it reached.

Input: a category carrying rows.route_probe_detail, prod_routes_detail, ui_probe_detail and dast_detail under
`route_probe`, `prod_routes`, `ui_probe` and `dast`. Output: blocks for ratifyr_report's category.html.j2
(route_probe, prod_routes, ui_probe) and this package's templates/dast.html.j2 (dast). Every string cleaned and
clipped (ratifyr_report.page), each table capped with "+N more". Nothing is decided here.

`python -m appscan.evidence`.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ratifyr_report.page import CONTEXT_MAX, EVIDENCE_CELL_CHARS, EVIDENCE_NOTE_CHARS, LABEL_CHARS
from ratifyr_report.page import capped, count, display_code, display_text, evidence
from ratifyr_report.report_text import clean_text

# The DAST detail's caps: the open and filtered alert lists and the found-but-fixed titles.
DAST_ALERTS_MAX = 20  # per open/filtered list; the rest are "+N more"
DAST_RESOLVED_MAX = 10
DAST_NAME_CHARS = 60
DAST_LOCATION_CHARS = 80  # method + decoded path
DAST_RESOLVED_CHARS = 100
SECURITY_SUMMARY_CHARS = 320  # a block's summary
DAST_UNSEEN_MAX = 20

# Display copy for the evidence blocks' verdicts and route sources.
PROBE_VERDICTS = {
    "protected": "protected (sign-in required)", "anonymous_ok": "public, as allowed",
    "violation": "VIOLATION: answered signed out", "error": "ERROR: failed before auth",
    "inconclusive": "inconclusive (404/405: no proof either way)", "not_applicable": "n/a (SPA shell page)",
}
ROUTE_VERDICTS = {"ok": "ok", "not_found": "not found on this tier (not blocking)", "error": "BROKEN",
                  "missing": "MISSING on every tier", "absent": "not found on any tier (not blocking)"}
UI_PROBE_VERDICTS = {"passed": "pass", "failed": "FAIL", "not_measured": "not measured (no route scanned)"}
ROUTE_SOURCES = {"launch": "launch report", "api": "launch API route", "rule": "plan access rule",
                 "rule_write": "plan access rule (non-GET)", "param": "sample id", "spec": "test suite"}


def dast_detail_view(dast: dict[str, Any] | None) -> dict[str, Any] | None:
    """The DAST detail (rows.dast_detail) as displayed: every string cleaned and clipped, each list capped with
    a "+N more" tail. The alert text is already masked upstream; this is hygiene and size only. None when there
    is no detail."""
    if not dast:
        return None

    def alerts(items: list[Any] | None) -> dict[str, Any]:
        """The alerts as displayed: risk, name and method-plus-path, each clipped, the count, capped."""
        items = items or []
        shown = [
            {
                "risk": display_text(r.get("risk"), LABEL_CHARS),
                "name": display_text(r.get("name"), DAST_NAME_CHARS),
                "location": display_code(f"{r.get('method', '')} {r.get('path', '')}".strip(), DAST_LOCATION_CHARS),
                "count": count(r.get("count")) or 1,
            }
            for r in items[:DAST_ALERTS_MAX]
        ]
        return {"items": shown, "more": max(len(items) - DAST_ALERTS_MAX, 0)}

    resolved = dast.get("resolved") or []
    return {
        "open": alerts(dast.get("open")),
        "filtered": alerts(dast.get("filtered")),
        "resolved": {
            "items": [display_text(t, DAST_RESOLVED_CHARS) for t in resolved[:DAST_RESOLVED_MAX]],
            "more": max(len(resolved) - DAST_RESOLVED_MAX, 0),
        },
    }


def _note(text: str) -> str:
    """An evidence note cleaned and clipped to its budget."""
    return display_text(text, EVIDENCE_NOTE_CHARS)


def _cell(value: object) -> str:
    """An evidence table cell as code, middle-clipped to its budget."""
    return display_code(value, EVIDENCE_CELL_CHARS)


def _status(value: object) -> str:
    """An HTTP status as displayed: no answer for 0, ? when unknown."""
    n = count(value)
    return "no answer" if n == 0 else (str(n) if n is not None else "?")


def route_probe_evidence(category: Mapping[str, Any], summary_text: str) -> dict[str, Any]:
    """The signed-out route access probe block."""
    probe = category.get("route_probe") or {}
    notes: list[str] = []
    if probe:
        over = count(probe.get("dropped_over_cap")) or 0
        notes.append(_note(f"{count(probe.get('probed')) or 0} request(s) sent signed out"
                           + (f"; {over} more over the probe cap (AIDW_AUTH_GATE_MAX_PROBES), not sent" if over else "")))
        if probe.get("spa_shell"):
            notes.append(_note("SPA shell: the UI answers 200 for every path, so its API routes carry the verdict"))
        if probe.get("anonymous_routes"):
            notes.append(_note("Public by design (anonymous allowlist): " + ", ".join(map(str, probe["anonymous_routes"]))))
        notes.append(_note("Sign-in plumbing paths are not probed"))
    return evidence(
        "Route access probe (signed out, development boot)", summary_text, notes,
        ["Route", "Method", "URL", "Status", "Result", "Ended at"], [0, 2, 5],
        [[_cell(r.get("route")), display_text(r.get("method"), LABEL_CHARS), _cell(r.get("url")), _status(r.get("status")),
          PROBE_VERDICTS.get(str(r.get("verdict")), display_text(r.get("verdict"), LABEL_CHARS)), _cell(r.get("final"))]
         for r in probe.get("rows") or []],
    )


def _requested(rows: Any) -> str:
    """How the route check's rows were requested: signed in as the widest persona, signed out (no credential), or
    signed in except on the tiers named. probe.signed_out's rule (a row without the key, from before appscan
    1.2.2, was signed in), kept local: this module renders stored records and imports nothing of the scanners."""
    rows = [r for r in rows or [] if isinstance(r, dict)]
    outs = sorted({str(r.get("tier")) for r in rows if r.get("signed_in") is False})
    if not outs:
        return "Requested signed in as the widest test persona"
    if all(r.get("signed_in") is False for r in rows):
        return "Requested signed out: the scan was given no credential"
    return f"Requested signed in as the widest test persona, except on the {', '.join(outs)} tier(s): no credential, so signed out"


def _prod_routes_summary(check: dict[str, Any] | None, tiers: int) -> tuple[str, list[str]]:
    """The production route check block's summary and notes: not run (and why), or what its requests on
    `tiers` tier(s) found."""
    notes: list[str] = []
    if not check:
        return "not run in this lap", notes
    if check.get("status") != "complete":
        return f"not run: {check.get('reason') or 'no reason recorded'}", notes
    counts = check.get("counts") or {}
    broken = (count(counts.get("error")) or 0) + (count(counts.get("missing")) or 0)
    elsewhere = (count(counts.get("not_found")) or 0) + (count(counts.get("absent")) or 0)
    summary = (f"{count(check.get('probed')) or 0} request(s) on {tiers} tier(s): "
               f"{count(counts.get('ok')) or 0} ok, {broken} broken"
               + (f", {elsewhere} not found (not blocking)" if elsewhere else ""))
    notes.append(_note(f"{_requested(check.get('rows'))}. A 5xx, no answer, a redirect loop, or a "
                       "plan access-rule route answering 404 on every tier blocks the run"))
    if check.get("unchecked_tiers"):
        notes.append(_note("Not checked (no production build, booted for development): " + ", ".join(map(str, check["unchecked_tiers"]))))
    if count(check.get("over_cap")):
        notes.append(_note(f"{check['over_cap']} more over the cap (AIDW_PROD_ROUTE_CHECK_MAX_PROBES), not sent"))
    return summary, notes


def prod_routes_evidence(category: Mapping[str, Any]) -> dict[str, Any]:
    """The production route check block; its summary is its own counts."""
    check = category.get("prod_routes")
    rows = [r for r in (check or {}).get("rows") or [] if isinstance(r, dict)]
    order = {origin: i for i, origin in enumerate(dict.fromkeys(str(r.get("origin")) for r in rows))}
    rows.sort(key=lambda r: order[str(r.get("origin"))])  # grouped by tier, route order kept
    summary, notes = _prod_routes_summary(check, len(order))
    return evidence(
        "Production route check (production boot)", display_text(summary, SECURITY_SUMMARY_CHARS), notes,
        ["Tier", "Origin", "Route", "Known from", "Status", "Result"], [1, 2],
        [[display_text(r.get("tier"), LABEL_CHARS), _cell(r.get("origin")), _cell(r.get("path")),
          ROUTE_SOURCES.get(str(r.get("source")), display_text(r.get("source"), LABEL_CHARS)), _status(r.get("status")),
          ROUTE_VERDICTS.get(str(r.get("verdict")), display_text(r.get("verdict"), LABEL_CHARS))] for r in rows],
    )


def _ui_probe_notes(ui_run: dict[str, Any]) -> list[str]:
    """The runtime UI probe block's notes: what it scanned, what it skipped over the cap, its screenshots, its
    notices and the routes it could not scan."""
    notes = [_note(f"{count(ui_run.get('routes_checked')) or 0} route(s) scanned: {count(ui_run.get('blocking')) or 0} "
                   f"blocking, {count(ui_run.get('advisory')) or 0} advisory finding(s)")]
    if count(ui_run.get("over_cap")):
        notes.append(_note(f"{ui_run['over_cap']} more over the cap (AIDW_E2E_ROUTES_MAX), not scanned; routes this run touched go first"))
    # The name alone: a whole repo path can look secret-shaped to the redaction.
    notes += [_note(f"Screenshot of {s.get('route')} at {s.get('viewport')}: {str(s.get('path')).rsplit('/', 1)[-1]}")
              for s in ui_run.get("screenshots") or []]
    # A brand asset that never arrived, or a linted-out DESIGN.md: its checks did not run.
    notes += [_note(str(n)) for n in ui_run.get("notices") or []]
    missed = ui_run.get("errors") or []
    notes += [_note(f"Not scanned: {e}") for e in missed[:CONTEXT_MAX]]
    if len(missed) > CONTEXT_MAX:
        notes.append(_note(f"+{len(missed) - CONTEXT_MAX} more not scanned (every one is in report.json)"))
    return notes


def ui_probe_evidence(category: Mapping[str, Any], summary_text: str) -> dict[str, Any]:
    """The runtime UI probe block."""
    ui_run = category.get("ui_probe") or {}
    return evidence(
        "Runtime UI probe (responsive and brand, production boot)", summary_text, _ui_probe_notes(ui_run) if ui_run else [],
        ["Viewport", "Result", "Routes scanned", "Blocking", "Advisory"], [0],
        [[_cell(v.get("viewport")), UI_PROBE_VERDICTS.get(str(v.get("status")), display_text(v.get("status"), LABEL_CHARS)),
          str(count(v.get("measured")) or 0), str(count(v.get("blocking")) or 0), str(count(v.get("advisory")) or 0)]
         for v in ui_run.get("viewports") or []],
    )


def _dast_notes(zap: dict[str, Any]) -> tuple[list[str], dict[str, Any]]:
    """The DAST block's notes (status, passes, per-target coverage, seeded routes reached) and the seeded
    routes ZAP never reached, capped."""
    unseen: dict[str, Any] = {"items": [], "more": 0}
    reason = clean_text(zap.get("reason"))
    notes = [_note(f"Status: {zap.get('status') or 'failed'}" + (f" ({reason})" if reason else "")),
             _note("Passes finished: " + (", ".join(map(str, zap.get("passes") or [])) or "none"))]
    mapped = zap.get("mapped")
    for target in (zap.get("targets") or [])[:CONTEXT_MAX]:
        origin = str(target.get("origin"))
        where = f"{origin} ({target.get('tier')})"
        notes.append(_note(f"{where}: {(mapped or {}).get(origin, 0)} URL(s) mapped" if mapped is not None
                           else f"{where}: mapped URLs not recorded (the site-tree export is missing)"))
    seeds, missing = count(zap.get("seed_count")), zap.get("unseen")
    if seeds is None:
        notes.append(_note("Seeded routes and mapped URLs: not recorded (this scan predates coverage recording)"))
    elif missing is None:
        notes.append(_note(f"Seeded routes: {seeds} (whether ZAP reached each is not recorded)"))
    else:
        notes.append(_note(f"{seeds - len(missing)} of {seeds} seeded routes are in ZAP's site tree"))
        unseen = capped(missing, DAST_UNSEEN_MAX, EVIDENCE_CELL_CHARS, code=True)
    return notes, unseen


def dast_evidence(category: Mapping[str, Any], summary_text: str) -> dict[str, Any]:
    """The DAST block, for templates/dast.html.j2."""
    zap = category.get("dast")
    empty = {"items": [], "more": 0}
    shown = dast_detail_view(zap) or {"open": empty, "filtered": empty, "resolved": empty}
    notes: list[str] = []
    unseen: dict[str, Any] = empty
    clean = False
    if zap and "status" in zap:  # a detail stored before these fields has none
        notes, unseen = _dast_notes(zap)
        clean = zap.get("status") == "complete" and not zap.get("open")
    return {**shown, "title": "DAST scan (ZAP, production boot)", "summary": summary_text, "notes": notes,
            "unseen": unseen, "clean": clean}


def security_blocks(category: Mapping[str, Any], summaries: Mapping[str, str | None]) -> dict[str, Any]:
    """The four evidence blocks of a category, to merge into its view (page.category_view). `summaries` gives
    the route_probe, ui_probe and dast blocks' one-line summaries (ratifyr: its exit criteria's details); one
    missing or blank reads "not measured". The production route check summarises its own counts."""
    def summary(key: str) -> str:
        """A block's summary, cleaned and clipped, or not measured."""
        text = summaries.get(key)
        return display_text(text if text is not None and clean_text(text) else "not measured", SECURITY_SUMMARY_CHARS)

    return {
        "route_probe": route_probe_evidence(category, summary("route_probe")),
        "prod_routes": prod_routes_evidence(category),
        "ui_probe": ui_probe_evidence(category, summary("ui_probe")),
        "dast": dast_evidence(category, summary("dast")),
    }


# ---- self-check ----

def _render(category: dict[str, Any], summaries: Mapping[str, str | None], *, blocks: bool = True) -> str:
    """A category rendered as ratifyr's report renders it: category.html.j2, then dast.html.j2, with the
    evidence blocks merged into its view (or, with `blocks` False, a bare DAST detail view: an older model)."""
    from jinja2 import PackageLoader
    from ratifyr_report import page

    view = page.category_view(category["key"], category, {"items": [], "more": 0})
    if blocks:
        view.update(security_blocks(category, summaries))
    else:
        view["dast"] = dast_detail_view(category.get("dast"))
    env = page.environment(PackageLoader("appscan", "templates"))
    return env.from_string('{% include "category.html.j2" %}\n{% include "dast.html.j2" %}').render(c=view, key=category["key"])


def _demo_category(**details: Any) -> dict[str, Any]:
    """A category with the canned rows and the given detail keys."""
    from ratifyr_report.scores import MEASURED, category, row

    return {**category("app_health", "App Health", [row("route_security", "Route security", "x", 0, MEASURED)], {}, ""),
            **{k: v for k, v in details.items() if v is not None}}


def _demo_fixtures() -> dict[str, Any]:
    """The canned details: a probe, a production check, a clean scan, a UI probe."""
    from . import rows

    probe = rows.route_probe_detail({
        "run_id": "r1", "probed": 2, "dropped_over_cap": 0, "spa_shell": False, "anonymous_routes": ["/health"],
        "verdicts": [
            {"route": "/notes", "url": "http://localhost:3000/notes", "method": "GET", "status": 200,
             "final_url": "https://localhost:9400/t/authorize?state=s3cr3t", "allowlisted": False, "verdict": "protected"},
            {"route": "POST /api/notes", "url": "http://localhost:5000/api/notes", "method": "POST", "status": 500,
             "final_url": "http://localhost:5000/api/notes", "allowlisted": False, "verdict": "error"}]}, enforced=True, run_id="r1")
    checked = {"status": "complete", "probed": 2, "over_cap": 0, "reason": "", "rows": [
        {"origin": "http://127.0.0.1:3100", "tier": "ui", "path": "/", "source": "launch", "status": 200,
         "final": "http://127.0.0.1:3100/", "verdict": "ok"},
        {"origin": "http://127.0.0.1:3100", "tier": "ui", "path": "/n/abc", "source": "spec", "status": 500,
         "final": "http://127.0.0.1:3100/n/abc", "verdict": "error"}]}
    clean_scan = {"status": "complete", "boot": "production", "passes": ["anonymous", "signed-in"], "alerts": [],
                  "filtered": [], "targets": [{"origin": "http://127.0.0.1:3000", "tier": "ui"}], "seed_count": 5,
                  "mapped": {"http://127.0.0.1:3000": 9}, "unseen": ["http://127.0.0.1:3000/gone"]}
    ui_run = rows.ui_probe_detail({
        "status": "failed", "routes_checked": 3, "over_cap": 4, "blocking": [{}, {}], "advisory": [{}],
        "viewports": [{"viewport": "320x640", "status": "failed", "measured": 3, "blocking": 2, "advisory": 0},
                      {"viewport": "768x1024", "status": "passed", "measured": 2, "blocking": 0, "advisory": 1},
                      {"viewport": "1280x800", "status": "not_measured", "measured": 0, "blocking": 0, "advisory": 0}],
        "screenshots": [{"route": "/dashboard", "viewport": "320x640", "path": ".ai-dev-workflow/history/r1-screens/ui-probe-dashboard-320x640.png"}],
        "errors": [f"/r{i} at 320x640: HTTP 500" for i in range(CONTEXT_MAX + 2)],
        "notices": ["Brand asset 'logo' (https://x.example/l.png) was not used: fetch failed"]})
    return {"probe": probe, "checked": checked, "clean_scan": clean_scan, "ui_run": ui_run}


_SUMMARIES = {"route_probe": "access control errors found: 1 route(s) errored signed out",
              "dast": "High 0, Medium 0, Low 0, Info 0", "ui_probe": "2 blocking, 1 advisory on 3 route(s)"}


def _demo_blocks(fx: dict[str, Any]) -> None:
    """Every block rendered with its verdict labels, notes and rows."""
    from . import rows

    app = _demo_category(route_probe=fx["probe"], prod_routes=rows.prod_routes_detail(fx["checked"]), ui_probe=fx["ui_run"],
                         dast=rows.dast_detail(fx["clean_scan"], None))
    out = _render(app, _SUMMARIES)
    assert "<summary><b>Route access probe (signed out, development boot)</b>: access control errors found" in out, out
    assert "protected (sign-in required)" in out and "ERROR: failed before auth" in out, "verdict labels"
    assert "https://localhost:9400/t/authorize" in out and "s3cr3t" not in out, "final URL cut to origin + path"
    assert "Public by design (anonymous allowlist): /health" in out, out
    assert "<summary><b>Production route check (production boot)</b>: 2 request(s) on 1 tier(s): 1 ok, 1 broken" in out, out
    assert "BROKEN" in out and "test suite" in out, "route-check labels"
    assert ROUTE_SOURCES["rule_write"] == "plan access rule (non-GET)" and ROUTE_SOURCES["api"] == "launch API route"
    assert "<summary><b>DAST scan (ZAP, production boot)</b>: High 0, Medium 0, Low 0, Info 0" in out, out
    assert "No alerts raised" in out and "Passes finished: anonymous, signed-in" in out, out
    assert "<summary><b>Runtime UI probe (responsive and brand, production boot)</b>: 2 blocking, 1 advisory on 3 route(s)" in out, out
    assert "<code>320x640</code></td><td>FAIL</td><td>3</td><td>2</td><td>0</td>" in out, out
    assert "<code>768x1024</code></td><td>pass</td><td>2</td><td>0</td><td>1</td>" in out, out
    assert "<code>1280x800</code></td><td>not measured (no route scanned)</td><td>0</td>" in out, out
    assert "3 route(s) scanned: 2 blocking, 1 advisory finding(s)" in out, out
    assert "4 more over the cap (AIDW_E2E_ROUTES_MAX), not scanned" in out, out
    assert "Screenshot of /dashboard at 320x640: ui-probe-dashboard-320x640.png" in out, out
    assert "Not scanned: /r0 at 320x640: HTTP 500" in out and "+2 more not scanned" in out, out
    assert "Brand asset &#39;logo&#39; (https://x.example/l.png) was not used: fetch failed" in out, out
    assert "http://127.0.0.1:3000 (ui): 9 URL(s) mapped" in out and "4 of 5 seeded routes are in ZAP&#39;s site tree" in out, out
    assert "<code>http://127.0.0.1:3000/gone</code>" in out, "the seed ZAP never reached is named"
    none_yet = _render(_demo_category(), {"ui_probe": "runtime UI probe not measured: no route could be scanned"})
    assert "</b>: runtime UI probe not measured: no route could be scanned" in none_yet, none_yet
    assert "<b>Production route check (production boot)</b>: not run in this lap" in none_yet, none_yet
    assert "<b>Route access probe (signed out, development boot)</b>: not measured" in none_yet, "a missing summary"
    assert "<b>DAST scan (ZAP, production boot)</b>: not measured" in _render(_demo_category(), {"dast": "  "}), "a blank summary"


def _demo_partial(fx: dict[str, Any]) -> None:
    """A scan before coverage was recorded, a check that did not run, unchecked tiers, an absent route, an
    older DAST shape, a bare DAST detail view (an older model)."""
    from . import rows

    older = {k: v for k, v in fx["clean_scan"].items() if k not in ("targets", "seed_count", "mapped", "unseen")}
    old_scan = _render(_demo_category(dast=rows.dast_detail(older, None)), _SUMMARIES)
    assert "Seeded routes and mapped URLs: not recorded (this scan predates coverage recording)" in old_scan, old_scan
    no_unseen = _render(_demo_category(dast=rows.dast_detail({**fx["clean_scan"], "unseen": None, "mapped": None}, None)), _SUMMARIES)
    assert "Seeded routes: 5 (whether ZAP reached each is not recorded)" in no_unseen, no_unseen
    assert "mapped URLs not recorded (the site-tree export is missing)" in no_unseen, no_unseen
    failed = _render(_demo_category(prod_routes=rows.prod_routes_detail({"status": "failed", "reason": "no production boot to scan (failed)", "rows": []})), _SUMMARIES)
    assert "</b>: not run: no production boot to scan (failed)" in failed, failed
    unchecked = _render(_demo_category(prod_routes=rows.prod_routes_detail({**fx["checked"], "unchecked_tiers": ["apps/web"], "over_cap": 3})), _SUMMARIES)
    assert "Not checked (no production build, booted for development): apps/web" in unchecked, unchecked
    assert "3 more over the cap (AIDW_PROD_ROUTE_CHECK_MAX_PROBES), not sent" in unchecked, unchecked
    absent = _render(_demo_category(prod_routes=rows.prod_routes_detail(
        {**fx["checked"], "rows": [{**fx["checked"]["rows"][0], "status": 404, "verdict": "absent"}]})), _SUMMARIES)
    assert "not found on any tier (not blocking)" in absent and ", 1 not found (not blocking)" in absent, absent
    full = rows.dast_detail(fx["clean_scan"], None) or {}
    old_shape = _render(_demo_category(dast={k: full[k] for k in ("open", "filtered", "resolved")}), _SUMMARIES)
    assert "Status: failed" not in old_shape and "Passes finished: none" not in old_shape, old_shape
    legacy = _render(_demo_category(dast=full), _SUMMARIES, blocks=False)
    assert "<summary>DAST alerts" in legacy and "Route access probe" not in legacy, "an older model renders as it did"
    assert "<summary>DAST alerts" not in _render(_demo_category(), _SUMMARIES, blocks=False), "and with no DAST key at all"
    spa = route_probe_evidence({"route_probe": {**fx["probe"], "spa_shell": True, "dropped_over_cap": 2}}, "s")
    assert spa["notes"][0] == "2 request(s) sent signed out; 2 more over the probe cap (AIDW_AUTH_GATE_MAX_PROBES), not sent"
    assert spa["notes"][1].startswith("SPA shell") and route_probe_evidence({}, "s")["notes"] == []
    assert _status(0) == "no answer" and _status(None) == "?" and _status(404) == "404"


def _demo_caps(fx: dict[str, Any]) -> None:
    """3996 alerts (open and filtered) and 999 found-but-fixed titles: each list capped with "+N more"."""
    from . import rows

    stress = [{"rule_id": "10038", "name": f"Alert {i}", "risk": r, "confidence": "High", "cwe": None, "solution": "",
               "instances": [{"method": "GET", "url": f"http://x/p{i}", "path": f"/p{i}", "param": "", "attack": "", "evidence": ""}]}
              for i, r in enumerate(("High", "Medium", "Low", "Informational") * 999)]
    scan = {"status": "complete", "boot": "production", "passes": ["anonymous"], "filtered": stress, "alerts": stress}
    ever = {f"{i} GET /gone{i}": f"Fixed alert {i} GET /gone{i}" for i in range(999)}
    out = _render(_demo_category(dast=rows.dast_detail(scan, ever)), _SUMMARIES)
    assert "<summary><b>DAST scan (ZAP, production boot)</b>: " in out and "<b>Open alerts</b>" in out, "DAST block"
    assert "<th>Risk</th><th>Alert</th><th>Location</th><th>Count</th>" in out, "alert table head"
    assert "<b>Found and fixed during this run</b>" in out and "<b>Filtered</b>" in out, out[-2000:]
    assert f"+{3996 - DAST_ALERTS_MAX} more" in out and f"+{999 - DAST_RESOLVED_MAX} more" in out, "lists capped"
    assert "No alerts raised" not in out
    view = dast_detail_view({"open": [{"risk": "High", "name": "n" * 99, "method": "GET", "path": "/p", "count": 0}]}) or {}
    assert view["open"]["items"][0]["count"] == 1 and len(view["open"]["items"][0]["name"]) <= DAST_NAME_CHARS
    assert dast_detail_view(None) is None
    many = _render(_demo_category(dast=rows.dast_detail({**fx["clean_scan"], "unseen": [f"http://x/{i}" for i in range(30)], "seed_count": 40}, None)), _SUMMARIES)
    assert f"+{30 - DAST_UNSEEN_MAX} more" in many and "10 of 40 seeded routes" in many, "unseen capped"


def _demo() -> None:
    """Self-check: every evidence block rendered through the shared category template and dast.html.j2."""
    fx = _demo_fixtures()
    _demo_blocks(fx)
    _demo_partial(fx)
    _demo_caps(fx)
    def note(*signed: bool | None) -> str:
        """The route check's first note for a record whose rows carry `signed` (None: a pre-1.2.2 row)."""
        rows = [{"tier": f"t{i}", "path": "/", "status": 200, "verdict": "ok",
                 **({} if s is None else {"signed_in": s})} for i, s in enumerate(signed)]
        from .rows import prod_routes_detail  # the detail the report renders: signed_in must survive it
        detail = prod_routes_detail({"status": "complete", "probed": len(rows), "rows": rows})
        return str(_prod_routes_summary(detail, len(rows))[1][0])
    assert note(None).startswith("Requested signed in as the widest"), "a stored record: signed in"
    assert note(True, True).startswith("Requested signed in as the widest test persona."), note(True, True)
    assert note(False, False).startswith("Requested signed out: the scan was given no credential"), note(False)
    assert "except on the t1 tier(s): no credential" in note(True, False), note(True, False)
    print("evidence self-check: ok")


if __name__ == "__main__":
    _demo()
