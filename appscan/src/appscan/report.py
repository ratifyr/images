"""The App Scan report from one scan result: the page (the shared ratifyr_report page with codescan's gauges and
issue table, the App Scan category and its evidence blocks), the Markdown summary, SARIF and the badges. The
result is already masked (scan.run); the page cleans, redacts and clips every string again on the way in.

`python -m appscan.report`.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Mapping
from datetime import date, datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from jinja2 import PackageLoader
from ratifyr_report import page
from ratifyr_report.badges import score_badge, status_badge
from ratifyr_report.page import (
    CONTEXT_VALUE_CHARS, GENERATED_CHARS, ISSUE_FIX_CHARS, ISSUE_PROBLEM_CHARS, ISSUE_WHERE_CHARS, ISSUES_MAX, LABEL_CHARS,
    PROJECT_CHARS, SEVERITY_ICON, branded, display_code, display_plain, display_text, gauges_html, model_gauges, score_bar,
    standalone_html,
)
from ratifyr_report.sarif import findings_to_sarif
from ratifyr_report.severity import SEVERITY_ORDER

from . import evidence, rows

PRODUCT = "ratifyr appscan"
# The appscan release: the report and the result name it. A release also sets it in pyproject.toml.
VERSION = "1.0.0"
MANIFEST = Path("/opt/ratifyr/appscan/manifest.json")
UNBRANDED_PRODUCT = "appscan"
HOME = "https://github.com/ratifyr/images/tree/main/appscan"
LINKS: tuple[tuple[str, str], ...] = (
    ("bancroftway.com", page.COMPANY_URL),
    ("Source", "https://github.com/ratifyr/images"),
    ("License (MIT)", "https://github.com/ratifyr/images/blob/main/LICENSE"),
)
MEASURED_NOTE = ("appscan measures the running app: route security signed out, DAST (OWASP ZAP), accessibility and "
                 "performance (Lighthouse) and the responsive UI. The code itself is codescan's.")
MORE_NOTE = "The result JSON lists them all."
# What SARIF says each finding is, by the check that found it.
_CATEGORY = {"zap": "dast", "routes_signed_out": "access", "routes": "routes", "lighthouse": "accessibility", "ui": "ui"}


def build_date() -> str | None:
    """The day this appscan image was built (YYYY-MM-DD, from its manifest); None outside the image."""
    try:
        return date.fromisoformat(str(json.loads(MANIFEST.read_text(encoding="utf-8"))["built_at"])[:10]).isoformat()
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _ranked(result: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The findings, gating first, then worst severity first."""
    rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    return sorted(result.get("findings") or [], key=lambda f: (not f["gating"], -rank.get(f["severity"], 0)))


def issues_block(result: Mapping[str, Any]) -> dict[str, Any]:
    """The findings for the page's issue table: a count per severity with its icon, the first ISSUES_MAX as rows
    (gating first), and how many more there are."""
    found = _ranked(result)
    counts = Counter(f["severity"] for f in found)
    return {
        "counts": [{"icon": SEVERITY_ICON[s], "severity": s, "count": counts[s]} for s in reversed(SEVERITY_ORDER) if counts[s]],
        "rows": [{"severity": f"{SEVERITY_ICON.get(f['severity'], '')} {display_plain(f['severity'], LABEL_CHARS)}"
                              + (" (blocks)" if f["gating"] else ""),
                  "problem": display_text(f["title"], ISSUE_PROBLEM_CHARS),
                  "where": display_code(f"{f['method']} {f['url']}".strip() or f["tool"], ISSUE_WHERE_CHARS),
                  "fix": display_text((f["fix"] or "See the check's evidence below.").split(". ", 1)[0].rstrip(".") + ".",
                                      ISSUE_FIX_CHARS)}
                 for f in found[:ISSUES_MAX]],
        "more": max(0, len(found) - ISSUES_MAX),
    }


def _summaries(result: Mapping[str, Any]) -> dict[str, str | None]:
    """The one-line summaries of the route probe, DAST and UI probe evidence blocks."""
    auth, scan, ui = result.get("auth_check"), result.get("zap"), result.get("ui_probe")
    dast = None
    if scan:
        dast = (rows.dast_summary(scan) if scan.get("status") == "complete"
                else f"scan {scan.get('status')}" + (f": {scan['reason']}" if scan.get("reason") else ""))
    ui_line = None
    if ui:
        ui_line = (ui.get("reason") if ui.get("status") == "not_measured" else
                   f"{len(ui.get('blocking') or [])} blocking, {len(ui.get('advisory') or [])} advisory on "
                   f"{ui.get('routes_checked') or 0} route(s)")
    return {"route_probe": (auth or {}).get("feedback"), "dast": dast, "ui_probe": ui_line}


def build_report(result: Mapping[str, Any], *, project: str, generated_at: str) -> dict[str, Any]:
    """The report model (plain JSON) for one result: header, the App Scan score row, the issue table, the
    category with its evidence blocks, and the note on what appscan measures."""
    summary = result["summary"]
    category = rows.app_scan_category(result, summary.get("weights"))
    context = []
    if summary["degraded"]:
        context.append({"label": "Checks that failed",
                        "value": display_text(", ".join(map(str, summary["degraded"])), CONTEXT_VALUE_CHARS)})
    view = page.category_view("app_scan", category, {"items": [], "more": 0}, context)
    view.update(evidence.security_blocks(category, _summaries(result)))
    built = build_date()
    return {
        "title": "App Scan report",
        "main": "app_scan",
        "header": {"project": display_code(project, PROJECT_CHARS),
                   "subject": f"{len(result.get('targets') or [])} target(s) scanned",
                   "generated_at": display_plain(generated_at, GENERATED_CHARS),
                   "made_by": f"{PRODUCT if branded() else UNBRANDED_PRODUCT} {VERSION}" + (f", built {built}" if built else ""),
                   "update_notice": None},
        "scores": [{"label": view["label"], "score": view["score"], "status": view["status"], "basis": view["basis"],
                    "bar": score_bar(view["score"])}],
        "issues": {**issues_block(result), "more_note": MORE_NOTE},
        "categories": {"app_scan": view},
        "measured_note": MEASURED_NOTE,
    }


@lru_cache(maxsize=1)
def _template() -> Any:
    """The App Scan page template, built once."""
    return page.environment(PackageLoader("appscan", "templates")).get_template("app_scan.html.j2")


def render_html(report: Mapping[str, Any]) -> str:
    """The report fragment for a model build_report made."""
    return str(_template().render(r=report)).rstrip("\n")


def report_html(result: Mapping[str, Any], *, project: str = "app", now: datetime | None = None) -> str:
    """The whole App Scan report page for one result (pure ASCII)."""
    when = now or datetime.now(timezone.utc)
    report = build_report(result, project=project, generated_at=when.strftime("%Y-%m-%dT%H:%M:%SZ"))
    product = PRODUCT if branded() else UNBRANDED_PRODUCT
    return standalone_html(render_html(report), product, home=HOME, links=LINKS, year=when.year, title="App Scan report",
                           banner=gauges_html(model_gauges(report)))


def _cell(text: object) -> str:
    """Text for one Markdown table cell: one line, no column break."""
    return " ".join(str(text or "").split()).replace("|", "\\|")


def markdown(result: Mapping[str, Any]) -> str:
    """The Markdown summary: the checks, the score and its legs, and the gating findings."""
    s = result["summary"]
    found = result.get("findings") or []
    lines = [f"# appscan: {', '.join(t['url'] for t in result['targets'])}", "",
             f"{len(found)} findings, {s['gating']} gating" + (f"; incomplete: {', '.join(s['degraded'])}" if s["degraded"] else "")
             + f". App Scan score: {s['score'] if s['score'] is not None else 'not measured'}.", "",
             "| Check | Status | Seconds | Reason |", "|---|---|---|---|"]
    lines += [f"| {check} | {e['status']} | {e['duration_ms'] / 1000:.1f} | {_cell(e['reason'])} |" for check, e in result["checks"].items()]
    lines += ["", "| Leg | Score |", "|---|---|"]
    lines += [f"| {leg} | {score if score is not None else 'n/a'} |" for leg, score in s["legs"].items()]
    lines += ["", "## Gating findings", ""]
    lines += [f"- [{f['severity']}] {f['tool']} `{f['rule_id']}` {_cell(f['method'] + ' ' + f['url'])}: {_cell(f['title'])}"
              for f in _ranked(result) if f["gating"]] or ["none"]
    return "\n".join(lines) + "\n"


def sarif(result: Mapping[str, Any], location: str | None = None) -> dict[str, Any]:
    """SARIF 2.1.0: one result per ZAP alert (per method and path) and per gating finding of the other checks.
    Each points at `location` (appscan.json, when the caller has one) or else the first target URL; the method
    and URL go in the message."""
    targets = result.get("targets") or []
    where = location or (targets[0]["url"] if targets else "appscan.json")
    found = [f for f in _ranked(result) if f["tool"] == "zap" or f["gating"]]
    doc = findings_to_sarif([{"rule_id": f["rule_id"], "severity": f["severity"], "path": where, "line": None,
                              "title": f"{f['title']} ({f['method']} {f['url']})".replace(" ( ", " (").replace(" ()", ""),
                              "finding_key": f["finding_key"], "tool": f["tool"], "category": _CATEGORY.get(f["tool"], "app")}
                             for f in found])
    for run in doc["runs"]:  # the shared writer names ratifyr's agent and percent-encodes a URL's colon
        run["tool"]["driver"].update(name="appscan", informationUri="https://github.com/ratifyr/images")
        for res in run["results"]:
            res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = where
    return doc


def badges(result: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Every badge: appscan (passed, N gating or incomplete), the App Scan score and each leg's."""
    s = result["summary"]
    legs = s.get("legs") or {}
    return {"appscan": status_badge("appscan", s["gating"], s["degraded"]), "app-scan": score_badge("app scan", s["score"]),
            "dast": score_badge("dast", legs.get("dast")), "accessibility": score_badge("accessibility", legs.get("accessibility")),
            "performance": score_badge("performance", legs.get("performance")),
            "routes": score_badge("route security", legs.get("route_security"))}


# ---- self-check ----

_DEMO_NOW = datetime(2026, 12, 21, 9, 30, tzinfo=timezone.utc)
# The golden page: the fixture below rendered at _DEMO_NOW with this VERSION and the report package's brand files.
_GOLDEN_SHA256 = "e59f00daebfeddbbf19481a252bd8f16a85ea9f3fa28c93d984dcdb61c83e037"


def _demo_result(text: str = "x") -> dict[str, Any]:
    """A fixed result: one blocking ZAP alert, a protected route probe, a clean route check, Lighthouse and a
    failing UI probe; `text` goes into every untrusted string."""
    alert = {"rule_id": "10038", "name": f"CSP Header Not Set {text}", "risk": "Medium", "confidence": "High", "cwe": "CWE-693",
             "solution": f"Set it {text}.", "instances": [{"method": "GET", "url": f"http://127.0.0.1:3100/{text}", "path": f"/{text}",
                                                            "param": "", "attack": "", "evidence": ""}]}
    finding = {"tool": "zap", "rule_id": "10038", "severity": "medium", "title": alert["name"], "method": "GET",
               "url": f"http://127.0.0.1:3100/{text}", "gating": True, "fix": f"Set it {text}. More.", "finding_key": "k1"}
    ui_finding = {"tool": "ui", "rule_id": "ui/overflow", "severity": "medium", "title": f"Page too wide {text} (320x640)", "method": "",
                  "url": "http://127.0.0.1:3100/", "gating": True, "fix": "", "finding_key": "k2"}
    ok = {"status": "ok", "reason": "", "duration_ms": 1200}
    return {
        "schema_version": 1, "appscan_version": VERSION, "generated_at": "2026-12-21T09:30:00Z",
        "targets": [{"name": "web", "url": "http://127.0.0.1:3100", "tier": "ui"}],
        "checks": {"routes_signed_out": ok, "routes": ok, "zap": ok, "lighthouse": ok, "ui": {**ok, "reason": f"a | b {text}"}},
        "auth_check": {"spa_shell": False, "probed": 1, "dropped_over_cap": 0, "anonymous_routes": ["/"], "passed": True,
                       "feedback": "auth enforcement verified on 1 probe(s)",
                       "verdicts": [{"route": f"/{text}", "url": f"http://127.0.0.1:3100/{text}", "method": "GET", "status": 401,
                                     "final_url": f"http://127.0.0.1:3100/{text}", "allowlisted": False, "verdict": "protected", "origin": "ui"}]},
        "prod_routes": {"status": "complete", "boot": "production", "probed": 1, "over_cap": 0, "passed": True, "unchecked_tiers": [],
                        "reason": "", "rows": [{"origin": "http://127.0.0.1:3100", "tier": "ui", "path": "/", "source": "launch",
                                                "status": 200, "final": "http://127.0.0.1:3100/", "verdict": "ok"}]},
        "zap": {"status": "complete", "boot": "production", "passes": ["anonymous"], "alerts": [alert], "filtered": [], "elapsed": 61,
                "reason": "", "targets": [{"origin": "http://127.0.0.1:3100", "tier": "ui"}], "seed_count": 1,
                "mapped": {"http://127.0.0.1:3100": 4}, "unseen": []},
        "lighthouse": {"performance": 88, "accessibility": 95, "per_route": {"/": {"performance": 88, "accessibility": 95}},
                       "failing_audits": [], "not_measured": [], "boot": "production", "advisory_audits": []},
        "ui_probe": {"status": "failed", "reason": "", "blocking": [{"check": "overflow"}], "advisory": [], "screenshots": [],
                     "viewports": [{"viewport": "320x640", "status": "failed", "measured": 1, "blocking": 1, "advisory": 0}],
                     "errors": [], "routes_checked": 1, "over_cap": 0, "notices": []},
        "findings": [finding, ui_finding],
        "summary": {"gating": 2, "degraded": [], "score": 91, "legs": {"route_security": 100, "accessibility": 95, "dast": 75,
                                                                        "performance": 88},
                    "weights": {"route_security": 0.35, "accessibility": 0.25, "dast": 0.25, "performance": 0.15}},
    }


def _demo() -> None:
    """Self-check: the golden page, the issue table and evidence blocks, escaping, the unbranded page, Markdown,
    SARIF locations and the badges."""
    import hashlib
    from unittest.mock import patch

    from ratifyr_report import page as page_module

    golden = report_html(_demo_result(), project="demo", now=_DEMO_NOW)
    digest = hashlib.sha256(golden.encode("ascii")).hexdigest()
    assert digest == _GOLDEN_SHA256, f"the golden App Scan page changed: {digest}"
    assert "<title>App Scan report &#183; ratifyr appscan &#8212; Bancroftway Systems</title>" in golden
    assert f"generated 2026-12-21T09:30:00Z by ratifyr appscan {VERSION}</li>" in golden and "1 target(s) scanned" in golden
    for label in ("App Scan", "Route security", "Accessibility", "DAST", "Performance"):
        assert f'aria-label="{label}: ' in golden, label
    full_cells = "&#9608;" * 9
    assert f"<td>{full_cells}&#9617; 91</td>" in golden, golden
    assert "(blocks)</td><td>CSP Header Not Set x at <code>GET http://127.0.0.1:3100/x</code></td><td>Set it x.</td>" in golden
    assert "<b>DAST scan (ZAP, production boot)</b>: High 0, Medium 1, Low 0, Info 0" in golden, "the DAST block"
    assert "<b>Production route check (production boot)</b>" in golden and "<b>Runtime UI probe" in golden
    assert golden.index("appscan measures the running app") < golden.index("<b>DAST scan"), "the DAST block follows the page"
    evil = report_html(_demo_result("<script>alert(1)</script>"), project="<b>p</b>", now=_DEMO_NOW)
    assert "<script>" not in evil and "&lt;script&gt;" in evil and "<b>p</b>" not in evil
    with patch(f"{__name__}.build_date", return_value="2026-12-20"):
        assert f"appscan {VERSION}, built 2026-12-20</li>" in report_html(_demo_result(), now=_DEMO_NOW)
    with patch.object(page_module, "_brand_file", return_value=None):
        bare = report_html(_demo_result(), now=_DEMO_NOW)
    assert "Bancroftway" not in bare and '<span class="wordmark">appscan</span>' in bare
    failed = {**_demo_result(), "summary": {**_demo_result()["summary"], "degraded": ["zap"]}}
    assert "<li>Checks that failed: zap</li>" in report_html(failed, now=_DEMO_NOW)
    md = markdown(_demo_result())
    assert md.startswith("# appscan: http://127.0.0.1:3100\n\n2 findings, 2 gating. App Scan score: 91.\n"), md
    assert "| ui | ok | 1.2 | a \\| b x |" in md and "- [medium] zap `10038` GET http://127.0.0.1:3100/x: CSP Header Not Set x" in md
    assert "## Gating findings\n\nnone" in markdown({**_demo_result(), "findings": []})
    doc = sarif(_demo_result())
    results = doc["runs"][0]["results"]
    assert doc["runs"][0]["tool"]["driver"]["name"] == "appscan" and len(results) == 2, doc
    assert {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results} == {"http://127.0.0.1:3100"}
    assert results[0]["message"]["text"] == "CSP Header Not Set x (GET http://127.0.0.1:3100/x)", results[0]
    assert results[1]["message"]["text"] == "Page too wide x (320x640) (http://127.0.0.1:3100/)", results[1]
    assert sarif(_demo_result(), "appscan.json")["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "appscan.json"
    every = badges(_demo_result())
    assert set(every) == {"appscan", "app-scan", "dast", "accessibility", "performance", "routes"}, every
    assert every["appscan"]["message"].startswith("2 gating") and every["dast"]["message"].startswith("75"), every
    print("report self-check: ok")


if __name__ == "__main__":
    _demo()
