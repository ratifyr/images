"""Lighthouse performance and accessibility over the running app's routes (moved from ratifyr's e2e_nodes):
route choice, the command, the report reducer and the scoring.

Worst route is the score: one inaccessible screen is an inaccessible app. A route with a saved session runs
through js/lighthouse.mjs, which proves the page opened signed in before scoring it (exit 3 and `signed-out:`
otherwise: recorded in `not_measured`, never scored). Without one, the plain `lighthouse` CLI. Both drive the
image's one browser (CHROME_PATH) and write the same JSON report, reduced here by `extract`.

The record (ratifyr's `lighthouse`, without `boot`): {performance, accessibility, per_route{route:
{performance, accessibility}}, failing_audits[{id, title, score, selector, route}], not_measured[{route,
reason}]}, plus advisory_audits once `lighthouse_below` judged it; None when nothing was measured (an infra gap
never reads as a score of 0).

`python -m appscan.lighthouse`.
"""

from __future__ import annotations

import json
import logging
import os
import shlex
import shutil
import tempfile
from typing import Any

from . import settings
from .probe import RUN_MARGIN_SECONDS, Ran, Runner
from .routes import is_plumbing, matches_patterns

logger = logging.getLogger(__name__)

# Printed by js/lighthouse.mjs when the saved session did not open the page signed in (its exit 3).
SIGNED_OUT_MARKER = "signed-out:"
# These block only on a route the caller marks touched (blocking_audits). A screen the change never touched is
# reported, and holds nothing up.
TOUCHED_ONLY_AUDITS = frozenset({"target-size", "meta-viewport"})
_SIGNED_OUT_REASON = "the signed-in session did not open this page -- it was sent to the sign-in page"


def extract(report: Any) -> dict[str, Any]:
    """One Lighthouse JSON report reduced to its performance and accessibility scores (0-100) and its failing
    audits: any scored audit below 0.9 (Lighthouse's own "needs work" line), worst first, each with its first
    failing node's selector when the report carries one, title and selector cut to
    E2E_LIGHTHOUSE_AUDIT_TEXT_CHARS. All of them: capped_audits cuts the list, once the blocking audits are
    safe. Raises on a report of the wrong shape (the caller reads that as no readable report)."""
    text_chars = settings.E2E_LIGHTHOUSE_AUDIT_TEXT_CHARS
    categories = report.get("categories") or {}

    def score(key: str) -> int | None:
        """A category's score as 0-100, or None when the report has none."""
        value = (categories.get(key) or {}).get("score")
        return round(value * 100) if isinstance(value, (int, float)) else None

    def selector(audit: dict[str, Any]) -> str | None:
        """The audit's first failing node's selector, cut, or None."""
        for item in ((audit.get("details") or {}).get("items") or [])[:1]:
            node = item.get("node") if isinstance(item, dict) else None
            if isinstance(node, dict) and node.get("selector"):
                return str(node["selector"])[:text_chars]
        return None

    failing = [{"id": key, "title": (audit.get("title") or "")[:text_chars], "score": audit.get("score"),
                "selector": selector(audit)}
               for key, audit in (report.get("audits") or {}).items()
               if isinstance(audit.get("score"), (int, float)) and audit["score"] < 0.9]
    failing.sort(key=lambda a: a["score"])
    return {"performance": score("performance"), "accessibility": score("accessibility"), "failing": failing}


def lighthouse_routes(routes: list[str], anonymous: list[str], storage_state: str | None, idp_url: str) -> list[str]:
    """Which routes Lighthouse scores. With a saved session: every screen except the auth plumbing (it always
    bounces straight to the IdP). An IdP but no saved session: only the routes declared anonymous, so a route
    that requires sign-in isn't scored as a null "not measured". Neither: every route. Pure."""
    if storage_state:
        return [r for r in routes if not is_plumbing(r)]
    if idp_url:
        return [r for r in routes if matches_patterns(r, anonymous)]
    return list(routes)


def lighthouse_command(url: str, report_file: str, storage_state: str | None, idp_origin: str) -> str:
    """One route's lighthouse command. With a saved session, through js/lighthouse.mjs (signed in); without
    one, the plain CLI. Same categories and output either way, so both feed the same reducer. Pure."""
    flags = "--output=json --only-categories=performance,accessibility --quiet"
    timeout = f"timeout {settings.E2E_LIGHTHOUSE_TIMEOUT_SECONDS}"
    if storage_state:
        script = shlex.quote(f"{settings.JS_DIR}/lighthouse.mjs")
        return (
            f"NODE_PATH={shlex.quote(settings.NODE_MODULES_DIR)} {timeout} node {script} "
            f"{shlex.quote(storage_state)} {shlex.quote(idp_origin)} {shlex.quote(url)} {shlex.quote(report_file)} "
            f"{flags} 2>&1"
        )
    return (
        f"{timeout} lighthouse {shlex.quote(url)} --output-path={shlex.quote(report_file)} {flags} "
        "--chrome-flags='--headless --no-sandbox --disable-gpu' 2>&1"
    )


def _lighthouse_route(run: Runner, *, url: str, report_file: str, storage_state: str | None,
                      idp_origin: str) -> tuple[str, Any]:
    """Runs Lighthouse on one route and reads its report. ("ok", the summary), ("signed_out", None) when the
    session could only open the page signed out, or ("unreadable", None) when no readable report came back."""
    ran = run(lighthouse_command(url, report_file, storage_state, idp_origin),
              timeout=settings.E2E_LIGHTHOUSE_TIMEOUT_SECONDS + RUN_MARGIN_SECONDS)
    if storage_state and SIGNED_OUT_MARKER in (ran.stdout or ""):
        return "signed_out", None
    try:
        with open(report_file, encoding="utf-8") as handle:
            summary = extract(json.load(handle))
    except Exception:  # noqa: BLE001 -- no report, or one of the wrong shape: not a score
        logger.warning("lighthouse produced no readable report for %s: %s", url, ran.stdout or "")
        return "unreadable", None
    finally:
        if os.path.exists(report_file):
            os.remove(report_file)
    return "ok", summary


def run_lighthouse(run: Runner, *, base: str, routes: list[str], storage_states: dict[str, str] | None = None,
                   idp_origin: str = "") -> dict[str, Any] | None:
    """Worst-of-routes Lighthouse scores for the live app at `base` over the first E2E_ROUTES_MAX routes, or
    None when no route produced a score AND none was refused as signed out (tool missing, browser
    incompatibility, non-HTML responses). A route in `storage_states` (route -> a Playwright storageState file)
    runs signed in."""
    per_route: dict[str, dict[str, Any]] = {}
    failing: list[dict[str, Any]] = []
    seen_audits: set[Any] = set()
    not_measured: list[dict[str, str]] = []
    report_dir = tempfile.mkdtemp(prefix="appscan-lighthouse-")
    try:
        for index, route in enumerate(routes[:settings.E2E_ROUTES_MAX], start=1):
            outcome, summary = _lighthouse_route(
                run, url=f"{base.rstrip('/')}{route}", report_file=os.path.join(report_dir, f"lighthouse-{index}.json"),
                storage_state=(storage_states or {}).get(route), idp_origin=idp_origin,
            )
            if outcome == "signed_out":
                not_measured.append({"route": route, "reason": _SIGNED_OUT_REASON})
                continue
            if outcome == "unreadable" or (summary.get("performance") is None and summary.get("accessibility") is None):
                continue
            per_route[route] = {"performance": summary.get("performance"), "accessibility": summary.get("accessibility")}
            for audit in summary.get("failing") or []:
                # A blocking audit once per route, so one run shows every page it fails on.
                key = (audit.get("id"), route) if audit.get("id") in settings.LIGHTHOUSE_BLOCKING_AUDITS else audit.get("id")
                if key not in seen_audits:
                    seen_audits.add(key)
                    failing.append({**audit, "route": route})
    finally:
        shutil.rmtree(report_dir, ignore_errors=True)
    return lighthouse_result(per_route, failing, not_measured)


def lighthouse_result(per_route: dict[str, dict[str, Any]], failing: list[dict[str, Any]],
                      not_measured: list[dict[str, str]]) -> dict[str, Any] | None:
    """The worst-of-routes scores with the per-route scores, the capped failing audits and the routes not
    measured; None when no route produced a score and none was refused as signed out (fail-open). Pure."""
    if not per_route and not not_measured:
        return None
    perf_scores = [r["performance"] for r in per_route.values() if r["performance"] is not None]
    a11y_scores = [r["accessibility"] for r in per_route.values() if r["accessibility"] is not None]
    return {
        "performance": min(perf_scores) if perf_scores else None,
        "accessibility": min(a11y_scores) if a11y_scores else None,
        "per_route": per_route,
        "failing_audits": capped_audits(failing),
        "not_measured": not_measured,
    }


def capped_audits(failing: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Worst first, cut to E2E_LIGHTHOUSE_FAILING_AUDITS_MAX, with every blocking audit
    (LIGHTHOUSE_BLOCKING_AUDITS) ahead of the cut: one cut off here would never block. Pure."""
    blocking = settings.LIGHTHOUSE_BLOCKING_AUDITS
    audits = sorted(failing, key=lambda a: (a.get("id") not in blocking, a.get("score") or 0))
    return audits[:max(settings.E2E_LIGHTHOUSE_FAILING_AUDITS_MAX, sum(a.get("id") in blocking for a in audits))]


def blocking_audits(audits: list[dict[str, Any]], touched: set[str]) -> list[dict[str, Any]]:
    """The failing audits that block on their own (LIGHTHOUSE_BLOCKING_AUDITS), whatever the aggregate. A
    TOUCHED_ONLY_AUDITS one only on a route in `touched`. Pure."""
    return [
        a for a in audits
        if a.get("id") in settings.LIGHTHOUSE_BLOCKING_AUDITS and (a.get("score") or 0) < 1
        and (a.get("id") not in TOUCHED_ONLY_AUDITS or a.get("route") in touched)
    ]


def lighthouse_below(lighthouse: dict[str, Any], touched: set[str]) -> list[str]:
    """What puts a Lighthouse record below the floor: a score under its minimum (a floor of 0 disables it) or a
    failing blocking audit on a touched route; the blocking audits that only advise land on
    `lighthouse["advisory_audits"]`."""
    below: list[str] = []
    perf, a11y = lighthouse.get("performance"), lighthouse.get("accessibility")
    if perf is not None and settings.LIGHTHOUSE_PERF_MIN and perf < settings.LIGHTHOUSE_PERF_MIN:
        below.append(f"performance {perf} < {settings.LIGHTHOUSE_PERF_MIN}")
    if a11y is not None and settings.LIGHTHOUSE_A11Y_MIN and a11y < settings.LIGHTHOUSE_A11Y_MIN:
        below.append(f"accessibility {a11y} < {settings.LIGHTHOUSE_A11Y_MIN}")
    audits = lighthouse.get("failing_audits") or []
    blocking_hits = blocking_audits(audits, touched)
    lighthouse["advisory_audits"] = [
        f"{a.get('id')} on {a.get('route', '/')}" for a in audits
        if a.get("id") in settings.LIGHTHOUSE_BLOCKING_AUDITS and a not in blocking_hits
    ]
    if blocking_hits:
        below.append("blocking audit(s) failed: " + ", ".join(f"{a.get('id')} on {a.get('route', '/')}" for a in blocking_hits))
    return below


# ---- self-check ----

class _Lighthouse:
    """A Runner stand-in for Lighthouse: writes `report` (or nothing when None) where the command says, or
    prints `stdout`. Records each command."""

    def __init__(self, report: dict[str, Any] | None, stdout: str = "") -> None:
        """Keeps the report to write and the output to print."""
        self.report, self.stdout = report, stdout
        self.calls: list[str] = []

    def __call__(self, command: str, *, stdin: bytes | None = None, timeout: float | None = None) -> Ran:
        """Records the command and writes the report file it names."""
        self.calls.append(command)
        words = shlex.split(command)
        path = next((w.split("=", 1)[1] for w in words if w.startswith("--output-path=")), None)
        if path is None and "node" in words:
            path = words[words.index("node") + 5]
        if self.report is not None and path:
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(self.report, handle)
        return Ran(0, self.stdout, "")


def _demo_extract() -> None:
    """The reducer: scores, every failing audit worst first, titles cut to the live setting."""
    from unittest import mock

    report: dict[str, Any] = {"categories": {"performance": {"score": 0.5}, "accessibility": {"score": 0.97}},
              "audits": {f"a{i}": {"title": "x" * 50, "score": i / 10} for i in range(6)}}
    report["audits"]["ok"] = {"title": "fine", "score": 0.95}
    report["audits"]["info"] = {"title": "no score", "score": None}
    report["audits"]["a2"]["details"] = {"items": [{"node": {"selector": "main > a.very-long-selector"}}]}
    with mock.patch.dict(os.environ, {"AIDW_E2E_LIGHTHOUSE_AUDIT_TEXT_CHARS": "7"}):
        summary = extract(report)
    assert (summary["performance"], summary["accessibility"]) == (50, 97), summary
    assert [a["id"] for a in summary["failing"]] == [f"a{i}" for i in range(6)], "the reducer cuts no audit"
    assert summary["failing"][0]["title"] == "x" * 7 and summary["failing"][2]["selector"] == "main > ", summary
    assert extract(report)["failing"][0]["title"] == "x" * 50, "an override never outlives itself"
    assert extract({}) == {"performance": None, "accessibility": None, "failing": []}


def _demo_caps() -> None:
    """The cap never cuts a blocking audit; touched-only audits block on a touched route and advise elsewhere."""
    from unittest import mock

    worse = [{"id": f"a{i}", "score": 0, "title": "t", "route": "/"} for i in range(5)]
    late = [*worse, {"id": "target-size", "score": 0.5, "title": "t", "route": "/"}]
    with mock.patch.dict(os.environ, {"AIDW_E2E_LIGHTHOUSE_FAILING_AUDITS_MAX": "2"}):
        assert [a["id"] for a in capped_audits(late)] == ["target-size", "a0"], capped_audits(late)
        three = [*late, {"id": "meta-viewport", "score": 0.5, "route": "/"}, {"id": "color-contrast", "score": 0.5, "route": "/"}]
        assert {a["id"] for a in capped_audits(three)} == {"target-size", "meta-viewport", "color-contrast"}, "all blocking kept"
        scored = {"performance": 100, "accessibility": 100, "failing_audits": capped_audits(late)}
        assert "blocking audit(s) failed: target-size on /" in lighthouse_below(scored, {"/"})[0]
    assert capped_audits(worse) == worse and len(capped_audits(worse * 4)) == settings.E2E_LIGHTHOUSE_FAILING_AUDITS_MAX
    audits = [{"id": "target-size", "score": 0, "route": "/polls/1", "title": "t"}, {"id": "target-size", "score": 0, "route": "/about", "title": "t"},
              {"id": "meta-viewport", "score": 0, "route": "/about", "title": "t"}, {"id": "color-contrast", "score": 0, "route": "/about", "title": "t"},
              {"id": "image-alt", "score": 0, "route": "/about", "title": "t"}]
    assert TOUCHED_ONLY_AUDITS <= settings.LIGHTHOUSE_BLOCKING_AUDITS, "scoped, never turned off"
    assert [(a["id"], a["route"]) for a in blocking_audits(audits, {"/polls/1"})] == [("target-size", "/polls/1"), ("color-contrast", "/about")]
    legacy: dict[str, Any] = {"performance": 100, "accessibility": 100, "failing_audits": audits[1:3]}
    assert lighthouse_below(legacy, {"/polls/1"}) == [], "an untouched route holds nothing up"
    assert legacy["advisory_audits"] == ["target-size on /about", "meta-viewport on /about"], legacy
    mine: dict[str, Any] = {"performance": 100, "accessibility": 100, "failing_audits": audits[:2]}
    assert lighthouse_below(mine, {"/polls/1"}) == ["blocking audit(s) failed: target-size on /polls/1"]
    assert mine["advisory_audits"] == ["target-size on /about"], mine
    low = {"performance": 40, "accessibility": 80, "failing_audits": []}
    assert lighthouse_below(low, set()) == ["accessibility 80 < 90"], "performance floor 0: disabled"
    with mock.patch.dict(os.environ, {"LIGHTHOUSE_PERF_MIN": "50"}):
        assert lighthouse_below(low, set()) == ["performance 40 < 50", "accessibility 80 < 90"]


def _demo_command() -> None:
    """The command (signed in through js/lighthouse.mjs, or the plain CLI) and the route selection."""
    report = "/work/lighthouse-1.json"
    signed = lighthouse_command("http://localhost:3000/orders", report, "apps/web/test-results/.auth/bo.json", "https://localhost:9400")
    assert "node /opt/ratifyr/appscan/js/lighthouse.mjs apps/web/test-results/.auth/bo.json https://localhost:9400 " in signed, signed
    assert signed.startswith("NODE_PATH=/opt/ratifyr/appscan/node/lib/node_modules timeout 150 node ") and "--chrome-flags" not in signed
    plain = lighthouse_command("http://localhost:3000/", report, None, "")
    assert plain == ("timeout 150 lighthouse http://localhost:3000/ --output-path=/work/lighthouse-1.json --output=json "
                     "--only-categories=performance,accessibility --quiet --chrome-flags='--headless --no-sandbox --disable-gpu' 2>&1"), plain
    for command in (signed, plain):
        assert "--only-categories=performance,accessibility" in command and "--output=json" in command, command
    every = ["/", "/orders", "/signin", "/logout", "/api/auth-config"]
    assert lighthouse_routes(every, ["/"], "test-results/.auth/bo.json", "https://localhost:9400") == ["/", "/orders"]
    assert lighthouse_routes(every, ["/"], None, "https://localhost:9400") == ["/"]
    assert lighthouse_routes(every, ["/"], None, "") == every


def _demo_run() -> None:
    """run_lighthouse: per-route scores, worst of routes, a blocking audit once per route, signed-in routes
    through the script, a signed-out session not measured, an unreadable report skipped (fail-open)."""
    report = {"categories": {"performance": {"score": 0.9}, "accessibility": {"score": 0.9}}, "audits": {
        "target-size": {"score": 0, "title": "t", "details": {"items": [{"node": {"selector": "a"}}]}},
        "image-alt": {"score": 0, "title": "i", "details": {"items": [{"node": {"selector": "img"}}]}}}}
    run = _Lighthouse(report)
    both = run_lighthouse(run, base="http://localhost:3000/", routes=["/a", "/b"], storage_states={"/b": "s/b.json"})
    assert both is not None and both["performance"] == 90 and set(both["per_route"]) == {"/a", "/b"}, both
    assert [(a["id"], a["route"]) for a in both["failing_audits"]] == [("target-size", "/a"), ("target-size", "/b"), ("image-alt", "/a")]
    assert " lighthouse http://localhost:3000/a " in run.calls[0] and "lighthouse.mjs s/b.json '' http://localhost:3000/b " in run.calls[1], run.calls
    gone = _Lighthouse(report, stdout="signed-out: http://localhost:9400/login")
    out = run_lighthouse(gone, base="http://localhost:3000", routes=["/admin"], storage_states={"/admin": "s.json"})
    assert out == {"performance": None, "accessibility": None, "per_route": {}, "failing_audits": [],
                   "not_measured": [{"route": "/admin", "reason": _SIGNED_OUT_REASON}]}, out
    assert run_lighthouse(_Lighthouse(None), base="http://localhost:3000", routes=["/"]) is None, "no report: fail-open"
    assert run_lighthouse(_Lighthouse({"audits": {"x": 5}}), base="http://localhost:3000", routes=["/"]) is None, "wrong shape"
    many = _Lighthouse(report)
    run_lighthouse(many, base="http://localhost:3000", routes=[f"/p{i}" for i in range(20)])
    assert len(many.calls) == settings.E2E_ROUTES_MAX


def _demo() -> None:
    """Self-check: the reducer, the caps and floors, the command and the run."""
    _demo_extract()
    _demo_caps()
    _demo_command()
    _demo_run()
    print("lighthouse self-check: ok")


if __name__ == "__main__":
    _demo()
