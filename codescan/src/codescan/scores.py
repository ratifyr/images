"""Report categories and the Code Health one. ratifyr imports this module: its App Health and Framework
categories are built with the same row, blend and basis rules, and its Metrics Report renders the Code
Health category built here. Pure: no I/O, no clock. Every weight is read live from settings at the point
of use.

Row status vocabulary:
  * measured        -- a real number.
  * not_applicable  -- does not apply by design (nothing to measure). Its weight is redistributed over
                       the measured rows.
  * not_measured    -- required, but the measurement is missing (a tool failed). It makes the whole
                       category "not measured": breaking a measurement can never raise a score.

Self-check: `python -m codescan.scores`.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from datetime import date, datetime
from typing import Any, Protocol

from . import settings as workflow_config
from .health import SECURITY_GRADING_CATEGORIES
from .redaction import redact_text
from .report_text import clean_text, clip, clip_middle, neutralize_github, round_half_up

Row = dict  # {"key","label","value": str,"score": int|None,"status","scored": bool}
Category = dict  # {"key","label","score","status","basis","rows","issues": {"items","more"},"context"}

MEASURED = "measured"
NOT_MEASURED = "not_measured"
NOT_APPLICABLE = "not_applicable"

NOT_MEASURED_TEXT = "not measured"
NOT_APPLICABLE_TEXT = "n/a"

# Code Health's fixed rows (key, label, scored), in display order. A row is never omitted: the builder
# emits exactly these, and a report renders them as "not measured" when the category is missing.
CODE_HEALTH_ROWS: tuple[tuple[str, str, bool], ...] = (
    ("security", "Security", True), ("complexity", "Complexity", True),
    ("duplication", "Duplication", True), ("maintainability", "Maintainability", True),
)

# lizard's own rule id (core.parse_lizard): its findings score in Complexity, not Maintainability.
COMPLEXITY_RULE_ID = "high-cyclomatic-complexity"

# The top-issue list's shape: code constants, like every other cap of the report. A report renders
# `category.issues` as given; it must not re-cap them differently.
TOP_ISSUES = 3
ISSUE_CHARS = 120
ISSUE_LOCATION_CHARS = 60


def row(key: str, label: str, value: str, score: int | None, status: str, *, scored: bool = True) -> Row:
    """One scored row of a category: its key, label, displayed value, 0-100 score, status and whether it counts."""
    return {"key": key, "label": label, "value": value, "score": score, "status": status, "scored": scored}


def clamped(value: float) -> int:
    """A raw score rounded half-up and clamped to 0..100."""
    return max(0, min(100, round_half_up(value)))


def blend(rows: Sequence[Row], weights: Mapping[str, float]) -> tuple[float | None, str]:
    """Weighted mean of the measured scored rows' integers, weights renormalized over them."""
    scored = [r for r in rows if r["scored"]]
    if any(r["status"] == NOT_MEASURED for r in scored):
        return None, NOT_MEASURED
    measured = [r for r in scored if r["status"] == MEASURED]
    if not measured:
        return None, NOT_APPLICABLE
    used = {r["key"]: max(float(weights.get(r["key"]) or 0.0), 0.0) for r in measured}
    total = sum(used.values())
    if total <= 0:
        return None, NOT_MEASURED  # every applicable weight set to 0: nothing defensible to report
    return sum(r["score"] * used[r["key"]] for r in measured) / total, MEASURED


def score_category(rows: list[Row], weights: Mapping[str, float]) -> tuple[int | None, str]:
    """(score, status). not_applicable rows redistribute; a scored not_measured row makes the score
    None/"not_measured"; all rows not_applicable gives None/"not_applicable". ROUND_HALF_UP."""
    raw, status = blend(rows, weights)
    return (None if raw is None else clamped(raw)), status


def basis(status: str, rows: Sequence[Row], measured_text: str) -> str:
    """The category's one-line basis: which scored rows could not be measured, 'Nothing to score', or
    `measured_text` when it was measured."""
    if status == NOT_MEASURED:
        missing = [r["label"] for r in rows if r["scored"] and r["status"] == NOT_MEASURED]
        return "Not measured: " + ", ".join(missing) + " could not be measured"
    if status == NOT_APPLICABLE:
        return "Nothing to score"
    return measured_text


def category(
    key: str, label: str, rows: list[Row], weights: Mapping[str, float], measured_text: str,
    *, multiplier: float = 1.0, issues: Sequence[str] = (), total_issues: int = 0,
    context: Sequence[dict[str, str]] = (),
) -> Category:
    """A report category: the weighted blend of its rows (times `multiplier`, clamped), its status and basis,
    the rows, the first issues with a count of the rest, and context lines."""
    raw, status = blend(rows, weights)
    return {
        "key": key, "label": label,
        "score": None if raw is None else clamped(raw * multiplier),
        "status": status,
        "basis": basis(status, rows, measured_text),
        "rows": rows,
        "issues": {"items": list(issues), "more": max(total_issues - len(issues), 0)},
        "context": list(context),
    }


# --- Code Health -------------------------------------------------------------------------------


def _code_health_nothing_to_scan(key: str, sub: float | None, feeders: Sequence[str], fraction: Any,
                                 status_by_tool: dict[Any, Any]) -> bool:
    """Whether an unscored Code Health row is not_applicable (its tools ran cleanly and found nothing to
    measure) rather than not_measured. A number with a failed feeder misses its input; health_score
    leaves Security None when no security tool applied (fraction stays 1.0) or when fewer than half of
    them completed (fraction < 0.5)."""
    if sub is not None:
        return False  # a feeding tool failed: the number misses its input
    if key == "security":
        return isinstance(fraction, (int, float)) and fraction >= 0.5
    return all(status_by_tool.get(t) in ("ok", "not_applicable") for t in feeders)


def _code_health_rows(subscores: dict[str, Any], values: dict[str, str], degraded: set[Any], fraction: Any,
                      status_by_tool: dict[Any, Any]) -> list[Row]:
    """The four Code Health rows in order: measured when the subscore exists and no feeding tool is
    degraded, else not_applicable or not_measured (_code_health_nothing_to_scan)."""
    rows: list[Row] = []
    for key, label, feeders in (
        ("security", "Security", ()),
        ("complexity", "Complexity", ("lizard",)),
        ("duplication", "Duplication", ("jscpd",)),
        ("maintainability", "Maintainability", ("interrogate", "nosem")),
    ):
        sub = subscores.get(key)
        if sub is not None and not degraded.intersection(feeders):
            rows.append(row(key, label, values[key], clamped(sub), MEASURED))
            continue
        nothing_to_scan = _code_health_nothing_to_scan(key, sub, feeders, fraction, status_by_tool)
        status = NOT_APPLICABLE if nothing_to_scan else NOT_MEASURED
        rows.append(row(key, label, NOT_APPLICABLE_TEXT if nothing_to_scan else NOT_MEASURED_TEXT, None, status))
    return rows


def code_health_category(
    health: Mapping[str, Any], metrics: Mapping[str, Any], top_issues: list[str], total_issues: int,
    *, tools: Sequence[Mapping[str, Any]] = (),
) -> Category:
    """Security, Complexity, Duplication and Maintainability from `health.health_score(...)` run over the
    Code Health finding set, renormalized HEALTH_WEIGHT_* over these four rows, times the security-tool
    coverage multiplier (whole score; the Security row shows the raw density score). Coverage,
    dependencies, accessibility, performance and acceptance-criteria rows are not part of it.

    Each row knows the tools that feed it. A row with a feeding tool in the scan's degraded set
    (status not ok/not_applicable) is not_measured even when health_score still computed a number:
    Maintainability without interrogate's docstring blend would otherwise score HIGHER. Security has no
    feeder here. scc's kloc only relieves a large app: health_score floors kloc (max(kloc or 0, min)),
    so a missing kloc scores exactly like the smallest app and can only lower Security, never raise it.
    The security scanners are not its feeders either: partial security-tool coverage is the whole-score
    multiplier, and under 50% health_score leaves Security None.
    A None subscore is not_applicable only when the tools behind it ran cleanly and found nothing to
    measure (`tools`: the scan's [{name, status}]); otherwise it is not_measured. Empty `tools` is
    fail-closed: every None is not_measured."""
    subscores = health.get("subscores") or {}
    basis_text = health.get("basis") or {}
    status_by_tool = {t.get("name"): t.get("status") for t in tools}
    degraded = {name for name, status in status_by_tool.items() if status not in ("ok", "not_applicable")}
    complexity = metrics.get("complexity") or {}
    duplication = metrics.get("duplication") or {}
    values = {
        "security": basis_text.get("security") or "",
        "complexity": f"mean CCN {complexity.get('mean_ccn')}, max {complexity.get('max_ccn')}",
        "duplication": f"{duplication.get('percent')}% duplicated",
        "maintainability": basis_text.get("maintainability") or "",
    }
    rows = _code_health_rows(subscores, values, degraded, health.get("coverage_fraction"), status_by_tool)
    multiplier = float(health.get("coverage_multiplier") or 1.0)
    weights = {
        "security": workflow_config.HEALTH_WEIGHT_SECURITY,
        "complexity": workflow_config.HEALTH_WEIGHT_COMPLEXITY,
        "duplication": workflow_config.HEALTH_WEIGHT_DUPLICATION,
        "maintainability": workflow_config.HEALTH_WEIGHT_MAINTAINABILITY,
    }
    measured = sum(1 for r in rows if r["status"] == MEASURED)
    return category(
        "code_health", "Code Health", rows, weights,
        f"Weighted mean of {measured} rows x security-tool coverage factor {multiplier:.2f}",
        multiplier=multiplier, issues=top_issues, total_issues=total_issues,
    )


def code_health_row(finding: Mapping[str, Any]) -> str | None:
    """Which Code Health row a normalized finding dict counts against -- the same split health_score
    scores: lizard -> Complexity, duplication -> Duplication, the rest of maintainability (docstring
    coverage included) -> Maintainability, graded security categories -> Security. None for anything
    outside the four rows."""
    if finding.get("rule_id") == COMPLEXITY_RULE_ID:
        return "complexity"
    kind = finding.get("category")
    if kind == "duplication":
        return "duplication"
    if kind == "maintainability":
        return "maintainability"
    if kind in SECURITY_GRADING_CATEGORIES:
        return "security"
    return None


class IssueSource(Protocol):
    """What issue_text reads from a finding (a sarif.Finding, or any object with these fields)."""

    @property
    def file(self) -> str:
        """The repo-relative path."""

    @property
    def line(self) -> int | None:
        """The line, if the scanner gave one."""

    @property
    def title(self) -> str | None:
        """The scanner's short title, if any."""

    @property
    def rule_id(self) -> str:
        """The scanner's rule id."""

    @property
    def severity(self) -> str:
        """The normalized severity."""


def issue_text(finding: IssueSource) -> str:
    """`[severity] title @ path:line`, neutralized then clipped (report_text's order); the title gives
    way first, so the middle-clipped location (file name and line) always survives."""
    path = clean_text(finding.file)
    location = clip_middle(f"{path}:{finding.line}" if finding.line is not None else path, ISSUE_LOCATION_CHARS)
    title = neutralize_github(redact_text(clean_text(finding.title or finding.rule_id)))
    head, tail = f"[{finding.severity}] ", (f" @ {location}" if location else "")
    return head + clip(title, max(ISSUE_CHARS - len(head) - len(tail), 1)) + tail


# --- vulnerability data ------------------------------------------------------------------------


def vulnerability_data_as_of(tools: Sequence[Mapping[str, Any]]) -> str | None:
    """The date (YYYY-MM-DD) of the vulnerability data a scan used: trivy's advisory DB UpdatedAt,
    which every scan records as its db_version. None when the scan recorded none. Pure."""
    raw = next((str(t.get("db_version")) for t in tools if t.get("name") == "trivy" and t.get("db_version")), "")
    match = re.match(r"\d{4}-\d{2}-\d{2}", raw.strip())
    return match.group(0) if match else None


def scan_data_status(as_of: str | None, now: datetime) -> dict[str, Any] | None:
    """What a report says about that data's age: {as_of, age_days, stamp, notice}, the notice
    ({tone, text}) only past SCAN_DATA_MAX_AGE_DAYS. None without a date. Pure."""
    if not as_of:
        return None
    age = (now.date() - date.fromisoformat(as_of)).days
    stale = age > int(workflow_config.SCAN_DATA_MAX_AGE_DAYS)
    return {
        "as_of": as_of, "age_days": age, "stamp": f"vulnerability data as of {as_of}",
        "notice": {"tone": "warn", "text": f"vulnerability data is {age} days old"} if stale else None,
    }


# --- self-check -------------------------------------------------------------------------------


def _demo_golden() -> tuple[list[dict[str, str]], dict[str, Any], dict[str, int]]:
    """The golden blazor and nextjs runs' numbers reproduce exactly; returns their tools, metrics and the
    zero severity tally."""
    from .health import health_score

    # Golden fixture: blazor run e3a7dd24: 0 findings, every security tool ok (bandit n/a), 2.19 kloc,
    # mean CCN 1.34 / max 11, 0.0% duplication, interrogate n/a.
    tools = [{"name": n, "status": "ok"} for n in ("semgrep", "trivy", "gitleaks", "osv-scanner", "checkov",
                                                    "eslint-security", "lizard", "jscpd", "scc", "syft")]
    tools += [{"name": "bandit", "status": "not_applicable"}, {"name": "interrogate", "status": "not_applicable"}]
    metrics: dict[str, Any] = {"complexity": {"mean_ccn": 1.34, "max_ccn": 11}, "duplication": {"percent": 0.0},
                               "size": {"languages": [{"name": "C#", "code": 2190}]}}
    by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    blz = code_health_category(health_score(security_by_severity=by_sev, security_measured=True, maintainability_count=0,
                                            metrics=metrics, kloc=2.19, coverage_fraction=1.0), metrics, [], 0, tools=tools)
    assert (blz["score"], blz["status"]) == (100, MEASURED), blz
    assert [(r["key"], r["label"], r["scored"]) for r in blz["rows"]] == list(CODE_HEALTH_ROWS)
    assert all(r["score"] == 100 for r in blz["rows"]), blz["rows"]
    # Golden fixture: nextjs run 922d30c1: one low eslint finding (0.5 risk units, 2.17 kloc -> Security
    # 98.0), mean CCN 1.24 / max 10. (0.40*98 + 0.06*100 + 0.04*100 + 0.04*100) / 0.54 = 98.52 -> 99.
    nx_metrics = {"complexity": {"mean_ccn": 1.24, "max_ccn": 10}, "duplication": {"percent": 0.0}}
    nx_health = health_score(security_by_severity={**by_sev, "low": 1}, security_measured=True, maintainability_count=0,
                             metrics=nx_metrics, kloc=2.17, coverage_fraction=1.0)
    issue = "[low] sonarjs/no-nested-conditional @ apps/web/src/components/Header.tsx:7"
    nx = code_health_category(nx_health, nx_metrics, [issue], 1, tools=tools)
    assert nx["rows"][0]["score"] == 98 and nx["score"] == 99, nx
    assert nx["issues"] == {"items": [issue], "more": 0}
    return tools, metrics, by_sev


def _demo_not_measured(tools: list[dict[str, str]], metrics: dict[str, Any], by_sev: dict[str, int]) -> None:
    """The coverage multiplier, not measured vs n/a, failed feeding tools never raising the score, and scc
    never feeding Security."""
    from .health import health_score

    def code(sev: dict[str, int] = by_sev, *, fraction: float = 1.0, measured: bool = True, maint: int = 0,
             m: dict[str, Any] = metrics, kloc: float | None = 2.19, t: Sequence[Mapping[str, Any]] = tools) -> Category:
        """The Code Health category for these inputs."""
        health = health_score(security_by_severity=sev, security_measured=measured, maintainability_count=maint,
                              metrics=m, kloc=kloc, coverage_fraction=fraction)
        return code_health_category(health, m, [], 0, tools=t)

    # 6 of 7 security tools ok -> sqrt(6/7) = 0.9258 -> 92.58 -> 93; Security shows the raw density score.
    partial = code(fraction=6 / 7)
    assert partial["rows"][0]["score"] == 100 and partial["score"] == 93, partial
    no_cx = {"duplication": {"percent": 0.0}}
    failed = [t if t["name"] != "lizard" else {"name": "lizard", "status": "failed"} for t in tools]
    assert code(m=no_cx, t=failed)["status"] == NOT_MEASURED
    assert code(m=no_cx, t=())["status"] == NOT_MEASURED, "no tool list is fail-closed"
    clean_empty = code(m=no_cx)
    assert clean_empty["status"] == MEASURED and clean_empty["rows"][1]["status"] == NOT_APPLICABLE
    assert code(fraction=0.4)["rows"][0]["status"] == NOT_MEASURED  # < 50% of security tools completed
    assert code(measured=False)["rows"][0]["status"] == NOT_APPLICABLE  # no security tool applied
    # A failed feeding tool never raises the score: interrogate ok scores 97; failed (no docstring %) or a
    # failed nosem makes the category not measured, never 100.
    py_tools = [t if t["name"] != "interrogate" else {"name": "interrogate", "status": "ok"} for t in tools]
    py_tools.append({"name": "nosem", "status": "ok"})
    documented = {**metrics, "documentation": {"python_docstring_coverage_percent": 20.0}}
    ok = code(maint=2, m=documented, t=py_tools)
    assert (ok["score"], ok["status"]) == (97, MEASURED), ok
    for broken in ("interrogate", "nosem"):
        lost = code(maint=2, m=metrics if broken == "interrogate" else documented,
                    t=[t if t["name"] != broken else {"name": broken, "status": "failed"} for t in py_tools])
        assert (lost["score"], lost["status"]) == (None, NOT_MEASURED), (broken, lost)
        assert lost["rows"][3]["status"] == NOT_MEASURED and lost["rows"][3]["value"] == NOT_MEASURED_TEXT, lost["rows"][3]
    # scc is no Security feeder: a missing kloc scores like the smallest app, never better.
    risky = {**by_sev, "high": 2, "medium": 3}
    no_scc = code(risky, maint=2, m=documented, kloc=None,
                  t=[t if t["name"] != "scc" else {"name": "scc", "status": "failed"} for t in py_tools])
    small = code(risky, maint=2, m=documented, t=py_tools)
    assert (no_scc["score"], no_scc["rows"][0]["score"], no_scc["status"]) == (small["score"], small["rows"][0]["score"], MEASURED)
    assert code(risky, maint=2, m=documented, kloc=40.0, t=py_tools)["rows"][0]["score"] > no_scc["rows"][0]["score"]


def _demo() -> None:
    """Self-check: the golden categories, not measured vs n/a, the generic blend, issue_text, code_health_row
    and the vulnerability-data date and age."""
    from dataclasses import replace
    from datetime import timezone
    from unittest.mock import patch

    from .sarif import Finding

    _demo_not_measured(*_demo_golden())
    # The generic blend: n/a redistributes, a scored not_measured row voids the score, unscored rows never count.
    rows = [row("a", "A", "", 80, MEASURED), row("b", "B", "n/a", None, NOT_APPLICABLE), row("c", "C", "", 10, MEASURED, scored=False)]
    assert score_category(rows, {"a": 1.0, "b": 9.0, "c": 9.0}) == (80, MEASURED)
    assert score_category([*rows, row("d", "D", "", None, NOT_MEASURED)], {"a": 1.0})[1] == NOT_MEASURED
    assert score_category([rows[1]], {"b": 1.0}) == (None, NOT_APPLICABLE)
    assert score_category(rows, {"a": 0.0}) == (None, NOT_MEASURED), "every applicable weight 0"
    assert basis(NOT_MEASURED, [row("d", "Dup", "", None, NOT_MEASURED)], "x") == "Not measured: Dup could not be measured"
    assert category("k", "K", rows, {"a": 1.0}, "m", multiplier=0.5, issues=["i"], total_issues=4)["issues"] == {"items": ["i"], "more": 3}
    # issue_text: the location survives a long title or path; neutralized before the clip.
    f = Finding(finding_key="k", tool="semgrep", rule_id="r", severity="high", raw_severity="ERROR", file="src/a.ts",
                line=3, message="m", title="t")
    assert issue_text(f) == "[high] t @ src/a.ts:3", issue_text(f)
    text = issue_text(replace(f, file="apps/" + "deep/" * 40 + "file.ts", line=12))
    assert len(text) <= ISSUE_CHARS and text.endswith("file.ts:12"), text
    text = issue_text(replace(f, title="@a #1 " * 30))
    assert len(text) <= ISSUE_CHARS and "⁠" in text, text
    assert issue_text(replace(f, title="", line=None)) == "[high] r @ src/a.ts"
    assert [code_health_row({"rule_id": COMPLEXITY_RULE_ID}), code_health_row({"category": "duplication"}),
            code_health_row({"category": "secret"}), code_health_row({"category": "license"})] == [
        "complexity", "duplication", "security", None]
    # The data date and its age notice.
    assert vulnerability_data_as_of([{"name": "osv-scanner", "db_version": "x"},
                                     {"name": "trivy", "db_version": "2026-11-20 06:12:23.1 +0000 UTC"}]) == "2026-11-20"
    assert vulnerability_data_as_of([{"name": "trivy", "db_version": None}]) is None
    now = datetime(2026, 12, 10, 9, tzinfo=timezone.utc)
    with patch.object(workflow_config, "SCAN_DATA_MAX_AGE_DAYS", 14):
        assert scan_data_status("2026-12-01", now) == {
            "as_of": "2026-12-01", "age_days": 9, "stamp": "vulnerability data as of 2026-12-01", "notice": None}
        assert (scan_data_status("2026-11-20", now) or {})["notice"] == {"tone": "warn", "text": "vulnerability data is 20 days old"}
        assert (scan_data_status("2026-11-26", now) or {})["notice"] is None, "exactly the limit is not past it"
    assert scan_data_status(None, now) is None
    print("scores self-check: ok")


if __name__ == "__main__":
    _demo()
