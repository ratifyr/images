"""The Code Health report: the report codescan writes (`codescan scan --format html`, the MCP `report`
tool) and the parts ratifyr's Metrics Report builds its Code Health section from -- the Code Health
issue list, the scan-policy block, the vulnerability-data row and the category view with them. The page
itself -- display helpers, gauges, templates, the branded shell -- is the shared ratifyr_report.page.
ratifyr imports these; it never keeps a copy.

Self-check: `python -m codescan.report`.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from typing import Any

from ratifyr_report import page
from ratifyr_report.cli import manifest_date
from ratifyr_report.page import (
    CONTEXT_VALUE_CHARS, EVIDENCE_CELL_CHARS, EVIDENCE_NOTE_CHARS, GENERATED_CHARS, ISSUE_FIX_CHARS,
    ISSUE_PROBLEM_CHARS, ISSUE_WHERE_CHARS, ISSUES_MAX, LABEL_CHARS, PROJECT_CHARS, SEVERITY_ICON, branded,
    count, display_code, display_plain, display_text, environment, evidence, gauges_html, model_gauges,
    score_bar, standalone_html,
)
from ratifyr_report.report_text import clean_text
from ratifyr_report.severity import SEVERITY_ORDER

from .findings import findings_view
from .scores import TOP_ISSUES, code_health_category, issue_text, scan_data_status, vulnerability_data_as_of

PRODUCT = "ratifyr codescan"
# The codescan release: the report names it, the MCP server announces it. A release also sets it in
# pyproject.toml and server.json (docs/MAINTAINING.md).
VERSION = "1.2.1"
# The image's manifest (built_at: the day this codescan image was built, with its vulnerability data).
MANIFEST = Path("/opt/ratifyr/codescan/manifest.json")
UNBRANDED_PRODUCT = "codescan"
HOME = "https://github.com/ratifyr/images/tree/main/codescan"
LINKS: tuple[tuple[str, str], ...] = (
    ("bancroftway.com", page.COMPANY_URL),
    ("Source", "https://github.com/ratifyr/images"),
    ("License (MIT)", "https://github.com/ratifyr/images/blob/main/LICENSE"),
)
MEASURED_NOTE = ("codescan measures the static parts of Code Health: security, complexity, duplication and "
                 "maintainability. Tests, acceptance criteria, accessibility and performance are not measured.")
POLICY_NOTE = "Declared in the scan policy file; secrets and critical findings are never scoped"
MORE_NOTE = "A codescan scan lists them all."


# --- the category ------------------------------------------------------------------------------


def code_health_issues(category: Mapping[str, Any] | None) -> dict[str, Any]:
    """Code Health's top issues as scores.code_health_category built and capped them: text hygiene
    only, no re-clip, no re-count. `[severity] title @ path:line` splits at the last " @ " so the
    location renders in <code>."""
    issues = (category or {}).get("issues") or {}
    items = []
    for raw in issues.get("items") or []:
        head, sep, tail = clean_text(raw).rpartition(" @ ")
        items.append({"text": display_text(head, None), "code": display_code(tail, None)} if sep
                     else {"text": display_text(raw, None), "code": ""})
    return {"items": items, "more": count(issues.get("more")) or 0}


def scan_policy_block(code_health: Mapping[str, Any], note: str = POLICY_NOTE) -> dict[str, Any] | None:
    """Code Health's scan policy evidence block: every declared scope, the number of findings it took out
    of the score, and why -- rendered whenever a policy exists, a zero count included, so a scoped score
    always reads as one. `note` says where the policy was declared. None = no policy."""
    scoped = [s for s in code_health.get("scoped") or [] if isinstance(s, dict)]
    if not scoped:
        return None
    removed = sum(count(s.get("count")) or 0 for s in scoped)
    return evidence(
        "Scan policy", f"{len(scoped)} declared scope(s) took {removed} finding(s) out of the score", [note],
        ["Tool", "Rule", "Under", "Removed", "Reason"], [0, 1, 2],
        [[display_code(s.get("tool"), LABEL_CHARS), display_code(s.get("rule_id"), EVIDENCE_CELL_CHARS),
          display_code(", ".join(str(p) for p in s.get("paths") or []) or "whole repository", EVIDENCE_CELL_CHARS),
          str(count(s.get("count")) or 0), display_text(s.get("reason"), EVIDENCE_NOTE_CHARS)]
         for s in scoped],
    )


def _when(generated_at: str) -> datetime:
    """The report's generated_at as a time; now when it does not parse."""
    try:
        return datetime.fromisoformat(generated_at.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return datetime.now(timezone.utc)


def build_date() -> str | None:
    """The day this codescan image was built (YYYY-MM-DD, from its manifest); None outside the image."""
    return manifest_date(MANIFEST)


def update_notice(built: str | None, now: datetime) -> str | None:
    """Past SCAN_DATA_MAX_AGE_DAYS, the line telling the user to update codescan; None otherwise."""
    status = scan_data_status(built, now)
    if not status or not status["notice"]:
        return None
    pull = " (docker pull ghcr.io/ratifyr/codescan)" if branded() else ""
    return (f"This codescan build is {status['age_days']} days old. Update it{pull} "
            "for the latest checks and vulnerability data.")


def issues_block(result: Mapping[str, Any]) -> dict[str, Any]:
    """The findings worst first (severity, then security before messy code, as findings_view orders them):
    a count per severity with its icon, the first ISSUES_MAX as rows, and how many more there are."""
    rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    rows = sorted(findings_view(result), key=lambda f: -rank.get(f["severity"], 0))
    counts = Counter(f["severity"] for f in rows)
    return {
        "counts": [{"icon": SEVERITY_ICON[s], "severity": s, "count": counts[s]} for s in reversed(SEVERITY_ORDER) if counts[s]],
        "rows": [{"severity": f"{SEVERITY_ICON.get(f['severity'], '')}\u00a0{display_plain(f['severity'], LABEL_CHARS)}",
                  "problem": display_text(f["problem"], ISSUE_PROBLEM_CHARS),
                  "where": display_code(f"{f['file']}:{f['line']}" if f["line"] else f["file"], ISSUE_WHERE_CHARS),
                  "fix": display_text(f["fix"].split(". ", 1)[0].rstrip(".") + ".", ISSUE_FIX_CHARS)}
                 for f in rows[:ISSUES_MAX]],
        "more": max(0, len(rows) - ISSUES_MAX),
    }


def scan_data_context(code_health: Mapping[str, Any], generated_at: str) -> list[dict[str, str]]:
    """The context row stating the vulnerability data's date -- and its age, once past
    SCAN_DATA_MAX_AGE_DAYS at the time the report was generated. [] when the scan recorded none."""
    status = scan_data_status(code_health.get("vulnerability_data_as_of"), _when(generated_at))
    if status is None:
        return []
    value = f"as of {status['as_of']}" + (f" ({status['age_days']} days old)" if status["notice"] else "")
    return [{"label": "Vulnerability data", "value": display_text(value, CONTEXT_VALUE_CHARS)}]


def category_view(key: str, category: Mapping[str, Any], issues: dict[str, Any], code_health: Mapping[str, Any] | None = None,
                  generated_at: str = "", extra_context: Sequence[Mapping[str, str]] = ()) -> dict[str, Any]:
    """ratifyr_report.page.category_view, with Code Health's context: for Code Health, `code_health` is the
    section the category came from, and after the caller's `extra_context` (already display text: what was
    scanned, with what) come the tools that failed and the vulnerability data. Without it, only the
    category's own context."""
    context: list[Mapping[str, str]] = []
    if code_health is not None:
        context += [dict(x) for x in extra_context]
        degraded = sorted(str(d) for d in code_health.get("degraded") or [])
        if degraded:
            context.append({"label": "Tools that failed", "value": display_text(", ".join(degraded), CONTEXT_VALUE_CHARS)})
        context += scan_data_context(code_health, generated_at)
    return page.category_view(key, category, issues, context)


# --- render ------------------------------------------------------------------------------------


@lru_cache(maxsize=1)
def _template() -> Any:
    """The shared report page template, built once."""
    return environment().get_template("page.html.j2")


# --- codescan's report -------------------------------------------------------------------------


def section_from_result(result: Mapping[str, Any]) -> dict[str, Any]:
    """A codescan result document (scan.scan) as the Code Health section a report reads: the category
    (scored as ratifyr scores it), the failed tools, the vulnerability data's date, the scan-policy rows
    and how many files were scanned."""
    findings = list(result.get("findings") or [])
    tools = list(result.get("tools") or [])
    top = [issue_text(SimpleNamespace(file=f.get("file") or "", line=f.get("line"), title=f.get("title"),
                                      rule_id=f.get("rule_id") or "", severity=f.get("severity") or ""))
           for f in findings[:TOP_ISSUES]]
    return {
        "category": code_health_category(result.get("health") or {}, result.get("metrics") or {}, top, len(findings), tools=tools),
        "degraded": sorted(t["name"] for t in tools if t.get("status") not in ("ok", "not_applicable")),
        "vulnerability_data_as_of": vulnerability_data_as_of(tools),
        "scoped": list(result.get("scoped") or []),
        "files": count((result.get("files") or {}).get("scanned")),
    }


def build_report(result: Mapping[str, Any], *, project: str, generated_at: str) -> dict[str, Any]:
    """codescan's report model (plain JSON) for one scan result: header, the score row, the Code Health
    category with its scan-policy block, and the note on what codescan measures."""
    section = section_from_result(result)
    view = category_view("code_health", section["category"], code_health_issues(section["category"]), code_health=section,
                         generated_at=generated_at)
    if (policy := scan_policy_block(section)) is not None:
        view["scan_policy"] = policy
    built = build_date()
    return {
        "title": "Code Health report",
        "main": "code_health",
        "header": {"project": display_code(project, PROJECT_CHARS), "files": section["files"] or 0,
                   "subject": f"{section['files'] or 0} files scanned",
                   "generated_at": display_plain(generated_at, GENERATED_CHARS),
                   "made_by": f"{PRODUCT if branded() else UNBRANDED_PRODUCT} {VERSION}" + (f", built {built}" if built else ""),
                   "update_notice": update_notice(built, _when(generated_at))},
        "scores": [{"label": view["label"], "score": view["score"], "status": view["status"], "basis": view["basis"],
                    "bar": score_bar(view["score"])}],
        "issues": {**issues_block(result), "more_note": MORE_NOTE},
        "categories": {"code_health": view},
        "measured_note": MEASURED_NOTE,
    }


def render_html(report: Mapping[str, Any]) -> str:
    """The report fragment for a model build_report made."""
    return str(_template().render(r=report))


def project_name(target: Path, mount: Path = Path("/src")) -> str:
    """The project's folder name for the report header: the mount's source folder when `target` is the
    container's mount point (read from /proc/self/mountinfo), else the folder's own name."""
    if target == mount.resolve():
        try:
            for line in Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines():
                fields = line.split()
                if len(fields) > 4 and fields[4] == str(mount):
                    source = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), fields[3])
                    return PurePosixPath(source).name or "project"
        except OSError:
            pass
    return target.name or "project"


def report_html(result: Mapping[str, Any], *, project: str = "project", now: datetime | None = None) -> str:
    """The whole codescan report page for one scan result: build_report, render_html, standalone_html."""
    when = now or datetime.now(timezone.utc)
    report = build_report(result, project=project, generated_at=when.strftime("%Y-%m-%dT%H:%M:%SZ"))
    product = PRODUCT if branded() else UNBRANDED_PRODUCT
    return standalone_html(render_html(report), product, home=HOME, links=LINKS, year=when.year,
                           banner=gauges_html(model_gauges(report)))


# --- self-check -------------------------------------------------------------------------------

_FRAGMENT_MAX = 18_000  # every slot at its cap with worst-case text (sized from the check below)
_PAGE_MAX = 34_000  # the fragment plus the stylesheet and both lockups; CJK text as character references.
# Under mcp_server.RESULT_CHARS: the report tool hands the page to the assistant whole.
_FRAGMENT_TAGS = frozenset({"h2", "h3", "table", "tr", "th", "td", "ul", "li", "b", "i", "code", "a", "details", "summary"})
_PAGE_TAGS = _FRAGMENT_TAGS | {"html", "head", "meta", "title", "style", "body", "header", "span", "img", "main", "footer", "p", "nav",
                               "div", "svg", "circle", "text"}


def _demo_result(text: str = "x", n: int = 3, *, scoped: Sequence[Mapping[str, Any]] = (), as_of: str = "2026-12-18") -> dict[str, Any]:
    """A scan result with `n` findings whose titles and paths carry `text`."""
    from .health import health_score

    tools = [{"name": t, "status": "ok", "db_version": None} for t in ("semgrep", "gitleaks", "lizard", "jscpd", "interrogate", "nosem")]
    tools.append({"name": "trivy", "status": "ok", "db_version": f"{as_of} 06:12:23 +0000 UTC"})
    metrics = {"complexity": {"mean_ccn": 2.0, "max_ccn": 9}, "duplication": {"percent": 1.5}}
    health = health_score(security_by_severity={"critical": 0, "high": n, "medium": 0, "low": 0, "info": 0}, security_measured=True,
                          maintainability_count=0, metrics=metrics, kloc=3.0, coverage_fraction=1.0)
    findings = [{"file": f"src/{text}/f{i}.py", "line": i, "title": f"{text} {i}", "message": f"{text} fix {i}", "rule_id": "r",
                 "severity": "high", "category": "sast", "finding_key": f"k{i}"} for i in range(n)]
    return {"tools": tools, "findings": findings, "health": health, "metrics": metrics, "scoped": list(scoped), "files": {"scanned": 42}}


_DEMO_NOW = datetime(2026, 12, 20, 9, 30, tzinfo=timezone.utc)


def _demo_digest() -> str:
    """The sha256 of one fixed report page: the smoke's hash-seed check (smoke_mcp) compares it across
    PYTHONHASHSEED values."""
    import hashlib

    scoped = [{"tool": "bandit", "rule_id": "B6*", "paths": ["agent", "tools"], "reason": "execs tools", "count": 4}]
    page = report_html(_demo_result("café 漢", 5, scoped=scoped), project="demo", now=_DEMO_NOW)
    return hashlib.sha256(page.encode("ascii")).hexdigest()


def _demo_bounds() -> None:
    """Every slot at its cap with worst-case text stays under the bounds, as pure ASCII; untrusted text is
    escaped in every slot and the page carries no tag but the allowed ones."""
    import re

    cjk_emoji = chr(0x6F22) + chr(0x5B57) + chr(0x1F642)
    for fill in ("&" * 600, "&\"'<>" * 120, cjk_emoji * 200):
        report = build_report(_demo_result(fill, 300), project=fill, generated_at="2026-12-20T09:30:00Z")
        fragment = render_html(report)
        assert len(fragment.encode("utf-8")) <= _FRAGMENT_MAX, (fill[:5], len(fragment.encode("utf-8")))
        page = report_html(_demo_result(fill, 300), project=fill, now=_DEMO_NOW)
        assert len(page) <= _PAGE_MAX and page.isascii(), (fill[:5], len(page))
    evil = "\"><img src=x onerror=alert(1)> javascript:alert(1) 'q' & <b>"
    page = report_html(_demo_result(evil, 3, scoped=[{"tool": evil, "rule_id": evil, "paths": [evil], "reason": evil, "count": 1}]),
                       project=evil, now=_DEMO_NOW)
    fragment = page.split("<main>\n", 1)[1].split("\n</main>", 1)[0]
    assert set(re.findall(r"</?([a-zA-Z0-9]+)", fragment)) <= _FRAGMENT_TAGS and "<img" not in fragment and "<b>" not in fragment.replace("<b>Scan policy</b>", "")
    assert set(re.findall(r"</?([a-zA-Z0-9]+)", page)) <= _PAGE_TAGS
    assert re.findall(r'<img src="([^"]{0,22})', page) == ["data:image/svg+xml;bas"] * 2, "only the two lockups, as data: URIs"
    assert "&lt;img src=x onerror=alert(1)&gt;" in fragment and "&#x27;q&#x27;" in fragment or "&#39;q&#39;" in fragment


def _demo() -> None:
    """Self-check: bounds and escaping, the branded and unbranded page, the issue list, the scan-policy block
    and the vulnerability-data row. (Hash-seed determinism starts interpreters: the L1 smoke checks it.)"""
    _demo_bounds()
    page = _demo_page()
    _demo_issues()
    _demo_unbranded()
    _demo_policy(page)
    _demo_data_rows()
    print("report self-check: ok")


def _demo_page() -> str:
    """The branded page: title, footer, build date and update notice, gauges, the issue table; returns it."""
    from unittest.mock import patch

    page = report_html(_demo_result("x", 5), project="demo", now=_DEMO_NOW)
    assert page.isascii() and "<title>Code Health report &#183; ratifyr codescan &#8212; Bancroftway Systems</title>" in page, page[:600]
    assert "<p>ratifyr codescan &#183; Built by Bancroftway Systems &#183; &#169; 2026</p>" in page
    assert '<span class="wordmark">ratifyr codescan</span>' in page and 'alt="Bancroftway Systems"' in page
    assert "<li><code>demo</code> &#183; 42 files scanned &#183; generated 2026-12-20T09:30:00Z by ratifyr codescan " + VERSION in page
    with patch(f"{__name__}.build_date", return_value="2026-12-19"):
        fresh = report_html(_demo_result("x", 1), project="demo", now=_DEMO_NOW)
    assert f"by ratifyr codescan {VERSION}, built 2026-12-19</li>" in fresh and "codescan build is" not in fresh
    with patch(f"{__name__}.build_date", return_value="2026-12-01"):
        old = report_html(_demo_result("x", 1), project="demo", now=_DEMO_NOW)
    assert ("<li>This codescan build is 19 days old. Update it (docker pull ghcr.io/ratifyr/codescan) "
            "for the latest checks and vulnerability data.</li>") in old, old
    assert update_notice("2026-12-13", _DEMO_NOW) is None and update_notice(None, _DEMO_NOW) is None
    assert "<td>Code Health</td><td>&#9608;" in page and MEASURED_NOTE in page and score_bar(54) == "\u2588" * 5 + "\u2591" * 5
    assert page.index('<div class="gauges">') < page.index("<main>") and page.count('<div class="gauge">') == 5
    for label in ("Code Health", "Security", "Complexity", "Duplication", "Maintainability"):
        assert f'aria-label="{label}: ' in page and f"<span>{label}</span>" in page, label
    assert "<li>&#128992; 5 high</li>" in page and "<h3>Fix these first</h3>" in page
    assert "<tr><td>&#128992;&#160;high</td><td>x 0 at <code>src/x/f0.py</code></td><td>x fix 0.</td></tr>" in page, page
    assert "<tr><td>&#128992;&#160;high</td><td>x 1 at <code>src/x/f1.py:1</code></td><td>x fix 1.</td></tr>" in page
    assert page.count("[high] x") == 0, "the issue table replaces the category's short issue list"
    return page


def _demo_issues() -> None:
    """The issue table: no GitHub mention or link, the first sentence of a fix, the cap, and none."""
    ping = {**_demo_result("x", 1), "findings": [{**_demo_result("x", 1)["findings"][0], "title": "@octocat fixes #12",
                                                  "message": "closes #7. More."}]}
    rows = issues_block(ping)["rows"]
    assert "@\u2060octocat" in rows[0]["problem"] and "#\u206012" in rows[0]["problem"], rows  # no GitHub mention or link
    assert "\u2060" in rows[0]["fix"] and "More" not in rows[0]["fix"], rows
    many = report_html(_demo_result("x", ISSUES_MAX + 4), now=_DEMO_NOW)
    assert many.count("<tr><td>&#128992;&#160;high</td>") == ISSUES_MAX and "<li>+4 more. A codescan scan lists them all.</li>" in many
    assert "<li>No open issues</li>" in report_html(_demo_result("x", 0), now=_DEMO_NOW)


def _demo_unbranded() -> None:
    """Without the brand files: no image, no Bancroftway, the plain name."""
    from unittest.mock import patch

    from ratifyr_report import page as page_module

    with patch.object(page_module, "_brand_file", return_value=None):
        bare = report_html(_demo_result("x", 1), project="demo", now=_DEMO_NOW)
    assert "<img" not in bare and "Bancroftway" not in bare and '<span class="wordmark">codescan</span>' in bare
    assert "<title>Code Health report &#183; codescan</title>" in bare


def _demo_policy(page: str) -> None:
    """The scan-policy block: every scope with its count, whole-repository scopes, none without a policy."""
    scoped = [{"tool": "bandit", "rule_id": "B6*", "paths": ["agent"], "reason": "the agent execs tools", "count": 45},
              {"tool": "eslint-security", "rule_id": "security/detect-object-injection", "paths": [], "reason": "tooling", "count": 0}]
    html = report_html(_demo_result("x", 1, scoped=scoped), now=_DEMO_NOW)
    assert "<summary><b>Scan policy</b>: 2 declared scope(s) took 45 finding(s) out of the score</summary>" in html
    assert "<tr><td><code>bandit</code></td><td><code>B6*</code></td><td><code>agent</code></td><td>45</td><td>the agent execs tools</td></tr>" in html
    assert "<td><code>whole repository</code></td><td>0</td>" in html and "Scan policy" not in page


def _demo_data_rows() -> None:
    """The vulnerability-data row, with its age once old; no row when the tool that records it failed."""
    from unittest.mock import patch

    from . import settings as workflow_config

    with patch.object(workflow_config, "SCAN_DATA_MAX_AGE_DAYS", 14):
        assert "<li>Vulnerability data: as of 2026-12-18</li>" in report_html(_demo_result(), now=_DEMO_NOW)
        assert "<li>Vulnerability data: as of 2026-11-01 (49 days old)</li>" in report_html(_demo_result(as_of="2026-11-01"), now=_DEMO_NOW)
    failed = {**_demo_result(), "tools": [{"name": "trivy", "status": "failed", "db_version": None}]}
    html = report_html(failed, now=_DEMO_NOW)
    assert "<li>Tools that failed: trivy</li>" in html and "Vulnerability data" not in html


if __name__ == "__main__":
    _demo()
