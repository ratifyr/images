"""The Code Health report: the report codescan writes (`codescan scan --format html`, the MCP `report`
tool) and the parts ratifyr's Metrics Report builds its Code Health section from -- the display helpers,
the category view, the scan-policy block, the vulnerability-data row, the category template
(templates/category.html.j2) and the standalone page with the Bancroftway lockup and footer (DESIGN.md
section 21). ratifyr imports these; it never keeps a copy.

Untrusted text (repo content, scanner output) is cleaned, redacted and clipped here, BEFORE escaping;
Jinja's autoescape is the only escaping. Caps are code constants: the report's fixed shape is a product
decision, and the size bound the self-check proves holds only for these values.

The brand files (brand/) are Bancroftway's, outside the MIT grant (brand/NOTICE). Without them the page
renders unbranded: no lockup, no attribution, product "codescan".

Self-check: `python -m codescan.report`.
"""

from __future__ import annotations

import base64
import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from datetime import date, datetime, timezone
from functools import lru_cache
from html import escape
from importlib import resources
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from typing import Any

from jinja2 import BaseLoader, ChoiceLoader, Environment, PackageLoader, StrictUndefined

from .findings import findings_view
from .redaction import redact_text
from .report_text import clean_text, clip, clip_middle, neutralize_github
from .scores import TOP_ISSUES, code_health_category, issue_text, scan_data_status, vulnerability_data_as_of
from .severity import SEVERITY_ORDER

LABEL_CHARS = 32  # category, row and context labels (code-built, clipped as defense)
ROW_VALUE_CHARS = 96  # the longest designed value: DAST's counts with all three notes (ratifyr)
BASIS_CHARS = 100
CONTEXT_MAX = 3  # the category's own context lines; the scan's rows come after them
CONTEXT_VALUE_CHARS = 40
EVIDENCE_ROWS_MAX = 50  # per block table; the rest "+N more"
EVIDENCE_CELL_CHARS = 80  # a route, URL, path or rule (middle clip: both ends survive)
EVIDENCE_NOTE_CHARS = 200
PROJECT_CHARS = 100
GENERATED_CHARS = 32

STATUS = {"met": "met", "not_met": "not met", "not_measured": "not measured", "not_applicable": "n/a"}

PRODUCT = "ratifyr codescan"
# The codescan release: the report names it, the MCP server announces it. A release also sets it in
# pyproject.toml and server.json (docs/MAINTAINING.md).
VERSION = "1.0.4"
# The image's manifest (built_at: the day this codescan image was built, with its vulnerability data).
MANIFEST = Path("/opt/ratifyr/codescan/manifest.json")
# The issue table: the worst findings first, each slot clipped (the page goes to the assistant whole).
ISSUES_MAX = 15
ISSUE_PROBLEM_CHARS, ISSUE_WHERE_CHARS, ISSUE_FIX_CHARS = 100, 80, 140
# Score gauges: the arc's colour runs red (0) through amber (50) to green (100), from ratifyr's status
# tokens (danger, warning-soft, success).
GAUGE_STOPS = ((0, (0xB0, 0x1E, 0x3C)), (50, (0xE9, 0xB9, 0x49)), (100, (0x23, 0x7A, 0x4A)))
_GAUGE_R = 52
SEVERITY_ICON = {"critical": "\U0001F534", "high": "\U0001F7E0", "medium": "\U0001F7E1", "low": "\U0001F535", "info": "\u26AA"}
UNBRANDED_PRODUCT = "codescan"
COMPANY = "Bancroftway Systems"
COMPANY_URL = "https://bancroftway.com"
HOME = "https://github.com/ratifyr/images/tree/main/codescan"
LINKS: tuple[tuple[str, str], ...] = (
    ("bancroftway.com", COMPANY_URL),
    ("Source", "https://github.com/ratifyr/images"),
    ("License (MIT)", "https://github.com/ratifyr/images/blob/main/LICENSE"),
)
MEASURED_NOTE = ("codescan measures the static parts of Code Health: security, complexity, duplication and "
                 "maintainability. Tests, acceptance criteria, accessibility and performance are not measured.")
POLICY_NOTE = "Declared in the scan policy file; secrets and critical findings are never scoped"


# --- text --------------------------------------------------------------------------------------


def display_text(value: object, limit: int | None, *, middle: bool = False) -> str:
    """Untrusted text -> display text, in report_text's order: Unicode hygiene, secret redaction,
    @mention / #ref / closing-keyword neutralizing, then the grapheme-safe clip -- last, so the cap
    still holds after neutralizing adds its U+2060s, and before escaping, so a clip never splits an
    entity. `middle` keeps both ends (paths and locations: the file name and line survive).
    `limit=None` skips the clip, for text already clipped (the Code Health top issues, which
    scores.issue_text neutralizes before its clip too)."""
    s = neutralize_github(redact_text(clean_text(value)))
    if limit is not None:
        s = clip_middle(s, limit) if middle else clip(s, limit)
    return s


def display_code(value: object, limit: int | None) -> str:
    """An untrusted identifier shown inside <code> (a path, location, test or route): hygiene,
    redaction and a middle clip. Not neutralized: GitHub links no mention or issue reference inside
    <code>, and a U+2060 there would break a copied path."""
    s = redact_text(clean_text(value))
    return s if limit is None else clip_middle(s, limit)


def display_plain(value: object, limit: int, *, middle: bool = False) -> str:
    """Trusted identifiers (owner, repo, branch, sha): hygiene and clip only. Redaction would eat a
    40-hex sha; neutralizing is pointless inside <code>."""
    s = clean_text(value)
    return clip_middle(s, limit) if middle else clip(s, limit)


def capped(values: Iterable[object] | None, max_items: int, chars: int, *, code: bool = False) -> dict[str, Any]:
    """The first `max_items` distinct non-empty display texts and a count of the rest. `code=True`:
    identifiers rendered in <code> (display_code: middle clip, never neutralized)."""
    texts = (display_code(v, chars) if code else display_text(v, chars) for v in (values or []))
    items = [t for t in dict.fromkeys(texts) if t]
    return {"items": items[:max_items], "more": max(0, len(items) - max_items)}


def count(value: object) -> int | None:
    """The value when it is a non-negative int (a bool is not), else None."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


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


def evidence(title: str, summary: str, notes: list[str], head: list[str], code_cols: list[int],
             rows: list[list[str]]) -> dict[str, Any]:
    """One evidence block as displayed: title, summary, non-empty notes, table head, the code columns and
    the rows capped with a +N more tail."""
    return {"title": title, "summary": summary, "notes": [n for n in notes if n], "head": head, "code_cols": code_cols,
            "rows": {"items": rows[:EVIDENCE_ROWS_MAX], "more": max(0, len(rows) - EVIDENCE_ROWS_MAX)}}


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
    try:
        return date.fromisoformat(str(json.loads(MANIFEST.read_text(encoding="utf-8"))["built_at"])[:10]).isoformat()
    except (OSError, ValueError, KeyError, TypeError):
        return None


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


def gauge_color(score: float) -> str:
    """The colour for a 0-100 score on the red-amber-green scale (GAUGE_STOPS), as #RRGGBB."""
    score = max(0.0, min(100.0, float(score)))
    for (lo, a), (hi, b) in zip(GAUGE_STOPS, GAUGE_STOPS[1:]):
        if score <= hi:
            t = (score - lo) / (hi - lo)
            return "#" + "".join(f"{round(x + (y - x) * t):02X}" for x, y in zip(a, b))
    return "#%02X%02X%02X" % GAUGE_STOPS[-1][1]


def gauges_html(model: Mapping[str, Any]) -> str:
    """The row of circular gauges at the top of the page: the Code Health score, then each scored leg
    (Security, Complexity, Duplication, Maintainability), from build_report's model. Inline SVG with
    presentation attributes only (no script, no style attribute); an unmeasured score shows "n/a"."""
    items = [(s["label"], s["score"] if s["status"] == "measured" else None) for s in model["scores"]]
    items += [(row["label"], row["score"] if row["status"] == "measured" else None)
              for row in model["categories"]["code_health"]["rows"] if row.get("scored")]
    circ = 2 * 3.141592653589793 * _GAUGE_R
    out = []
    for label, score in items:
        shown = "n/a" if score is None else str(round(score))
        arc = "" if not score else (
            f'<circle cx="60" cy="60" r="{_GAUGE_R}" fill="none" stroke="{gauge_color(score)}" stroke-width="12" '
            f'stroke-linecap="round" stroke-dasharray="{circ * min(score, 100) / 100:.1f} {circ:.1f}" transform="rotate(-90 60 60)"/>')
        out.append(
            f'<div class="gauge"><svg viewBox="0 0 120 120" width="96" height="96" role="img" '
            f'aria-label="{escape(str(label))}: {shown} of 100">'
            f'<circle cx="60" cy="60" r="{_GAUGE_R}" fill="none" stroke="#E5E0D5" stroke-width="12"/>{arc}'
            f'<text x="60" y="70" text-anchor="middle" font-size="30" font-weight="700" fill="#1A2332">{shown}</text>'
            f"</svg><span>{escape(str(label))}</span></div>")
    return f'<div class="gauges">{"".join(out)}</div>\n'


def score_bar(score: object) -> str:
    """A 0-100 score as ten blocks, filled to the nearest ten."""
    filled = max(0, min(10, round(score / 10))) if isinstance(score, int | float) else 0
    return "\u2588" * filled + "\u2591" * (10 - filled)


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
    """A category (scores.category) as displayed: every string cleaned and clipped; `issues` is its ready
    issue list (code_health_issues, or the caller's own). For Code Health, `code_health` is the section
    the category came from: after the category's own context and the caller's `extra_context` (already
    display text: what was scanned, with what) come the tools that failed and the vulnerability data."""
    context = [
        {"label": display_text(x.get("label"), LABEL_CHARS), "value": display_text(x.get("value"), CONTEXT_VALUE_CHARS)}
        for x in (category.get("context") or [])[:CONTEXT_MAX]
    ]
    if code_health is not None:
        context += [dict(x) for x in extra_context]
        degraded = sorted(str(d) for d in code_health.get("degraded") or [])
        if degraded:
            context.append({"label": "Tools that failed", "value": display_text(", ".join(degraded), CONTEXT_VALUE_CHARS)})
        context += scan_data_context(code_health, generated_at)
    return {
        "key": key,
        "label": display_text(category.get("label"), LABEL_CHARS),
        "score": category.get("score"),
        "status": category.get("status") or "not_measured",
        "basis": display_text(category.get("basis"), BASIS_CHARS),
        "rows": [
            {
                "key": str(row.get("key")),
                "label": display_text(row.get("label"), LABEL_CHARS),
                "value": display_text(row.get("value"), ROW_VALUE_CHARS),
                "score": row.get("score"),
                "status": row.get("status") or "not_measured",
                "scored": bool(row.get("scored", True)),
            }
            for row in category.get("rows") or []
        ],
        "issues": issues,
        "context": context,
        "dast": None,  # ratifyr's App Health adds its DAST block; no Code Health category has one
    }


# --- render ------------------------------------------------------------------------------------


def environment(*loaders: BaseLoader) -> Environment:
    """A report Jinja environment: the given loaders first, then codescan's templates (so ratifyr's
    template can include category.html.j2); autoescaped, strict about undefined values,
    whitespace-trimmed, STATUS as a global. Build it once and keep it."""
    env = Environment(
        loader=ChoiceLoader([*loaders, PackageLoader("codescan", "templates")]),
        autoescape=True,  # explicit: select_autoescape would NOT escape a *.html.j2 file
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=False,
    )
    env.globals["STATUS"] = STATUS
    return env


@lru_cache(maxsize=1)
def _template() -> Any:
    """codescan's own report template, built once."""
    return environment().get_template("report.html.j2")


def _brand_file(name: str) -> bytes | None:
    """One of the brand files, or None when the brand folder is gone (an unbranded copy)."""
    try:
        return (resources.files("codescan") / "brand" / name).read_bytes()
    except (FileNotFoundError, NotADirectoryError):
        return None


def _data_uri(svg: bytes) -> str:
    """An SVG as a data: URI (the page's CSP allows images from data: only)."""
    return "data:image/svg+xml;base64," + base64.b64encode(svg).decode("ascii")


def branded() -> bool:
    """Whether this copy carries the brand files (both lockups)."""
    return _brand_file("lockup-light.svg") is not None and _brand_file("lockup-dark.svg") is not None


CSP = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
# DESIGN.md: light only, Fog canvas, Ink text, Ember-deep links (the text-safe Ember), Mist hairlines,
# system fonts. The header and footer follow section 21; the fragment inside is styled by tag only.
CSS = (
    ":root{color-scheme:light}"
    "body{margin:0;background:#F6F3EC;color:#1A2332;"
    "font:14px/1.5 -apple-system,BlinkMacSystemFont,'Segoe UI','Noto Sans',Helvetica,Arial,sans-serif}"
    ".top{display:flex;align-items:center;gap:1rem;padding:0.25rem 1.25rem;border-bottom:1px solid #B9B3A6}"
    ".brand{display:flex;align-items:center;gap:1rem;margin-left:-1.125rem;color:#1A2332;text-decoration:none}"
    ".crop{display:flex;height:2.75rem;overflow:hidden}.crop img{height:4rem;margin-top:-0.625rem}"
    ".divider{width:1px;height:2rem;background:rgba(185,179,166,0.6)}"
    ".wordmark{font-size:1rem;font-weight:600;letter-spacing:-0.02em;line-height:1}"
    "main{padding:16px 20px;max-width:64rem}"
    ".gauges{display:flex;flex-wrap:wrap;gap:12px 32px;padding:16px 20px;border-bottom:1px solid #B9B3A6;background:#FFFFFF}"
    ".gauge{display:flex;flex-direction:column;align-items:center;gap:2px;font-weight:600;font-size:13px}"
    "h2{font-size:20px;margin:0 0 8px}"
    "h3{font-size:16px;margin:20px 0 6px;padding:0 0 4px 8px;border-bottom:1px solid #B9B3A6;border-left:3px solid #B5431F}"
    "table{border-collapse:collapse;margin:6px 0;width:100%;background:#FFFFFF}"
    "th,td{border:1px solid #B9B3A6;padding:4px 8px;text-align:left;vertical-align:top}"
    "th{font-weight:600;background:#ECE7DC}tr:nth-child(even) td{background:#FBF9F4}ul{margin:4px 0;padding-left:20px}"
    "code{background:#FFFFFF;border:1px solid #E5E0D5;padding:1px 4px;border-radius:4px;font-size:12px;overflow-wrap:anywhere}"
    "a{color:#B5431F}details{margin:12px 0}summary{cursor:pointer;font-weight:600}"
    "footer{display:flex;flex-wrap:wrap;align-items:center;gap:0.5rem 2rem;margin-top:24px;padding:6px 20px;"
    "background:#1A2332;color:rgba(246,243,236,0.7)}"
    "footer img{height:2rem}footer a{color:rgba(246,243,236,0.7)}footer nav{display:flex;gap:1.5rem}"
)


def standalone_html(fragment: str, product: str, *, home: str, links: Sequence[tuple[str, str]], year: int,
                    title: str = "Code Health report", banner: str = "") -> str:
    """A report fragment in a self-contained page: a CSP that allows no script, no network and no form,
    the Bancroftway lockup and the product wordmark top-left, and the attribution footer (DESIGN.md
    section 21: "<product> · Built by Bancroftway Systems · © <year>", with `links`). Unbranded copy:
    the wordmark and fragment only. Pure ASCII (anything else as a character reference), so a shell
    redirect in any encoding writes a file every browser reads correctly. `banner`: trusted page HTML
    (codescan's gauges) between the header and the fragment."""
    light, dark = _brand_file("lockup-light.svg"), _brand_file("lockup-dark.svg")
    if light is not None and dark is not None:
        top = (f'<header class="top"><a class="brand" href="{escape(home)}"><span class="crop">'
               f'<img src="{_data_uri(light)}" alt="{COMPANY}" width="240" height="64"></span>'
               f'<span class="divider"></span><span class="wordmark">{escape(product)}</span></a></header>\n')
        nav = "".join(f'<a href="{escape(href)}">{escape(label)}</a>' for label, href in links)
        bottom = (f'<footer><a href="{COMPANY_URL}"><img src="{_data_uri(dark)}" alt="{COMPANY}" width="120" height="32"></a>'
                  f"<p>{escape(product)} · Built by {COMPANY} · © {year}</p><nav>{nav}</nav></footer>\n")
        page_title = f"{title} · {product} — {COMPANY}"
    else:
        top = f'<header class="top"><span class="wordmark">{escape(product)}</span></header>\n'
        bottom, page_title = "", f"{title} · {product}"
    page = (
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        f"<meta http-equiv=\"Content-Security-Policy\" content=\"{CSP}\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        f"<title>{escape(page_title)}</title>\n<style>{CSS}</style>\n</head>\n<body>\n"
        f"{top}{banner}<main>\n{fragment}\n</main>\n{bottom}</body>\n</html>\n"
    )
    return page.encode("ascii", "xmlcharrefreplace").decode("ascii")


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
        "header": {"project": display_code(project, PROJECT_CHARS), "files": section["files"] or 0,
                   "generated_at": display_plain(generated_at, GENERATED_CHARS),
                   "made_by": f"{PRODUCT if branded() else UNBRANDED_PRODUCT} {VERSION}" + (f", built {built}" if built else ""),
                   "update_notice": update_notice(built, _when(generated_at))},
        "scores": [{"label": view["label"], "score": view["score"], "status": view["status"], "basis": view["basis"],
                    "bar": score_bar(view["score"])}],
        "issues": issues_block(result),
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
    return standalone_html(render_html(report), product, home=HOME, links=LINKS, year=when.year, banner=gauges_html(report))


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
    from unittest.mock import patch

    from . import settings as workflow_config

    _demo_bounds()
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
    assert (gauge_color(0), gauge_color(50), gauge_color(100), gauge_color(25)) == ("#B01E3C", "#E9B949", "#237A4A", "#CC6C42")
    assert "aria-label=\"Security: n/a of 100\"" in gauges_html({"scores": [], "categories": {"code_health": {"rows": [
        {"label": "Security", "score": None, "status": "not_measured", "scored": True}]}}})
    assert "<li>&#128992; 5 high</li>" in page and "<h3>Fix these first</h3>" in page
    assert "<tr><td>&#128992;&#160;high</td><td>x 0 at <code>src/x/f0.py</code></td><td>x fix 0.</td></tr>" in page, page
    assert "<tr><td>&#128992;&#160;high</td><td>x 1 at <code>src/x/f1.py:1</code></td><td>x fix 1.</td></tr>" in page
    assert page.count("[high] x") == 0, "the issue table replaces the category's short issue list"
    ping = {**_demo_result("x", 1), "findings": [{**_demo_result("x", 1)["findings"][0], "title": "@octocat fixes #12",
                                                  "message": "closes #7. More."}]}
    rows = issues_block(ping)["rows"]
    assert "@\u2060octocat" in rows[0]["problem"] and "#\u206012" in rows[0]["problem"], rows  # no GitHub mention or link
    assert "\u2060" in rows[0]["fix"] and "More" not in rows[0]["fix"], rows
    many = report_html(_demo_result("x", ISSUES_MAX + 4), now=_DEMO_NOW)
    assert many.count("<tr><td>&#128992;&#160;high</td>") == ISSUES_MAX and "<li>+4 more. A codescan scan lists them all.</li>" in many
    assert "<li>No open issues</li>" in report_html(_demo_result("x", 0), now=_DEMO_NOW)
    with patch(f"{__name__}._brand_file", return_value=None):
        bare = report_html(_demo_result("x", 1), project="demo", now=_DEMO_NOW)
    assert "<img" not in bare and "Bancroftway" not in bare and '<span class="wordmark">codescan</span>' in bare
    assert "<title>Code Health report &#183; codescan</title>" in bare
    scoped = [{"tool": "bandit", "rule_id": "B6*", "paths": ["agent"], "reason": "the agent execs tools", "count": 45},
              {"tool": "eslint-security", "rule_id": "security/detect-object-injection", "paths": [], "reason": "tooling", "count": 0}]
    html = report_html(_demo_result("x", 1, scoped=scoped), now=_DEMO_NOW)
    assert "<summary><b>Scan policy</b>: 2 declared scope(s) took 45 finding(s) out of the score</summary>" in html
    assert "<tr><td><code>bandit</code></td><td><code>B6*</code></td><td><code>agent</code></td><td>45</td><td>the agent execs tools</td></tr>" in html
    assert "<td><code>whole repository</code></td><td>0</td>" in html and "Scan policy" not in page
    with patch.object(workflow_config, "SCAN_DATA_MAX_AGE_DAYS", 14):
        assert "<li>Vulnerability data: as of 2026-12-18</li>" in report_html(_demo_result(), now=_DEMO_NOW)
        assert "<li>Vulnerability data: as of 2026-11-01 (49 days old)</li>" in report_html(_demo_result(as_of="2026-11-01"), now=_DEMO_NOW)
    failed = {**_demo_result(), "tools": [{"name": "trivy", "status": "failed", "db_version": None}]}
    html = report_html(failed, now=_DEMO_NOW)
    assert "<li>Tools that failed: trivy</li>" in html and "Vulnerability data" not in html
    print("report self-check: ok")


if __name__ == "__main__":
    _demo()
