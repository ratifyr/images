"""The report page every ratifyr scanner shares: the display helpers that make untrusted text safe, the
category view, evidence blocks, the circular score gauges, the Jinja environment with the shared templates
(templates/page.html.j2, templates/category.html.j2) and the standalone page with the Bancroftway lockup
and footer (DESIGN.md section 21). codescan's Code Health report, appscan's App Scan report and ratifyr's
Metrics Report all build on it; none keeps a copy.

Untrusted text (repo content, scanner output, HTTP responses) is cleaned, redacted and clipped here,
BEFORE escaping; Jinja's autoescape is the only escaping. Caps are code constants: the report's fixed
shape is a product decision.

The brand files (brand/) are Bancroftway's, outside the MIT grant (brand/NOTICE). Without them the page
renders unbranded: no lockup, no attribution, the product's plain name.

Self-check: `PYTHONPATH=src python -m ratifyr_report.page`.
"""

from __future__ import annotations

import base64
from collections.abc import Iterable, Mapping, Sequence
from html import escape
from importlib import resources
from typing import Any

from jinja2 import BaseLoader, ChoiceLoader, Environment, PackageLoader, StrictUndefined

from .redaction import redact_text
from .report_text import clean_text, clip, clip_middle, neutralize_github

LABEL_CHARS = 32  # category, row and context labels (code-built, clipped as defense)
ROW_VALUE_CHARS = 96  # the longest designed value: DAST's counts with all three notes
BASIS_CHARS = 100
CONTEXT_MAX = 3  # the category's own context lines; the caller's rows come after them
CONTEXT_VALUE_CHARS = 40
EVIDENCE_ROWS_MAX = 50  # per block table; the rest "+N more"
EVIDENCE_CELL_CHARS = 80  # a route, URL, path or rule (middle clip: both ends survive)
EVIDENCE_NOTE_CHARS = 200
PROJECT_CHARS = 100
GENERATED_CHARS = 32
# The issue table: the worst findings first, each slot clipped (the page goes to an assistant whole).
ISSUES_MAX = 15
ISSUE_PROBLEM_CHARS, ISSUE_WHERE_CHARS, ISSUE_FIX_CHARS = 100, 80, 140

STATUS = {"met": "met", "not_met": "not met", "not_measured": "not measured", "not_applicable": "n/a"}

# Score gauges: the arc's colour runs red (0) through amber (50) to green (100), from ratifyr's status
# tokens (danger, warning-soft, success).
GAUGE_STOPS = ((0, (0xB0, 0x1E, 0x3C)), (50, (0xE9, 0xB9, 0x49)), (100, (0x23, 0x7A, 0x4A)))
_GAUGE_R = 52
SEVERITY_ICON = {"critical": "\U0001F534", "high": "\U0001F7E0", "medium": "\U0001F7E1", "low": "\U0001F535", "info": "⚪"}
COMPANY = "Bancroftway Systems"
COMPANY_URL = "https://bancroftway.com"


# --- text --------------------------------------------------------------------------------------


def display_text(value: object, limit: int | None, *, middle: bool = False) -> str:
    """Untrusted text -> display text, in report_text's order: Unicode hygiene, secret redaction,
    @mention / #ref / closing-keyword neutralizing, then the grapheme-safe clip -- last, so the cap
    still holds after neutralizing adds its U+2060s, and before escaping, so a clip never splits an
    entity. `middle` keeps both ends (paths and locations: the file name and line survive).
    `limit=None` skips the clip, for text already clipped (the Code Health top issues, which
    codescan.scores.issue_text neutralizes before its clip too)."""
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


def evidence(title: str, summary: str, notes: list[str], head: list[str], code_cols: list[int],
             rows: list[list[str]]) -> dict[str, Any]:
    """One evidence block as displayed: title, summary, non-empty notes, table head, the code columns and
    the rows capped with a +N more tail."""
    return {"title": title, "summary": summary, "notes": [n for n in notes if n], "head": head, "code_cols": code_cols,
            "rows": {"items": rows[:EVIDENCE_ROWS_MAX], "more": max(0, len(rows) - EVIDENCE_ROWS_MAX)}}


def category_view(key: str, category: Mapping[str, Any], issues: dict[str, Any],
                  extra_context: Sequence[Mapping[str, str]] = ()) -> dict[str, Any]:
    """A category (ratifyr_report.scores.category) as displayed: every string cleaned and clipped; `issues`
    is its ready issue list. The context is the category's own lines (at most CONTEXT_MAX) followed by
    `extra_context` (already display text)."""
    context = [
        {"label": display_text(x.get("label"), LABEL_CHARS), "value": display_text(x.get("value"), CONTEXT_VALUE_CHARS)}
        for x in (category.get("context") or [])[:CONTEXT_MAX]
    ]
    context += [dict(x) for x in extra_context]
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
        "dast": None,  # ratifyr's App Health adds its DAST block
    }


# --- gauges ------------------------------------------------------------------------------------


def gauge_color(score: float) -> str:
    """The colour for a 0-100 score on the red-amber-green scale (GAUGE_STOPS), as #RRGGBB."""
    score = max(0.0, min(100.0, float(score)))
    for (lo, a), (hi, b) in zip(GAUGE_STOPS, GAUGE_STOPS[1:]):
        if score <= hi:
            t = (score - lo) / (hi - lo)
            return "#" + "".join(f"{round(x + (y - x) * t):02X}" for x, y in zip(a, b))
    return "#%02X%02X%02X" % GAUGE_STOPS[-1][1]


def gauges_html(items: Sequence[tuple[str, float | None]]) -> str:
    """The row of circular gauges at the top of a page, one per (label, score); None shows "n/a". Inline
    SVG with presentation attributes only (no script, no style attribute)."""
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


def model_gauges(model: Mapping[str, Any]) -> list[tuple[str, float | None]]:
    """The gauges of a page model (page.html.j2's): each score row, then each scored row of the main
    category; an unmeasured score is None."""
    items = [(s["label"], s["score"] if s["status"] == "measured" else None) for s in model["scores"]]
    items += [(row["label"], row["score"] if row["status"] == "measured" else None)
              for row in model["categories"][model["main"]]["rows"] if row.get("scored")]
    return items


def score_bar(score: object) -> str:
    """A 0-100 score as ten blocks, filled to the nearest ten."""
    filled = max(0, min(10, round(score / 10))) if isinstance(score, int | float) else 0
    return "█" * filled + "░" * (10 - filled)


# --- render ------------------------------------------------------------------------------------


def environment(*loaders: BaseLoader) -> Environment:
    """A report Jinja environment: the given loaders first, then the shared templates (so a scanner's or
    ratifyr's template can include category.html.j2); autoescaped, strict about undefined values,
    whitespace-trimmed, STATUS as a global. Build it once and keep it."""
    env = Environment(
        loader=ChoiceLoader([*loaders, PackageLoader("ratifyr_report", "templates")]),
        autoescape=True,  # explicit: select_autoescape would NOT escape a *.html.j2 file
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=False,
    )
    env.globals["STATUS"] = STATUS
    return env


def _brand_file(name: str) -> bytes | None:
    """One of the brand files, or None when the brand folder is gone (an unbranded copy)."""
    try:
        return (resources.files("ratifyr_report") / "brand" / name).read_bytes()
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
    (the gauges) between the header and the fragment."""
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


# --- self-check -------------------------------------------------------------------------------


def _demo() -> None:
    """Self-check: gauge colours and n/a, the score bar, the generic category view, evidence caps, the
    environment's shared templates, and the branded and unbranded shell."""
    from unittest.mock import patch

    assert (gauge_color(0), gauge_color(50), gauge_color(100), gauge_color(25)) == ("#B01E3C", "#E9B949", "#237A4A", "#CC6C42")
    assert 'aria-label="Security: n/a of 100"' in gauges_html([("Security", None)])
    assert gauges_html([("A", 80), ("B", 0)]).count('<div class="gauge">') == 2
    assert score_bar(54) == "█" * 5 + "░" * 5 and score_bar(None) == "░" * 10
    model = {"main": "x", "scores": [{"label": "X", "score": 70, "status": "measured"}],
             "categories": {"x": {"rows": [{"label": "R", "score": None, "status": "not_measured", "scored": True},
                                           {"label": "U", "score": 5, "status": "measured", "scored": False}]}}}
    assert model_gauges(model) == [("X", 70), ("R", None)]
    view = category_view("k", {"label": "@x", "context": [{"label": "a", "value": "b"}] * 5, "rows": [{"key": 1}]},
                         {"items": [], "more": 0}, [{"label": "c", "value": "d"}])
    assert len(view["context"]) == 4 and view["context"][-1] == {"label": "c", "value": "d"}, view
    assert view["label"] == "@⁠x" and view["rows"][0]["status"] == "not_measured" and view["status"] == "not_measured"
    block = evidence("T", "s", ["", "n"], ["h"], [0], [["r"]] * (EVIDENCE_ROWS_MAX + 2))
    assert block["notes"] == ["n"] and block["rows"]["more"] == 2
    assert capped(["a", "a", "", "b"], 1, 10) == {"items": ["a"], "more": 1} and count(True) is None and count(3) == 3
    assert environment().get_template("category.html.j2") is not None
    page = standalone_html("<h2>x</h2>", "ratifyr thing", home="https://h", links=[("L", "https://l")], year=2026)
    assert page.isascii() and "<p>ratifyr thing &#183; Built by Bancroftway Systems &#183; &#169; 2026</p>" in page
    with patch(f"{__name__}._brand_file", return_value=None):
        bare = standalone_html("<h2>x</h2>", "thing", home="https://h", links=[], year=2026, title="T")
        assert not branded()
    assert "<img" not in bare and "Bancroftway" not in bare and "<title>T &#183; thing</title>" in bare
    print("page self-check: ok")


if __name__ == "__main__":
    _demo()
