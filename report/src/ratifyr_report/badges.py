"""Badges for scan results, as shields.io endpoint JSON (https://shields.io/badges/endpoint-badge) and as
the same badge drawn in SVG: one status badge per scanner (passed, N gating, or incomplete) and one score
badge per score, every one labelled self-reported. codescan and appscan write them; ratifyr writes them for
generated repos. The SVG is for private repositories: shields.io cannot read their files, while GitHub shows
an image committed to the repository to everyone who may read it. A copy that carries the brand files puts
the Bancroftway mark (brand/mark-mono-white.svg) at the left of every badge; an unbranded copy draws plain
badges, as the page renders without its lockup.

Self-check: `PYTHONPATH=src python -m ratifyr_report.badges`.
"""

from __future__ import annotations

import html
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .page import _brand_file
from .report_text import round_half_up

SELF_REPORTED = "self-reported"
# shields.io's named colours (the ones score_color and status_badge use), as hex.
COLORS = {"brightgreen": "#4c1", "green": "#97ca00", "yellowgreen": "#a4a61d", "yellow": "#dfb317",
          "orange": "#fe7d37", "red": "#e05d44", "lightgrey": "#9f9f9f"}
# Verdana 11px advance widths, as shields.io measures badge text: the narrow and wide characters by name,
# every other one by kind. ponytail: a coarse table; shields' full width table if a badge's text ever clips.
_WIDTHS = {" ": 3.9, "f": 3.9, "i": 3.1, "j": 3.4, "l": 3.1, "r": 4.7, "t": 4.3, ".": 4.0, ",": 4.0, ":": 4.0,
           ";": 4.0, "'": 4.0, "!": 4.0, "|": 4.0, "(": 4.0, ")": 4.0, "[": 4.0, "]": 4.0, "/": 4.9,
           "m": 10.7, "w": 8.9, "M": 9.9, "W": 11.0, "@": 11.0, "%": 12.0}
# The mark on the grey label: the white Bay Badge (owner's pick, 2026-12-22), 14 px at 5 px from the left edge,
# with 3 px before the label text.
LOGO_FILE, _LOGO_SIZE, _LOGO_ROOM = "mark-mono-white.svg", 14, 17


def score_color(score: float) -> str:
    """shields.io colour for a 0-100 score."""
    for floor, color in ((90, "brightgreen"), (80, "green"), (70, "yellowgreen"), (60, "yellow"), (40, "orange")):
        if score >= floor:
            return color
    return "red"


def endpoint(label: str, message: str, color: str) -> dict[str, Any]:
    """One shields endpoint badge."""
    return {"schemaVersion": 1, "label": label, "message": message, "color": color}


def status_badge(label: str, gating: int, degraded: Sequence[str]) -> dict[str, Any]:
    """A scanner's badge: incomplete (the tools that failed), N gating, or passed."""
    if degraded:
        return endpoint(label, f"incomplete ({', '.join(degraded)})", "lightgrey")
    if gating:
        return endpoint(label, f"{gating} gating · {SELF_REPORTED}", "red")
    return endpoint(label, f"passed · {SELF_REPORTED}", "brightgreen")


def score_badge(label: str, score: float | None) -> dict[str, Any]:
    """A 0-100 score's badge, rounded half-up as the report's rows are; None is a grey 'unmeasured'."""
    if score is None:
        return endpoint(label, f"unmeasured · {SELF_REPORTED}", "lightgrey")
    value = round_half_up(score)
    return endpoint(label, f"{value}/100 · {SELF_REPORTED}", score_color(value))


def _text_width(text: str) -> float:
    """The text's width in Verdana 11px."""
    return sum(_WIDTHS.get(c) or (7.0 if c.isdigit() else 7.5 if c.isupper() else 6.6) for c in text)


def _xml(text: str) -> str:
    """XML text in pure ASCII: markup escaped, anything else as a character reference."""
    return html.escape(text).encode("ascii", "xmlcharrefreplace").decode("ascii")


def logo_svg() -> str | None:
    """The brand mark as an SVG document, or None in an unbranded copy (the brand folder is gone)."""
    raw = _brand_file(LOGO_FILE)
    return raw.decode("ascii").strip() if raw is not None else None


def svg_badge(badge: Mapping[str, Any]) -> str:
    """An endpoint badge drawn as shields.io draws it (flat: the label on grey, the message on its colour),
    with the brand mark inline at the left of the label when this copy carries it. Inline elements, not a
    data: image: GitHub serves a repository's SVG with `default-src 'none'`, which would block one."""
    label, message = str(badge["label"]), str(badge["message"])
    color = COLORS.get(str(badge.get("color")), COLORS["lightgrey"])
    logo = logo_svg()
    room = _LOGO_ROOM if logo else 0
    lw, mw = round(_text_width(label)) + 10 + room, round(_text_width(message)) + 10
    w, title, lab, msg = lw + mw, _xml(f"{label}: {message}"), _xml(label), _xml(message)
    texts = "".join(f'<text x="{x:g}" y="15" fill="#010101" fill-opacity=".3">{s}</text><text x="{x:g}" y="14">{s}</text>'
                    for x, s in ((room + (lw - room) / 2, lab), (lw + mw / 2, msg)))
    mark = (f'<svg x="5" y="3" width="{_LOGO_SIZE}" height="{_LOGO_SIZE}" viewBox="0 0 512 512">'
            f'{logo[logo.index(">") + 1:logo.rindex("</svg>")]}</svg>') if logo else ""
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="20" role="img" aria-label="{title}">'
            f'<title>{title}</title><linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" '
            f'stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient><clipPath id="r"><rect width="{w}" '
            f'height="20" rx="3" fill="#fff"/></clipPath><g clip-path="url(#r)"><rect width="{lw}" height="20" fill="#555"/>'
            f'<rect x="{lw}" width="{mw}" height="20" fill="{color}"/><rect width="{w}" height="20" fill="url(#s)"/></g>{mark}'
            f'<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">'
            f"{texts}</g></svg>\n")


def write_badges(directory: str | Path, badges: Mapping[str, Mapping[str, Any]]) -> None:
    """Write each badge as `<name>.json` and `<name>.svg` into `directory` (created when missing). A branded
    copy gives the JSON the mark as shields.io's `logoSvg`, so shields draws it too."""
    d = Path(directory)
    d.mkdir(parents=True, exist_ok=True)
    logo = logo_svg()
    for name, badge in badges.items():
        (d / f"{name}.json").write_text(json.dumps({**badge, **({"logoSvg": logo} if logo else {})}) + "\n",
                                        encoding="utf-8")
        (d / f"{name}.svg").write_text(svg_badge(badge), encoding="ascii")


def _balanced(markup: str) -> bool:
    """True when every element in this module's own SVG output closes in order (a well-formedness check
    without an XML parser)."""
    from html.parser import HTMLParser

    stack: list[str] = []
    ok = [True]

    class _Tags(HTMLParser):
        """Matches each end tag against the open ones."""

        def handle_starttag(self, tag: str, attrs: Any) -> None:
            """An open tag."""
            stack.append(tag)

        def handle_startendtag(self, tag: str, attrs: Any) -> None:
            """A self-closing tag: nothing to match."""

        def handle_endtag(self, tag: str) -> None:
            """An end tag must close the innermost open one."""
            ok[0] = ok[0] and bool(stack) and stack.pop() == tag

    _Tags().feed(markup)
    return ok[0] and not stack


def _demo() -> None:
    """Self-check: the colour floors, the three status cases, rounding, unmeasured, the SVG, and the files."""
    import re
    import tempfile
    from unittest.mock import patch

    assert [score_color(s) for s in (100, 90, 89.9, 80, 70, 60, 40, 39)] == [
        "brightgreen", "brightgreen", "green", "green", "yellowgreen", "yellow", "orange", "red"]
    assert status_badge("codescan", 0, ["trivy", "osv"])["message"] == "incomplete (trivy, osv)"
    assert status_badge("codescan", 3, []) == endpoint("codescan", "3 gating · self-reported", "red")
    assert status_badge("appscan", 0, []) == endpoint("appscan", "passed · self-reported", "brightgreen")
    assert score_badge("health", 89.5) == endpoint("health", "90/100 · self-reported", "brightgreen")
    assert score_badge("health", None)["color"] == "lightgrey"
    unbranded = patch(f"{__name__}._brand_file", return_value=None)
    with tempfile.TemporaryDirectory() as d:
        with unbranded:
            write_badges(Path(d) / "b", {"x": endpoint("x", "y", "red")})
            assert (Path(d) / "b" / "x.json").read_text(encoding="utf-8") == (
                '{"schemaVersion": 1, "label": "x", "message": "y", "color": "red"}\n')
            assert (Path(d) / "b" / "x.svg").read_text(encoding="ascii") == svg_badge(endpoint("x", "y", "red"))
        if logo_svg():  # a branded copy (the repo and the image): the mark in both files
            write_badges(Path(d) / "c", {"x": endpoint("x", "y", "red")})
            assert json.loads((Path(d) / "c" / "x.json").read_text(encoding="utf-8"))["logoSvg"] == logo_svg()
            assert '<svg x="5" y="3" width="14"' in (Path(d) / "c" / "x.svg").read_text(encoding="ascii")
    with unbranded:
        svg = svg_badge(score_badge("code health", 87))
        assert "viewBox" not in svg
    assert svg.isascii() and "87/100 &#183; self-reported" in svg and 'fill="#97ca00"' in svg
    assert re.match(r'<svg [^>]*width="212"', svg) and _balanced(svg)  # 64.1 + 127.8 px of text, 5 px padding each side
    if logo_svg():
        marked = svg_badge(score_badge("code health", 87))  # 17 px more label: the mark and its gap
        assert re.match(r'<svg [^>]*width="229"', marked) and marked.isascii() and _balanced(marked)
        assert '<text x="54" y="14">code health</text>' in marked  # mark 5-19 px, text from 22 px: 22 + 64 / 2
    evil = svg_badge(endpoint("<script>", 'a"&b', "chartreuse"))  # repo text never becomes markup; unknown colour grey
    assert "<script>" not in evil and "&lt;script&gt;" in evil and "a&quot;&amp;b" in evil and COLORS["lightgrey"] in evil
    assert _balanced(evil) and not _balanced("<g><text></g>")
    print("badges self-check: ok")


if __name__ == "__main__":
    _demo()
