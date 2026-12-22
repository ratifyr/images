"""Badges for scan results, as shields.io endpoint JSON (https://shields.io/badges/endpoint-badge): one
status badge per scanner (passed, N gating, or incomplete) and one score badge per score, every one
labelled self-reported. codescan and appscan write them; ratifyr writes them for generated repos.

Self-check: `PYTHONPATH=src python -m ratifyr_report.badges`.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .report_text import round_half_up

SELF_REPORTED = "self-reported"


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


def write_badges(directory: str | Path, badges: Mapping[str, Mapping[str, Any]]) -> None:
    """Write each badge as `<name>.json` into `directory` (created when missing)."""
    d = Path(directory)
    d.mkdir(parents=True, exist_ok=True)
    for name, badge in badges.items():
        (d / f"{name}.json").write_text(json.dumps(badge) + "\n", encoding="utf-8")


def _demo() -> None:
    """Self-check: the colour floors, the three status cases, rounding, unmeasured, and the files."""
    import tempfile

    assert [score_color(s) for s in (100, 90, 89.9, 80, 70, 60, 40, 39)] == [
        "brightgreen", "brightgreen", "green", "green", "yellowgreen", "yellow", "orange", "red"]
    assert status_badge("codescan", 0, ["trivy", "osv"])["message"] == "incomplete (trivy, osv)"
    assert status_badge("codescan", 3, []) == endpoint("codescan", "3 gating · self-reported", "red")
    assert status_badge("appscan", 0, []) == endpoint("appscan", "passed · self-reported", "brightgreen")
    assert score_badge("health", 89.5) == endpoint("health", "90/100 · self-reported", "brightgreen")
    assert score_badge("health", None)["color"] == "lightgrey"
    with tempfile.TemporaryDirectory() as d:
        write_badges(Path(d) / "b", {"x": endpoint("x", "y", "red")})
        assert (Path(d) / "b" / "x.json").read_text(encoding="utf-8") == (
            '{"schemaVersion": 1, "label": "x", "message": "y", "color": "red"}\n')
    print("badges self-check: ok")


if __name__ == "__main__":
    _demo()
