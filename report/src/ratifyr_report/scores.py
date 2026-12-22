"""Report categories: rows, their weighted blend, the status and the one-line basis. Shared by codescan's
Code Health, appscan's App Scan and ratifyr's App Health and Framework categories, so every report scores
the same way. Pure: no I/O, no clock; the caller passes the weights.

Row status vocabulary:
  * measured        -- a real number.
  * not_applicable  -- does not apply by design (nothing to measure). Its weight is redistributed over
                       the measured rows.
  * not_measured    -- required, but the measurement is missing (a tool failed). It makes the whole
                       category "not measured": breaking a measurement can never raise a score.

Self-check: `PYTHONPATH=src python -m ratifyr_report.scores`.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .report_text import round_half_up

Row = dict  # {"key","label","value": str,"score": int|None,"status","scored": bool}
Category = dict  # {"key","label","score","status","basis","rows","issues": {"items","more"},"context"}

MEASURED = "measured"
NOT_MEASURED = "not_measured"
NOT_APPLICABLE = "not_applicable"

NOT_MEASURED_TEXT = "not measured"
NOT_APPLICABLE_TEXT = "n/a"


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


def _demo() -> None:
    """Self-check: n/a redistributes, a scored not_measured row voids the score, unscored rows never count,
    the basis line, and the issue count."""
    rows = [row("a", "A", "", 80, MEASURED), row("b", "B", "n/a", None, NOT_APPLICABLE), row("c", "C", "", 10, MEASURED, scored=False)]
    assert score_category(rows, {"a": 1.0, "b": 9.0, "c": 9.0}) == (80, MEASURED)
    assert score_category([*rows, row("d", "D", "", None, NOT_MEASURED)], {"a": 1.0})[1] == NOT_MEASURED
    assert score_category([rows[1]], {"b": 1.0}) == (None, NOT_APPLICABLE)
    assert score_category(rows, {"a": 0.0}) == (None, NOT_MEASURED), "every applicable weight 0"
    assert basis(NOT_MEASURED, [row("d", "Dup", "", None, NOT_MEASURED)], "x") == "Not measured: Dup could not be measured"
    assert basis(NOT_APPLICABLE, rows, "x") == "Nothing to score" and basis(MEASURED, rows, "x") == "x"
    cat = category("k", "K", rows, {"a": 1.0}, "m", multiplier=0.5, issues=["i"], total_issues=4)
    assert cat["issues"] == {"items": ["i"], "more": 3} and cat["score"] == 40, cat
    assert clamped(100.5) == 100 and clamped(-3) == 0 and clamped(54.5) == 55
    print("scores self-check: ok")


if __name__ == "__main__":
    _demo()
