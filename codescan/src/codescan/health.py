"""Code Health scoring, COPIED verbatim from ai-dev-workflow `agent/src/repo_scan.py` at commit da263604
(health_score, its subscore helpers, the tallies and their constants), so a codescan health score is the
number ratifyr's own report computes for the same scan. Every definition below is byte-identical to the
source; only these imports and `measure()` at the end are new. ratifyr's CI compares the two scores on
its own dogfood scan and fails on any difference. Do not edit by hand: re-copy from the source.

The legs a clean checkout cannot measure (coverage, dependency freshness, AC verification, Lighthouse)
come out None and their weight is redistributed, exactly as in ratifyr's Code Health. Licensed MIT with
the rest of this repository.
"""
# ruff: noqa
from __future__ import annotations

import math
from typing import Any, Iterable, Mapping, Sequence

from . import settings as workflow_config
from .core import SECURITY_CATEGORIES
from ratifyr_report.sarif import Finding
from ratifyr_report.severity import SEVERITY_ORDER


# Which SECURITY_CATEGORIES findings feed the GRADED security measure (worst_open_severity /
# by_severity in summary()["measures"]["security"], and the health score's security subscore).
# "license" is deliberately excluded here even though it stays in SECURITY_CATEGORIES for
# is_gating(): a license-compliance flag (a restricted OSS license on a transitive dependency) is
# a legal/policy signal, not a vulnerability-severity signal, and the finding itself is already
# tagged gating=False/actionable=False -- grading it as a "high severity security issue" anyway
# (observed live: run f0fef8ba's D-grade Security chip was driven entirely by two license findings,
# zero real vulnerabilities) misrepresents actual risk. "misconfig" stays IN: an IaC
# misconfiguration is a real exploitable weakness, and summary()'s own self-check already asserts
# checkov/misconfig must gate -- do not widen this exclusion to it.
SECURITY_GRADING_CATEGORIES = SECURITY_CATEGORIES - frozenset({"license"})


# The tools whose findings feed SECURITY_CATEGORIES. The health score's security subscore is only
# trustworthy in proportion to how many of these actually ran ok -- a semgrep timeout that yields
# zero findings must read as a coverage gap, never as "clean" (at 40% weight, a tool crash would
# otherwise INFLATE the score). Tools whose `applies` probe said not_applicable are excluded from
# the denominator entirely.
_SECURITY_TOOL_NAMES = frozenset({"semgrep", "trivy", "gitleaks", "osv-scanner", "checkov", "bandit", "eslint-security"})


# --- health score v3: density-aware security leg + security-tool-coverage multiplier ------------
# Risk units per severity (research-note calibration): risk = sum(units[severity] * count) over
# APPLICATION security findings only. The leg is 100*exp(-(risk/size_factor)/decay) where
# size_factor = sqrt(kloc/ref) -- sublinear, so a fixed finding count scores higher in a larger
# codebase but size can never fully mask risk. The floor EQUALS the reference on purpose: density
# must only ever relieve above 10 kloc, never amplify below it (at the note's 0.5 kloc floor a
# 2 kloc greenfield app with one secret scored 16.7 where v2 gave 60).
_RISK_UNITS: dict[str, float] = {"critical": 20.0, "high": 8.0, "medium": 2.5, "low": 0.5, "info": 0.1}


_SECURITY_REF_KLOC = 10.0


_SECURITY_MIN_KLOC = 10.0


_SECURITY_DECAY = 25.0


# scc language names that are data/markup, not authored code -- excluded from the kloc that
# normalizes the security leg. A 20k-line package-lock.json or a YAML pipeline would otherwise
# halve the normalised burden. HTML stays IN (Angular templates are application code).
_NON_CODE_LANGUAGES = frozenset({
    "JSON", "YAML", "Markdown", "XML", "Plain Text", "License", "gitignore",
    "TOML", "INI", "CSV", "SVG", "Properties File",
})


# The fixed set of health-score dimension keys -- structural, never operator-tunable (unlike the
# WEIGHTS themselves), so exit_nodes.py's own table-rendering loop can iterate these names without
# needing a live config read just to know what the dimensions ARE.
HEALTH_DIMENSION_NAMES: tuple[str, ...] = (
    "security", "coverage", "dependencies", "ac_verification", "accessibility",
    "complexity", "performance", "duplication", "maintainability",
)


def _health_weights() -> dict[str, float]:
    """Health score v2 nominal weights, summing to 1.0. When a subscore is unmeasured (None) its
    weight is redistributed proportionally over the measured ones -- `health_weights_used` on the
    summary is the ground truth for what a given score actually weighed. Documented in
    docs/HEALTH-SCORE.md.

    A function, not a module-level dict: like graph.py's STAGES, a plain dict built once at
    import time would never reflect a per-session-pinned Org Setting override. config.py's own
    __getattr__ already falls back to the env/default tier on a malformed value (must-fix #2), so
    this no longer needs its own try/except around a garbage env value the way the old
    _health_weight() helper did."""
    return {name: getattr(workflow_config, f"HEALTH_WEIGHT_{name.upper()}") for name in HEALTH_DIMENSION_NAMES}


HEALTH_SCORE_VERSION = 3


# lizard findings score in the complexity subscore and interrogate's percentage is blended directly,
# so their findings must not ALSO count in the maintainability subscore (double-counting).
_MAINTAINABILITY_EXCLUDED_RULE_IDS = frozenset({
    "high-cyclomatic-complexity", "docstring-coverage-under-threshold",
})


def _clamp(value: float) -> float:
    """The value limited to the 0..100 score range."""
    return max(0.0, min(100.0, value))


def _density_score(risk_units: float, kloc: float | None) -> float:
    """Research-note density model, security-leg parameters. `kloc=None` (scc absent or failed)
    floors like the smallest app: no size relief, never amplified."""
    size_factor = (max(kloc or 0.0, _SECURITY_MIN_KLOC) / _SECURITY_REF_KLOC) ** 0.5
    return _clamp(100.0 * math.exp(-(risk_units / size_factor) / _SECURITY_DECAY))


def kloc_from_metrics(metrics: dict[str, Any]) -> float | None:
    """Authored-code kloc: scc's non-blank non-comment `code` lines, data/markup languages
    excluded (see _NON_CODE_LANGUAGES). None when scc didn't run in this profile."""
    languages = (metrics.get("size") or {}).get("languages")
    if not isinstance(languages, list):
        return None
    code = sum(
        int(lang.get("code") or 0)
        for lang in languages
        if isinstance(lang, dict) and lang.get("name") not in _NON_CODE_LANGUAGES
    )
    return round(code / 1000.0, 2)


def _security_subscore(
    security_by_severity: dict[str, int], security_measured: bool, coverage_fraction: float,
    kloc: float | None, basis: dict[str, str],
) -> float | None:
    """health_score's security leg (see its docstring); writes basis["security"] when measured."""
    security: float | None = None
    if security_measured and coverage_fraction >= 0.5:
        risk_units = sum(_RISK_UNITS[level] * security_by_severity.get(level, 0) for level in _RISK_UNITS)
        security = round(_density_score(risk_units, kloc), 1)
        finding_count = sum(security_by_severity.get(level, 0) for level in _RISK_UNITS)
        basis["security"] = (
            f"{finding_count} finding(s), {risk_units:.1f} risk units / "
            + (f"{kloc:.1f} kloc" if kloc is not None else "kloc unmeasured (min size)")  # fits a report row
        )
    elif security_measured:
        basis["security"] = (
            f"unmeasured: only {coverage_fraction:.0%} of applicable security tools completed (< 50%)"
        )
    return security


def _coverage_subscore(coverage: dict[str, Any], basis: dict[str, str]) -> float | None:
    """The coverage leg: 0.75 line plus 0.25 branch rate (line alone without a branch rate), recording its
    basis; None when no line rate was measured."""
    line, branch = coverage.get("line_rate"), coverage.get("branch_rate")
    coverage_sub: float | None = None
    if isinstance(line, (int, float)):
        if isinstance(branch, (int, float)):
            coverage_sub = _clamp(0.75 * line + 0.25 * branch)
            basis["coverage"] = f"line {line:.1f}%, branch {branch:.1f}%"
        else:
            coverage_sub = _clamp(float(line))
            basis["coverage"] = f"line {line:.1f}% (no branch rate)"
    return coverage_sub


def _ac_subscore(
    ac_verification: dict[str, Any] | None, ac_execution: dict[str, Any] | None, basis: dict[str, str],
) -> float | None:
    """The AC-verification leg: solidly verified ACs plus half the flaky ones, over all ACs, recording its
    basis; None when the suites were not evaluated."""
    ac_sub: float | None = None
    total_acs = (ac_verification or {}).get("total")
    execution = ac_execution or {}
    if (
        isinstance(total_acs, int) and total_acs > 0
        and execution.get("status") not in (None, "not_evaluated")
        and isinstance(execution.get("solidly_verified"), int)
    ):
        flaky = len(execution.get("flaky") or [])
        ac_sub = _clamp(100.0 * (execution["solidly_verified"] + 0.5 * flaky) / total_acs)
        basis["ac_verification"] = f"{execution['solidly_verified']} solid + {flaky} flaky of {total_acs} ACs"
    return ac_sub


def _complexity_subscore(complexity: dict[str, Any], basis: dict[str, str]) -> float | None:
    """The complexity leg from mean and max cyclomatic complexity (0.7 mean part, 0.3 max part), recording its
    basis; None when no mean was measured."""
    complexity_sub: float | None = None
    mean_ccn, max_ccn = complexity.get("mean_ccn"), complexity.get("max_ccn")
    if isinstance(mean_ccn, (int, float)):
        mean_part = _clamp(100.0 - 10.0 * max(0.0, mean_ccn - 5.0))
        max_part = _clamp(100.0 - 2.0 * max(0.0, (max_ccn or 0) - 15.0))
        complexity_sub = _clamp(0.7 * mean_part + 0.3 * max_part)
        basis["complexity"] = f"mean CCN {mean_ccn}, max {max_ccn}"
    return complexity_sub


def _dependencies_subscore(outdated: dict[str, Any], basis: dict[str, str]) -> float | None:
    """The dependencies leg: 100 minus 5 per stale package, recording its basis; None when the outdated probe
    measured nothing."""
    if not isinstance(outdated.get("total"), int):
        return None
    basis["dependencies"] = f"{outdated['total']} stale package(s)"
    return _clamp(100.0 - min(100.0, 5.0 * outdated["total"]))


def _lighthouse_subscore(lighthouse: dict[str, Any], category: str, basis: dict[str, str]) -> float | None:
    """A Lighthouse leg (`accessibility` or `performance`) as-is from the worst measured route, recording its
    basis; None when Lighthouse did not score it."""
    value = lighthouse.get(category)
    if not isinstance(value, (int, float)):
        return None
    basis[category] = f"Lighthouse {category}, worst measured route"
    return _clamp(float(value))


def _duplication_subscore(metrics: dict[str, Any], basis: dict[str, str]) -> float | None:
    """The duplication leg: 100 minus 3 per duplicated percent, recording its basis; None when jscpd measured
    nothing."""
    duplication_pct = (metrics.get("duplication") or {}).get("percent")
    if not isinstance(duplication_pct, (int, float)):
        return None
    basis["duplication"] = f"{duplication_pct}% duplicated"
    return _clamp(100.0 - 3.0 * duplication_pct)


def _maintainability_subscore(maintainability_count: int, metrics: dict[str, Any], basis: dict[str, str]) -> float:
    """The maintainability leg: 100 minus 3 per maintainability finding (always computable), averaged with the
    Python docstring coverage when it was measured; records its basis."""
    maintainability_sub = _clamp(100.0 - 3.0 * maintainability_count)
    basis["maintainability"] = f"{maintainability_count} finding(s)"
    docstring_pct = (metrics.get("documentation") or {}).get("python_docstring_coverage_percent")
    if isinstance(docstring_pct, (int, float)):
        maintainability_sub = _clamp((maintainability_sub + docstring_pct) / 2.0)
        basis["maintainability"] += f", docstring coverage {docstring_pct}%"
    return maintainability_sub


def _coverage_multiplier(coverage_fraction: float) -> float:
    """sqrt(fraction / MIN_SECURITY_COVERAGE), 1.0 at or above it (health_score's whole-score factor)."""
    min_security_coverage = workflow_config.MIN_SECURITY_COVERAGE
    return (
        1.0
        if coverage_fraction >= min_security_coverage or min_security_coverage <= 0
        else (max(coverage_fraction, 0.0) / min_security_coverage) ** 0.5
    )


def health_score(
    *,
    security_by_severity: dict[str, int],
    security_measured: bool,
    maintainability_count: int,
    metrics: dict[str, Any],
    ac_verification: dict[str, Any] | None = None,
    ac_execution: dict[str, Any] | None = None,
    kloc: float | None = None,
    coverage_fraction: float = 1.0,
) -> dict[str, Any]:
    """One explicit formula in one place: nine 0-100 subscores, each None when its input was not
    measured, combined by HEALTH_WEIGHTS with unmeasured weights redistributed proportionally,
    then multiplied by the security-tool-coverage factor. Returns {"score": int|None, "raw": ...,
    "coverage_multiplier": ..., "coverage_fraction": ..., "subscores": {...}, "weights_used": {...},
    "basis": {...}} -- `weights_used` is what the score actually weighed and, with
    `coverage_fraction` and HEALTH_SCORE_VERSION, the comparability key for the regression gate.

    Deliberate shapes, documented in docs/HEALTH-SCORE.md:
      * security counts APPLICATION security findings only (non-application paths are excluded by
        the caller; a lizard complexity "high" is not a security issue), density-normalised:
        100*exp(-(risk_units/sqrt(max(kloc,10)/10))/25) -- size-aware above 10 kloc, never
        amplified below it. None -- not 100 -- when fewer than half the applicable security tools
        completed: a number built from two of five tools is not a measurement.
      * the coverage multiplier sqrt(fraction/MIN_SECURITY_COVERAGE) applies to the WHOLE score:
        a partial security measurement makes the whole verdict less trustworthy. Raw and adjusted
        are both reported; `score` is the adjusted one.
      * coverage/duplication are the raw measurements, not distance-to-the-gate: those thresholds
        are already hard gates elsewhere, and a leg that saturates at 100 on every passing run
        measures nothing.
      * dependency CVEs and licence findings score in `security`; the dependencies leg is
        staleness only (no double-counting).
      * `active_critical_count` (caller-side) is display/banner only -- it never caps the score.

    v2 (removed): security = 100 - (40*crit + 15*high + 5*med + 1*low), absolute counts, no size
    normalization, None on ANY security-tool failure (whose 0.40 weight then redistributed --
    INFLATING the score exactly when measurement was weakest).
    v1 (removed): 100 - (25*crit + 10*high + 3*med + 0.5*low over ALL findings)
                  - 2*(dup% over 3) - 3*(mean_ccn over 5).
    """
    complexity = metrics.get("complexity") or {}
    coverage = metrics.get("coverage") or {}
    lighthouse = metrics.get("lighthouse") or {}
    outdated = metrics.get("outdated") or {}
    basis: dict[str, str] = {}

    security = _security_subscore(security_by_severity, security_measured, coverage_fraction, kloc, basis)
    coverage_sub = _coverage_subscore(coverage, basis)

    dependencies = _dependencies_subscore(outdated, basis)
    ac_sub = _ac_subscore(ac_verification, ac_execution, basis)
    accessibility = _lighthouse_subscore(lighthouse, "accessibility", basis)
    performance = _lighthouse_subscore(lighthouse, "performance", basis)
    complexity_sub = _complexity_subscore(complexity, basis)
    duplication_sub = _duplication_subscore(metrics, basis)
    maintainability_sub = _maintainability_subscore(maintainability_count, metrics, basis)

    subscores: dict[str, float | None] = {
        "security": security,
        "coverage": coverage_sub,
        "dependencies": dependencies,
        "ac_verification": ac_sub,
        "accessibility": accessibility,
        "complexity": complexity_sub,
        "performance": performance,
        "duplication": duplication_sub,
        "maintainability": maintainability_sub,
    }

    multiplier = _coverage_multiplier(coverage_fraction)
    health_weights = _health_weights()
    present = {name: health_weights[name] for name, sub in subscores.items() if sub is not None}
    total_weight = sum(present.values())
    if not present or total_weight <= 0:
        return {
            "score": None, "raw": None, "coverage_multiplier": round(multiplier, 4),
            "coverage_fraction": round(coverage_fraction, 4), "subscores": subscores,
            "weights_used": {}, "basis": basis,
        }
    weights_used = {name: round(w / total_weight, 4) for name, w in present.items()}
    raw = sum(subscores[name] * weights_used[name] for name in weights_used)
    return {
        "score": max(0, min(100, round(raw * multiplier))),
        "raw": round(_clamp(raw), 1),
        "coverage_multiplier": round(multiplier, 4),
        "coverage_fraction": round(coverage_fraction, 4),
        "subscores": {k: (round(v, 1) if v is not None else None) for k, v in subscores.items()},
        "weights_used": weights_used,
        "basis": basis,
    }


def _graded_tallies(findings: Iterable[Finding]) -> tuple[dict[str, int], int]:
    """(security_by_severity, maintainability_count) over an already-filtered finding set: security
    categories by severity; maintainability findings except the two whose signal health_score
    already blends in directly (lizard complexity, interrogate's percentage)."""
    by_severity = {level: 0 for level in SEVERITY_ORDER}
    maintainability_count = 0
    for finding in findings:
        if finding.category in SECURITY_GRADING_CATEGORIES:
            by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        elif finding.category == "maintainability" and finding.rule_id not in _MAINTAINABILITY_EXCLUDED_RULE_IDS:
            maintainability_count += 1
    return by_severity, maintainability_count

# --- new in codescan (not copied) -------------------------------------------------------------------

def measure(findings: Iterable[Finding], tools: Sequence[Mapping[str, Any]], metrics: Mapping[str, Any]) -> dict[str, Any]:
    """repo_scan.code_health_measure for a codescan result: `findings` is already the Code Health set
    (code_health_findings with the scan policy applied) and every codescan tool is a Code Health tool, so
    only the tallies, the security-tool coverage fraction and the stripped legs remain."""
    security_by_severity, maintainability_count = _graded_tallies(findings)
    security_runs = [
        t for t in tools if t.get("name") in _SECURITY_TOOL_NAMES and t.get("status") != "not_applicable"
    ]
    coverage_fraction = (
        sum(1 for t in security_runs if t.get("status") == "ok") / len(security_runs) if security_runs else 1.0
    )
    static_metrics = {k: v for k, v in metrics.items() if k not in ("coverage", "lighthouse", "outdated")}
    return {"version": HEALTH_SCORE_VERSION, **health_score(
        security_by_severity=security_by_severity,
        security_measured=bool(security_runs),
        maintainability_count=maintainability_count,
        metrics=static_metrics,
        kloc=kloc_from_metrics(dict(metrics)),
        coverage_fraction=coverage_fraction,
    )}
