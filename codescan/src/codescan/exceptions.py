"""Documented exceptions: vendor-blocked advisories left out of the gate and the score, and disclosed.

The file is osv-scanner's own config format (`osv-scanner.toml`, `[[IgnoredVulns]]` with `id`,
`ignoreUntil` and `reason`), so one file serves osv-scanner, OpenSSF Scorecard and codescan. An entry is
active only while its `ignoreUntil` (an RFC 3339 date-time with a zone) is in the future; a missing,
date-only or unreadable value is expired and the advisory counts again (fails closed). Only
vulnerability findings match, by advisory id, CVE or alias (and the aliases of a matched finding).

`load_exceptions` and the matching rule in `split_findings` are copied from ai-dev-workflow
`agent/src/codescan_adapter.py` (load_exceptions / split_exceptions) at da263604, so ratifyr's report and
codescan leave out the same findings.
"""
from __future__ import annotations

import tomllib
from collections.abc import Iterable, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ratifyr_report.sarif import Finding


def load_exceptions(path: Path, now: datetime | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """osv-scanner.toml's IgnoredVulns split into (active, expired). Active needs an `ignoreUntil` in the
    future; a missing or unreadable date is expired (fails closed: the advisory counts)."""
    now = now or datetime.now(timezone.utc)
    active: list[dict[str, Any]] = []
    expired: list[dict[str, Any]] = []
    for entry in tomllib.loads(path.read_text(encoding="utf-8")).get("IgnoredVulns") or []:
        until = entry.get("ignoreUntil")
        if isinstance(until, str):
            until = datetime.fromisoformat(until.replace("Z", "+00:00"))
        live = isinstance(until, datetime) and until.tzinfo is not None and until > now
        (active if live else expired).append(entry)
    return active, expired


def load_all(paths: Iterable[Path], now: datetime | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """load_exceptions over several files (one per lockfile directory), concatenated."""
    active: list[dict[str, Any]] = []
    expired: list[dict[str, Any]] = []
    for path in paths:
        a, e = load_exceptions(path, now)
        active += a
        expired += e
    return active, expired


def _entry_for(f: Finding, by_id: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    """The active entry naming this vulnerability finding (advisory id, CVE or alias), if any."""
    if f.category != "vulnerability":
        return None
    return next((by_id[i] for i in (f.rule_id, f.cve, *(f.aliases or ())) if i in by_id), None)


def _alias_closure(findings: Sequence[Finding], by_id: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """by_id extended to every id a matched finding also goes by, as osv-scanner suppresses an advisory with
    its aliases: an entry naming GHSA-x then also covers another scanner's report of the same advisory under
    its CVE id. (New in codescan: the agent copy matches the named ids only.)"""
    grown = dict(by_id)
    changed = True
    while changed:
        changed = False
        for f in findings:
            entry = _entry_for(f, grown)
            if entry is None:
                continue
            for i in (f.rule_id, f.cve, *(f.aliases or ())):
                if i and i not in grown:
                    grown[i] = entry
                    changed = True
    return grown


def split_findings(findings: Sequence[Finding], active: Sequence[dict[str, Any]]) -> tuple[list[Finding], list[tuple[Finding, dict[str, Any]]]]:
    """(the findings no active exception names, and the excepted ones each with its entry)."""
    by_id = _alias_closure(findings, {str(e.get("id")): e for e in active if e.get("id")})
    kept: list[Finding] = []
    excepted: list[tuple[Finding, dict[str, Any]]] = []
    for f in findings:
        entry = _entry_for(f, by_id)
        if entry is None:
            kept.append(f)
        else:
            excepted.append((f, entry))
    return kept, excepted


def _where(f: Finding) -> str:
    """What an excepted finding is about: its package as name@version, else its file."""
    pkg = f.package or {}
    return f"{pkg['name']}@{pkg.get('version')}" if pkg.get("name") else f.file


def disclosure(excepted: Sequence[tuple[Finding, dict[str, Any]]], expired: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """The result's `exceptions` block: every excepted finding with its reason, and every expired id."""
    return {
        "excepted": [{"id": e.get("id"), "until": str(e.get("ignoreUntil")), "reason": e.get("reason", ""),
                      "finding_key": f.finding_key, "tool": f.tool, "rule_id": f.rule_id, "severity": f.severity,
                      "package": _where(f)}
                     for f, e in excepted],
        "expired": [str(e.get("id")) for e in expired],
    }


def _selfcheck() -> None:
    """Active vs expired (date-only and past values count again) and id/CVE/alias matching."""
    import tempfile

    now = datetime(2026, 11, 29, tzinfo=timezone.utc)
    toml = ('[[IgnoredVulns]]\nid = "GHSA-aaaa"\nignoreUntil = 2027-01-01T00:00:00Z\nreason = "r"\n'
            '[[IgnoredVulns]]\nid = "GHSA-past"\nignoreUntil = 2026-01-01T00:00:00Z\n'
            '[[IgnoredVulns]]\nid = "GHSA-dateonly"\nignoreUntil = 2027-01-01\n')
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "osv-scanner.toml"
        p.write_text(toml, encoding="utf-8")
        active, expired = load_all([p], now)
    assert [e["id"] for e in active] == ["GHSA-aaaa"] and [e["id"] for e in expired] == ["GHSA-past", "GHSA-dateonly"]
    hit = Finding(finding_key="k1", tool="trivy", rule_id="CVE-1", severity="high", raw_severity="HIGH", file="req.txt",
                  line=None, message="m", category="vulnerability", aliases=("GHSA-aaaa",))
    miss = Finding(finding_key="k2", tool="bandit", rule_id="GHSA-aaaa", severity="high", raw_severity="HIGH", file="a.py",
                   line=1, message="m", category="sast")
    same_cve = Finding(finding_key="k3", tool="osv-scanner", rule_id="CVE-1", severity="high", raw_severity="HIGH",
                       file="req.txt", line=None, message="m", category="vulnerability", cve="CVE-1")
    kept, excepted = split_findings([hit, miss, same_cve], active)
    assert kept == [miss] and [f for f, _ in excepted] == [hit, same_cve], (kept, excepted)
    assert disclosure(excepted, expired)["expired"] == ["GHSA-past", "GHSA-dateonly"]
    print("exceptions self-check: ok")


if __name__ == "__main__":
    _selfcheck()
