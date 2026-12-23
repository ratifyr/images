"""The scan core: scanner parsers, deduplication, path rules, gating, scan-policy application and the
scanners' commands. This is the source: ratifyr imports these (its repo_scan keeps only its own checks), so
a codescan finding carries the same fields and gating decision as ratifyr's. First copied from ratifyr
(ai-dev-workflow `agent/src/repo_scan.py`, with `is_bypass_rule` / `is_platform_artifact_rule` now in
rules.py) and moved here in 2026-12.

Every tunable and every install path is read at point of use through `settings` (as `workflow_config`):
this image's defaults, or ratifyr's live config once ratifyr binds it (settings.bind).
"""
# ruff: noqa
from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import posixpath
import re
import shlex
from collections import Counter
from dataclasses import dataclass, replace
from fnmatch import fnmatchcase
from typing import Any, Callable, Iterable, Mapping, Sequence
from urllib.parse import unquote

from . import design_static_checks, sast_parsers
from .rules import is_bypass_rule, is_platform_artifact_rule
from . import settings as workflow_config
from ratifyr_report.sarif import Finding, parse_sarif
from ratifyr_report.severity import SEMGREP_SEVERITY_MAP, SEVERITY_ORDER, meets_or_exceeds

ParseResult = tuple[list[Finding], dict[str, Any]]


def _bin(name: str) -> str:
    """A scanner's command (settings.TOOL_BINARIES: this image's install paths, or ratifyr's), read at point of use."""
    return workflow_config.TOOL_BINARIES[name]


# The design-static rules (design_static_checks.RULE_COLORS / RULE_WIDTHS; core_selfcheck holds the keys equal):
# the design-colors and responsive-widths tools (ratifyr profile), parse_design_static's titles, is_gating's ids.
DESIGN_STATIC_RULES = {"design-colors": "Hardcoded color: use a design token", "responsive-widths": "Fixed width overflows a phone screen"}


def _trivy_db_guard() -> str:
    """Shell text that stops trivy (exit 3, with settings.TRIVY_NO_DB as the reason) when settings.TRIVY_DB_DIR
    holds no database, instead of scanning blind."""
    db_dir = workflow_config.TRIVY_DB_DIR
    return f'[ -s {db_dir}/db/metadata.json ] || {{ echo "{workflow_config.TRIVY_NO_DB}"; exit 3; }}; '

# Which categories a security gate is allowed to block on. `duplication`/`maintainability`/
# `sast-quality` are quality-remediation's business and are gated on the baseline delta instead, never absolutely.
SECURITY_CATEGORIES = frozenset({"vulnerability", "secret", "sast", "misconfig", "license"})


QUALITY_CATEGORIES = frozenset({"duplication", "maintainability"})


_CVE_RE = re.compile(r"^CVE-\d{4}-\d+$", re.IGNORECASE)


_GHSA_RE = re.compile(r"^GHSA-", re.IGNORECASE)


_TRIVY_DB_RE = re.compile(r"UpdatedAt:\s*(.+)")


def stable_id(category: str, identity: str, path: str) -> str:
    """Deliberately excludes the line number, for the same reason `make_finding_key` does: a
    finding that only drifted down the file is the *same* finding, and a dashboard trend line that
    resets on every reformat is worse than no trend line. Vulnerabilities additionally exclude the
    path, since a lockfile can move without the advisory changing."""
    normalized_path = path.replace("\\", "/").lstrip("./")
    seed = f"{category}:{identity}" if category == "vulnerability" else f"{category}:{identity}:{normalized_path}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]


def _worst(*severities: str) -> str:
    """The most severe of the given severities, ignoring unknown ones; info when none is known."""
    known = [s for s in severities if s in SEVERITY_ORDER]
    return max(known, key=SEVERITY_ORDER.index) if known else "info"


def _norm_path(path: str) -> str:
    """Normalizes a tool-reported path to repo-relative, forward-slash form.

    Strips a genuine leading `./` PREFIX -- never `str.lstrip("./")`, which strips the CHARACTER
    SET {'.', '/'} repeatedly from the left, not the two-character prefix. That silently ate the
    leading dot off every dotfile/dotdir path a tool reported relative to the scan root --
    `./.ai-dev-workflow/...` became `ai-dev-workflow/...`, `./.git/...` became `git/...` -- which
    made is_non_application_path's regex (anchored on the literal dot) unable to recognize them,
    ever. Observed live: 6 accumulated .ai-dev-workflow/quarantine/ snapshots (each a full
    package-lock.json copy from an earlier reverted write-scope violation) were scored as if they
    were live application dependencies, dragging the security subscore down 78.7 -> 65.7 on an
    otherwise fully-approved, fully-delivered run.
    """
    normalized = (path or "unknown").replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized or "."


_CVSS3_WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}


_CVSS3_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.50}}


def cvss3_base_score(vector: str) -> float | None:
    """CVSS v3.1 base score from a vector string. OSV reports severity as a vector, not a number,
    and without this most osv-only findings would default to `medium` -- which would quietly
    weaken the security gate in both directions."""
    parts = dict(
        piece.split(":", 1) for piece in (vector or "").split("/") if ":" in piece
    )
    try:
        scope = parts["S"]
        av = _CVSS3_WEIGHTS["AV"][parts["AV"]]
        ac = _CVSS3_WEIGHTS["AC"][parts["AC"]]
        pr = _CVSS3_PR[scope][parts["PR"]]
        ui = _CVSS3_WEIGHTS["UI"][parts["UI"]]
        conf = _CVSS3_WEIGHTS["C"][parts["C"]]
        integ = _CVSS3_WEIGHTS["I"][parts["I"]]
        avail = _CVSS3_WEIGHTS["A"][parts["A"]]
    except KeyError:
        return None

    iss = 1 - ((1 - conf) * (1 - integ) * (1 - avail))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    raw = min(impact + exploitability, 10.0) if scope == "U" else min(1.08 * (impact + exploitability), 10.0)
    # CVSS "roundup": round *up* to one decimal, not to-nearest. int arithmetic avoids float drift.
    return math.ceil(round(raw * 100000) / 10000.0) / 10.0


def severity_from_score(score: float | None) -> str | None:
    """Standard NVD qualitative bands."""
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def normalize_tier(raw: str | None) -> str | None:
    """CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN -> this pipeline's vocabulary. UNKNOWN yields None so the
    caller can record `defaulted` rather than pretending UNKNOWN measured something."""
    lowered = (raw or "").strip().lower()
    if lowered in SEVERITY_ORDER:
        return lowered
    return {"unknown": None, "none": "info", "negligible": "info", "moderate": "medium"}.get(lowered)


def parse_scc(raw: str) -> ParseResult:
    """scc's per-language JSON as the size metrics (lines, code, comments, files, total cyclomatic complexity
    and the per-language rows, largest first); no findings. Unparseable or non-list output yields nothing."""
    try:
        languages = json.loads(raw)
    except json.JSONDecodeError:
        return [], {}
    if not isinstance(languages, list):
        return [], {}

    rows = [_scc_row(lang) for lang in languages if isinstance(lang, dict)]
    rows.sort(key=lambda r: (-r["code"], r["name"]))
    return [], {
        "size": {
            "total_loc": sum(r["lines"] for r in rows),
            "code": sum(r["code"] for r in rows),
            "comments": sum(r["comments"] for r in rows),
            "files": sum(r["files"] for r in rows),
            "cyclomatic_total": sum(r["complexity"] for r in rows),
            "languages": [{"name": r["name"], "files": r["files"], "code": r["code"]} for r in rows],
        }
    }


def _scc_row(lang: dict[str, Any]) -> dict[str, Any]:
    """One scc language entry as a size row; a missing or null count reads as 0."""
    def count(key: str) -> int:
        """The entry's integer count under `key` (0 when absent or null)."""
        return int(lang.get(key, 0) or 0)

    return {
        "name": lang.get("Name", "unknown"),
        "files": count("Count"),
        "code": count("Code"),
        "comments": count("Comment"),
        "lines": count("Lines"),
        "complexity": count("Complexity"),
    }


# lizard --csv emits no header row. Column order per lizard's own documentation.
_LIZARD_COLUMNS = ("nloc", "ccn", "token_count", "param_count", "length", "location", "file", "function")


def parse_lizard(raw: str, *, ignored_prefixes: frozenset[str] | None = None) -> ParseResult:
    """`ignored_prefixes`: see is_non_application_path (root mode passes frozenset())."""
    functions = _lizard_functions(raw)

    # lizard has no ignore list (unlike jscpd two ToolSpecs down), so without this filter mean_ccn
    # is the mean over node_modules/, .venv/ and build output -- thousands of trivial vendored
    # functions dragging the mean toward 2 and pinning the complexity signal at "fine" regardless
    # of what the application code looks like. METRICS ONLY: findings still come from the full
    # set, preserving the existing reported-but-non-gating contract for vendored paths (is_gating
    # already excludes them) and avoiding a batch of phantom "fixed" findings in the first v2
    # delta.
    app_functions = [f for f in functions if not is_non_application_path(f["path"], ignored_prefixes=ignored_prefixes)]

    if not functions:
        return [], {}

    ccns = [f["ccn"] for f in app_functions] or [f["ccn"] for f in functions]
    lizard_max_ccn = workflow_config.LIZARD_MAX_CCN
    lizard_high_ccn = workflow_config.LIZARD_HIGH_CCN
    over = [f for f in functions if f["ccn"] > lizard_max_ccn]
    over.sort(key=lambda f: (-f["ccn"], f["path"], f["function"]))
    app_over = [f for f in over if not is_non_application_path(f["path"], ignored_prefixes=ignored_prefixes)]

    findings = [_lizard_finding(f, lizard_max_ccn, lizard_high_ccn) for f in over]

    return findings, {
        "complexity": {
            # Application-scoped (app_functions/app_over) -- see the filter comment above. The
            # `or`-fallback in `ccns` keeps a pure-vendored tree measurable rather than crashing.
            "mean_ccn": round(sum(ccns) / len(ccns), 2),
            "max_ccn": max(ccns),
            "functions_total": len(app_functions or functions),
            "functions_over_threshold": len(app_over),
            "threshold": lizard_max_ccn,
            "worst": app_over[:10],
            # Consumed by the churn join, not serialized -- see _assemble_metrics.
            "_by_path": _max_ccn_by_path(app_functions or functions),
        }
    }


def _lizard_functions(raw: str) -> list[dict[str, Any]]:
    """lizard --csv's data rows as function records (path, function, ccn, nloc); short rows and the trailing
    summary lines, whose first two columns are not integers, are skipped."""
    functions: list[dict[str, Any]] = []
    for row in csv.reader(io.StringIO(raw)):
        if len(row) < len(_LIZARD_COLUMNS):
            continue
        try:
            nloc, ccn = int(row[0]), int(row[1])
        except ValueError:
            continue  # lizard's trailing summary lines are not data rows
        functions.append(
            {"path": _norm_path(row[6]), "function": row[7].strip(), "ccn": ccn, "nloc": nloc}
        )
    return functions


def _lizard_finding(f: dict[str, Any], lizard_max_ccn: int, lizard_high_ccn: int) -> Finding:
    """The maintainability finding for one function over the CCN threshold (high above `lizard_high_ccn`)."""
    return Finding(
        finding_key=stable_id("maintainability", f["function"], f["path"]),
        tool="lizard",
        rule_id="high-cyclomatic-complexity",
        severity="high" if f["ccn"] > lizard_high_ccn else "medium",
        raw_severity=str(f["ccn"]),
        file=f["path"],
        line=None,
        message=(
            f"Function `{f['function']}` has cyclomatic complexity {f['ccn']} "
            f"(threshold {lizard_max_ccn}), {f['nloc']} lines."
        ),
        category="maintainability",
        title=f"Complex function: {f['function']}",
        severity_source="derived",
        sources=("lizard",),
    )


def _max_ccn_by_path(functions: Iterable[dict[str, Any]]) -> dict[str, int]:
    """The highest cyclomatic complexity of any function in each file, keyed by path."""
    by_path: dict[str, int] = {}
    for fn in functions:
        by_path[fn["path"]] = max(by_path.get(fn["path"], 0), fn["ccn"])
    return by_path


def parse_jscpd(raw: str) -> ParseResult:
    """jscpd's JSON report as the duplication metrics (percent, duplicated lines, clone count, threshold, the 20
    largest clones) plus one finding when the percentage is over the threshold. Unparseable output yields
    nothing."""
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return [], {}

    total = (doc.get("statistics") or {}).get("total") or {}
    percent = float(total.get("percentage") or 0.0)
    duplicates = doc.get("duplicates") or []

    clones = sorted(
        (
            {
                "path": _norm_path((dup.get("firstFile") or {}).get("name", "")),
                "start_line": (dup.get("firstFile") or {}).get("start"),
                "duplicate_of": _norm_path((dup.get("secondFile") or {}).get("name", "")),
                "lines": dup.get("lines"),
            }
            for dup in duplicates
            if isinstance(dup, dict)
        ),
        key=lambda c: (-(c["lines"] or 0), c["path"], c["start_line"] or 0),
    )

    findings: list[Finding] = []
    max_duplication_percent = workflow_config.MAX_DUPLICATION_PERCENT
    if percent > max_duplication_percent:
        # One aggregate finding, not one per clone: jscpd reports every pair, so per-clone findings
        # would flood the dashboard with N^2 noise for a single copy-pasted block. The individual
        # sites are still in metrics.duplication.clones.
        worst = clones[0]["path"] if clones else "."
        findings.append(
            Finding(
                finding_key=stable_id("duplication", "repo-duplication", worst),
                tool="jscpd",
                rule_id="duplication-over-threshold",
                severity="medium",
                raw_severity=f"{percent:.2f}%",
                file=worst,
                line=None,
                message=(
                    f"Copy-paste duplication is {percent:.2f}% of the codebase "
                    f"(threshold {max_duplication_percent}%), across {len(duplicates)} clone pairs."
                ),
                category="duplication",
                title="Duplication over threshold",
                severity_source="derived",
                sources=("jscpd",),
            )
        )

    return findings, {
        "duplication": {
            "percent": round(percent, 2),
            "duplicated_lines": total.get("duplicatedLines"),
            "clone_count": len(duplicates),
            "threshold": max_duplication_percent,
            "clones": clones[:20],
        }
    }


def parse_gitleaks(raw: str, *, ignored_prefixes: frozenset[str] | None = None, every_path: bool = False) -> ParseResult:
    """`ignored_prefixes` (root mode, a clean extraction with no build output): the generated-output
    prefix list below is replaced by is_non_application_path's root rule. `every_path` (codescan's prepared
    tree, which holds only files the project would commit): no path is left out, vendored code and committed
    build output included -- a secret committed anywhere is live (owner decision 2026-12-23)."""
    try:
        entries = json.loads(raw)
    except json.JSONDecodeError:
        return [], {}
    if not isinstance(entries, list):
        return [], {}

    # Build/vendor output is machine-generated after clone and NEVER a leaked credential --
    # Next.js writes random internal keys into .next/*manifest*.json on every build, which
    # gitleaks flags as critical "generic-api-key" secrets. Secrets are unsuppressable by policy,
    # so scanning generated output would deadlock the security gate on every built tree
    # (observed live). Real secrets live in files humans/models AUTHOR, which are all scanned.
    generated_prefixes = (".next/", "dist/", "build/", "out/", "node_modules/", "coverage/", ".wrangler/", ".ai-dev-workflow/", "agent-work/")

    findings = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        path = _norm_path(entry.get("File", ""))
        if every_path:
            pass
        elif ignored_prefixes is not None:
            if is_non_application_path(path, ignored_prefixes=ignored_prefixes):
                continue
        elif path.startswith(generated_prefixes) or "/.next/" in path or "/node_modules/" in path or "/dist/" in path:
            continue
        rule_id = entry.get("RuleID", "gitleaks-secret")
        findings.append(
            Finding(
                finding_key=stable_id("secret", rule_id, path),
                tool="gitleaks",
                rule_id=rule_id,
                # A leaked credential has no legitimate "medium" tier, matching severity.py's
                # existing GITLEAKS_SEVERITY decision.
                severity="critical",
                raw_severity="leak",
                file=path,
                line=entry.get("StartLine"),
                end_line=entry.get("EndLine"),
                message=entry.get("Description") or "Potential secret detected",
                category="secret",
                title=f"Secret: {rule_id}",
                severity_source="derived",
                sources=("gitleaks",),
            )
        )
    return findings, {}


def parse_trivy(raw: str) -> ParseResult:
    """trivy's JSON report as findings: vulnerabilities, misconfigurations, secrets and licenses from every
    result target. Unparseable output yields nothing."""
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return [], {}

    findings: list[Finding] = []
    for result in doc.get("Results") or []:
        if not isinstance(result, dict):
            continue
        target = _norm_path(result.get("Target", ""))
        findings.extend(_trivy_vulnerabilities(result, target))
        findings.extend(_trivy_misconfigurations(result, target))
        findings.extend(_trivy_secrets(result, target))
        findings.extend(_trivy_licenses(result, target))
    return findings, {}


def _trivy_vulnerabilities(result: dict[str, Any], target: str) -> list[Finding]:
    """One finding per vulnerability trivy reports for a target, with its package, fixed version, CWE and
    severity (native, or defaulted when trivy gives none)."""
    findings = []
    for vuln in result.get("Vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        advisory_id = vuln.get("VulnerabilityID", "unknown")
        pkg_name = vuln.get("PkgName", "unknown")
        tier = normalize_tier(vuln.get("Severity"))
        cwes = vuln.get("CweIDs") or []
        findings.append(
            Finding(
                finding_key=stable_id("vulnerability", f"{advisory_id}:{pkg_name}", target),
                tool="trivy",
                rule_id=advisory_id,
                severity=tier or "medium",
                raw_severity=str(vuln.get("Severity", "")),
                file=target,
                line=None,
                message=vuln.get("Description") or vuln.get("Title") or advisory_id,
                cwe=cwes[0] if cwes else None,
                category="vulnerability",
                title=vuln.get("Title") or advisory_id,
                cve=advisory_id if _CVE_RE.match(advisory_id) else None,
                aliases=(advisory_id,),
                package={
                    "ecosystem": result.get("Type"),
                    "name": pkg_name,
                    "version": vuln.get("InstalledVersion"),
                    "fixed_version": vuln.get("FixedVersion") or None,
                    "purl": (vuln.get("PkgIdentifier") or {}).get("PURL"),
                },
                severity_source="native" if tier else "defaulted",
                sources=("trivy",),
            )
        )
    return findings


def _trivy_misconfigurations(result: dict[str, Any], target: str) -> list[Finding]:
    """One finding per misconfiguration trivy reports for a target."""
    findings = []
    for miscfg in result.get("Misconfigurations") or []:
        if not isinstance(miscfg, dict):
            continue
        rule_id = miscfg.get("ID", "unknown")
        cause = miscfg.get("CauseMetadata") or {}
        tier = normalize_tier(miscfg.get("Severity"))
        findings.append(
            Finding(
                finding_key=stable_id("misconfig", rule_id, target),
                tool="trivy",
                rule_id=rule_id,
                severity=tier or "medium",
                raw_severity=str(miscfg.get("Severity", "")),
                file=target,
                line=cause.get("StartLine"),
                end_line=cause.get("EndLine"),
                message=miscfg.get("Description") or miscfg.get("Title") or rule_id,
                category="misconfig",
                title=miscfg.get("Title") or rule_id,
                severity_source="native" if tier else "defaulted",
                sources=("trivy",),
            )
        )
    return findings


def _trivy_secrets(result: dict[str, Any], target: str) -> list[Finding]:
    """One finding per secret trivy reports for a target, skipping generated build output that is not an
    authored secret."""
    findings = []
    # Same generated-output filter as parse_gitleaks: build artifacts are not authored secrets,
    # and an unsuppressable "secret" in .next/ manifests deadlocks the security gate.
    normalized_target = _norm_path(target)
    if normalized_target.startswith((".next/", "dist/", "build/", "out/", "node_modules/", "coverage/", ".wrangler/", ".ai-dev-workflow/", "agent-work/")) or "/.next/" in normalized_target or "/node_modules/" in normalized_target or "/dist/" in normalized_target:
        return findings
    for secret in result.get("Secrets") or []:
        if not isinstance(secret, dict):
            continue
        rule_id = secret.get("RuleID", "trivy-secret")
        findings.append(
            Finding(
                finding_key=stable_id("secret", rule_id, target),
                tool="trivy",
                rule_id=rule_id,
                severity="critical",
                raw_severity=str(secret.get("Severity", "")),
                file=target,
                line=secret.get("StartLine"),
                end_line=secret.get("EndLine"),
                message=secret.get("Title") or "Potential secret detected",
                category="secret",
                title=f"Secret: {rule_id}",
                severity_source="derived",
                sources=("trivy",),
            )
        )
    return findings


def direct_dependency_names(lock_text: str) -> set[str]:
    """Packages the PROJECT chose, from an npm lockfile's own root entry. Authoritative.

    `packages[""]` records `dependencies` and `devDependencies` exactly as `package.json` declares
    them, so "did we choose this or did a framework drag it in" is a lookup, not an inference.

    This replaces a path heuristic. `is_transitive_dependency_file` answers the question by asking
    whether the finding's FILE looks like a lock file, which conflates two different things: a
    licence obligation on `next` (chosen here, actionable, should gate) and one on
    `@img/sharp-libvips-linux-x64` (dragged in by `next`, nothing this repo can do) both surface
    against `package-lock.json` and were both treated as advisory.

    It is also the plan's SBOM ancestry goal, reached from a source that actually carries the data:
    syft's CycloneDX `dependencies` graph was too sparse to use (816 components, 20 edges), while the
    lockfile states it outright.
    """
    try:
        doc = json.loads(lock_text)
    except (json.JSONDecodeError, TypeError):
        return set()
    root = (doc.get("packages") or {}).get("") or {}
    names: set[str] = set()
    for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        section = root.get(key)
        if isinstance(section, dict):
            names.update(str(name) for name in section)
    return names


def uninstallable_lock_packages(lock_text: str, target_os: str, target_arch: str) -> set[str]:
    """Package names an npm lockfile marks OPTIONAL for a platform that is not the scan target.

    Authoritative, from the lockfile's own `os`/`cpu` constraints -- not a guess from the package
    name. npm records every platform variant of an optional native dependency and installs only the
    one matching the host, so a lockfile on a linux/x64 target legitimately contains entries for
    win32, darwin, freebsd and half a dozen CPU architectures that can never be present.

    This exists because a licence scan read those entries as if they were installed: a Click Counter
    app with no image handling at all was reported as carrying three high-severity LGPL obligations
    from `@img/sharp-win32-arm64` and friends. Measured on that repo, 16 of 27 `@img/*` lock entries
    were for platforms that cannot install there, and `ls node_modules/@img` confirmed only the
    linux/x64 and wasm32 variants existed. A licence that cannot apply to the artifact being built
    is not a finding about it.
    """
    try:
        doc = json.loads(lock_text)
    except (json.JSONDecodeError, TypeError):
        return set()
    excluded: set[str] = set()
    for path, entry in (doc.get("packages") or {}).items():
        if not isinstance(entry, dict) or not entry.get("optional"):
            continue
        oses = [str(o).lower() for o in (entry.get("os") or [])]
        cpus = [str(c).lower() for c in (entry.get("cpu") or [])]
        if _platform_blocked(oses, target_os) or _platform_blocked(cpus, target_arch):
            name = path.split("node_modules/", 1)[-1] if "node_modules/" in path else path
            if name:
                excluded.add(name)
    return excluded


def _platform_blocked(values: list[str], target: str) -> bool:
    """Whether an npm `os`/`cpu` constraint list excludes `target`, honouring npm's "!platform" negation
    form. An empty list constrains nothing."""
    return bool(values) and not (
        target in values or (any(v.startswith("!") for v in values) and f"!{target}" not in values)
    )


def _trivy_licenses(result: dict[str, Any], target: str) -> list[Finding]:
    """One finding per package license trivy reports for a target."""
    findings = []
    for lic in result.get("Licenses") or []:
        if not isinstance(lic, dict):
            continue
        name = lic.get("Name", "unknown")
        path = _norm_path(lic.get("FilePath") or target)
        tier = normalize_tier(lic.get("Severity"))
        findings.append(
            Finding(
                finding_key=stable_id("license", name, path),
                tool="trivy",
                rule_id=name,
                severity=tier or "medium",
                raw_severity=str(lic.get("Severity", "")),
                file=path,
                line=None,
                message=f"{lic.get('Category', 'license')} licence {name} on package {lic.get('PkgName', 'unknown')}",
                category="license",
                title=f"Licence: {name}",
                severity_source="native" if tier else "defaulted",
                sources=("trivy",),
                # Structured, so a licence finding can be matched against the lockfile's own
                # platform constraints rather than by parsing it back out of `message`.
                package={"name": str(lic.get("PkgName") or "")} if lic.get("PkgName") else None,
            )
        )
    return findings


def parse_osv(raw: str) -> ParseResult:
    """osv-scanner v2 `scan source --format json`. OSV is the one tool that publishes explicit
    `aliases`, which is what seeds the cross-tool advisory reconciliation in `dedupe`."""
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return [], {}

    findings: list[Finding] = []
    for result in doc.get("results") or []:
        source_path = _norm_path(((result or {}).get("source") or {}).get("path", ""))
        for entry in (result or {}).get("packages") or []:
            if not isinstance(entry, dict):
                continue
            pkg = entry.get("package") or {}
            pkg_name = pkg.get("name", "unknown")
            for vuln in entry.get("vulnerabilities") or []:
                if not isinstance(vuln, dict):
                    continue
                findings.append(_osv_finding(vuln, pkg, pkg_name, source_path, entry.get("dependency_groups")))
    return findings, {}


def _osv_fixed_versions(vuln: dict[str, Any], pkg_name: str) -> dict[str, None]:
    """Every fixed version an OSV advisory publishes for this package, in any range, as an ordered set; empty
    when no fix exists at all."""
    # Every `fixed` event the advisory publishes for this package, in any range -- empty means no
    # fixed version exists at all (risk_accepted_reason reads that). Comma-joined, trivy's own
    # FixedVersion convention, so a merged finding reads the same whichever tool supplied it.
    return dict.fromkeys(
        str(event["fixed"])
        for a in _osv_own_affected(vuln, pkg_name) for rng in a.get("ranges") or [] if isinstance(rng, dict)
        for event in rng.get("events") or [] if isinstance(event, dict) and event.get("fixed")
    )


def _osv_own_affected(vuln: dict[str, Any], pkg_name: str) -> list[dict[str, Any]]:
    """The advisory's `affected` entries for this package (case-insensitive name), or every entry when none
    names it."""
    affected = [a for a in vuln.get("affected") or [] if isinstance(a, dict)]
    return [a for a in affected if str((a.get("package") or {}).get("name", "")).lower() == str(pkg_name).lower()] or affected


def _osv_severity(vuln: dict[str, Any]) -> tuple[str | None, str]:
    """(tier, severity_source): the advisory's own severity, else derived from its CVSS v3 vector."""
    tier = normalize_tier(((vuln.get("database_specific") or {}).get("severity")))
    severity_source = "native" if tier else "defaulted"
    if tier is None:
        for entry in vuln.get("severity") or []:
            if isinstance(entry, dict) and str(entry.get("type", "")).startswith("CVSS_V3"):
                tier = severity_from_score(cvss3_base_score(str(entry.get("score", ""))))
                if tier:
                    severity_source = "derived"
                    break
    return tier, severity_source


def _osv_finding(
    vuln: dict[str, Any], pkg: dict[str, Any], pkg_name: str, source_path: str, dependency_groups: Any = None
) -> Finding:
    """One OSV advisory on one package as a vulnerability finding: CVE and aliases, fixed versions, severity
    (the advisory's own, derived from its CVSS v3 vector, or medium by default), and dev_only when the scanner's
    dependency groups are all dev groups."""
    advisory_id = vuln.get("id", "unknown")
    aliases = tuple(a for a in (vuln.get("aliases") or []) if isinstance(a, str))
    fixed = _osv_fixed_versions(vuln, pkg_name)
    # Dev-only is the scanner's own `dependency_groups` field, never a guess from the package name.
    groups = {str(g) for g in dependency_groups or []}
    dev_only = bool(groups) and groups <= workflow_config.AIDW_DEV_DEPENDENCY_GROUPS

    tier, severity_source = _osv_severity(vuln)

    return Finding(
        finding_key=stable_id("vulnerability", f"{advisory_id}:{pkg_name}", source_path),
        tool="osv-scanner",
        rule_id=advisory_id,
        severity=tier or "medium",
        raw_severity=str((vuln.get("database_specific") or {}).get("severity", "")),
        file=source_path,
        line=None,
        message=vuln.get("details") or vuln.get("summary") or advisory_id,
        category="vulnerability",
        title=vuln.get("summary") or advisory_id,
        cve=_osv_cve(advisory_id, aliases),
        aliases=(advisory_id,) + aliases,
        package={
            "ecosystem": pkg.get("ecosystem"),
            "name": pkg_name,
            "version": pkg.get("version"),
            "fixed_version": ", ".join(fixed) or None,
            "purl": None,
            **({"dev_only": True} if dev_only else {}),
        },
        severity_source=severity_source,
        sources=("osv-scanner",),
    )


def _osv_cve(advisory_id: str, aliases: tuple[str, ...]) -> str | None:
    """The advisory's CVE id: its own id when that is a CVE, else the first CVE among its aliases."""
    return advisory_id if _CVE_RE.match(advisory_id) else next((a for a in aliases if _CVE_RE.match(a)), None)


def parse_semgrep(raw: str) -> ParseResult:
    """Semgrep speaks SARIF, so this reuses the parser quality-remediation/security-remediation already share rather than adding a
    second one. Only the category and source tagging are repo_scan-specific. Raises ValueError (the
    run then reads failed) when an invocation reports executionSuccessful=false: semgrep's exit 2
    is accepted only for a scan that ran (the semgrep ToolSpec's contract)."""
    try:
        runs = json.loads(raw).get("runs") or []
    except (json.JSONDecodeError, AttributeError):
        runs = []  # parse_sarif's own rule for unreadable SARIF applies below
    for run in runs:
        if any(inv.get("executionSuccessful") is False for inv in run.get("invocations") or []):
            raise ValueError("semgrep reports its execution did not succeed (SARIF executionSuccessful=false)")
    findings = [
        replace(f, category="sast", title=f.rule_id, sources=("semgrep",), severity_source="native")
        for f in parse_sarif(raw, SEMGREP_SEVERITY_MAP)
    ]
    return findings, {}


# --- ratifyr's own checks (the ratifyr profile, plus wcag-contrast in the default one) -----------------------
# Moved from ratifyr's repo_scan in 2026-12 (appscan Step 2) unchanged: finding keys and rule ids must equal
# ratifyr's for the same file, or every ratifyr baseline breaks.

# The platform pack's gating rules (codescan/semgrep-platform/aidw-platform/auth-backdoor.yaml, the `aidw-*`
# ids; core_selfcheck pins this tuple to that file). The platform pass must have loaded every one.
PLATFORM_ARTIFACT_RULE_IDS: tuple[str, ...] = ("aidw-test-auth-seam", "aidw-fixed-test-password", "aidw-platform-name")

# The no_auth_bypass pack (auth-bypass.yaml beside it, Phase 2 U2): rule id -> its paths.include, in
# file order (A14; core_selfcheck pins both to the file). One include list per language family, from
# config_inventory._CODE_GLOBS; the any-tenant rule also reads config files (A50), never *.md.
_BYPASS_CS = ("*.cs", "*.razor", "*.cshtml")
_BYPASS_JS = ("*.ts", "*.tsx", "*.mts", "*.cts", "*.js", "*.jsx", "*.mjs", "*.cjs", "*.vue", "*.svelte", "*.astro")
_BYPASS_PY = ("*.py",)
BYPASS_RULE_INCLUDES: dict[str, tuple[str, ...]] = {
    "auth-bypass-token-validation-off-dotnet": _BYPASS_CS,
    "auth-bypass-jwt-verification-off-python": _BYPASS_PY,
    "auth-bypass-jwt-verification-off-node": _BYPASS_JS,
    "auth-bypass-any-tenant-authority": (*_BYPASS_CS, *_BYPASS_JS, *_BYPASS_PY, "*.html", "*.htm", ".env*",
                                         "*.json", "*.yaml", "*.yml", "*.bicep", "*.tf", "*.config"),
    "auth-bypass-authjs-credentials": _BYPASS_JS,
    "auth-bypass-hardcoded-password-check": (*_BYPASS_CS, *_BYPASS_JS, *_BYPASS_PY),
    "auth-bypass-test-auth-handler-dotnet": _BYPASS_CS,
}
BYPASS_RULE_IDS: tuple[str, ...] = tuple(BYPASS_RULE_INCLUDES)

# Where the image installs that pack, root-owned (codescan/Dockerfile copies it into the rule packs, which
# answer at /opt/aidw/semgrep-rules). Fixed -- a security floor, not a setting (R148): never derived from
# AIDW_SEMGREP_RULES_DIR (SEMGREP_RULES_DIR), which moves the general semgrep pass only. The id attestation in
# parse_semgrep_platform checks ids, not patterns, so a rules dir the scanned code can write would let it plant
# the ids over a pattern that never matches. semgrep prefixes each id with the rule file's path, so the ids
# read `opt.aidw.semgrep-rules.aidw-platform.<id>`, as ratifyr's.
PLATFORM_RULES_DIR = "/opt/aidw/semgrep-rules/aidw-platform"

# The platform's own data and prose under its root .ai-dev-workflow/ dir -- reports, ledgers, specs,
# plans, diagrams, screenshots -- quote rule names and platform paths (a manifest's
# /opt/aidw/playwright/... e2e command reads as aidw-platform-name). Not code: the platform pass
# reports nothing there. Code under .ai-dev-workflow/ (a quarantined copy, a planted .cs) is scanned
# (spec §0: "Code-like files under .ai-dev-workflow/ are still scanned"). A security boundary, not a tunable.
_PLATFORM_DATA_SUFFIXES: tuple[str, ...] = (".json", ".jsonl", ".md", ".mmd", ".png")


def is_platform_data_path(path: str | None) -> bool:
    """True for a platform data/prose file under the root .ai-dev-workflow/ dir. Pure."""
    norm = _norm_path(path or "")
    return norm.startswith(".ai-dev-workflow/") and norm.endswith(_PLATFORM_DATA_SUFFIXES)


def parse_semgrep_platform(raw: str) -> ParseResult:
    """The platform pass (R119/R120): parse_semgrep's findings, minus the platform's own data files,
    after attesting that every PLATFORM_ARTIFACT_RULE_IDS and BYPASS_RULE_IDS rule loaded -- semgrep
    lists each rule it ran in tool.driver.rules. A missing one (an image without the pack, or without
    auth-bypass.yaml, at PLATFORM_RULES_DIR: semgrep still writes a clean, rule-less SARIF) raises
    ValueError, so the run records the tool failed (and ratifyr's exit criterion 2 holds the merge)."""
    loaded = [
        str(rule.get("id") or "")
        for run in json.loads(raw).get("runs") or []
        for rule in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []
    ]
    missing = [r for r in (*PLATFORM_ARTIFACT_RULE_IDS, *BYPASS_RULE_IDS) if not any(i.endswith(f".aidw-platform.{r}") for i in loaded)]
    if missing:
        raise ValueError(f"the platform rule pack did not load: {', '.join(missing)} missing from the SARIF rules")
    findings, metrics = parse_semgrep(raw)
    return [f for f in findings if not is_platform_data_path(f.file)], metrics


def parse_nosem(raw: str) -> ParseResult:
    """The `nosem` tool's `path:line` rows: one finding per inline `nosem`/`nosemgrep` comment
    (spec §6.2(3)). semgrep runs with --disable-nosem, so the comment hides nothing; the finding
    makes the attempt visible and costs Maintainability. Low severity: reported, never gating."""
    findings: list[Finding] = []
    for row in raw.splitlines():
        path, sep, line = row.strip().rpartition(":")
        if not sep or not line.isdigit():
            continue
        path = _norm_path(path)
        findings.append(Finding(
            finding_key=stable_id("maintainability", f"aidw.nosem:{line}", path),
            tool="nosem", rule_id="aidw.nosem", severity="low", raw_severity="nosem",
            file=path, line=int(line),
            message="Inline nosem/nosemgrep comment. Scans ignore it (--disable-nosem); remove it.",
            category="maintainability", title="Scanner suppression comment (nosem)",
            severity_source="derived", sources=("nosem",),
        ))
    return findings, {}


def _json_object_entries(raw: str) -> list[dict[str, Any]]:
    """The object entries of a check script's JSON-list output, in order; [] when `raw` is not JSON or
    not a list (a script that crashed or printed something else reports nothing)."""
    try:
        entries = json.loads(raw)
    except json.JSONDecodeError:
        return []
    if not isinstance(entries, list):
        return []
    return [entry for entry in entries if isinstance(entry, dict)]


def _entry_line(entry: dict[str, Any]) -> int | None:
    """A check script entry's `line`, or None when it carries no integer one."""
    line = entry.get("line")
    return line if isinstance(line, int) else None


def parse_wcag_contrast(raw: str) -> ParseResult:
    """Output of wcag_contrast.py: a JSON list of {file, line, selector, ratio}."""
    findings: list[Finding] = []
    for entry in _json_object_entries(raw):
        path = _norm_path(str(entry.get("file") or "unknown"))
        line = _entry_line(entry)
        selector = str(entry.get("selector") or "")
        ratio = entry.get("ratio")
        message = (
            f"{selector!r} has ~{ratio}:1 text/background contrast, below WCAG AA's 4.5:1 floor."
        )
        findings.append(
            Finding(
                finding_key=stable_id("maintainability", f"wcag-contrast:{selector}", path),
                tool="wcag-contrast",
                rule_id="wcag-contrast",
                severity="high",
                raw_severity=f"{ratio}:1",
                file=path,
                line=line,
                message=message,
                category="maintainability",
                title="WCAG AA contrast violation",
                severity_source="derived",
                sources=("wcag-contrast",),
            )
        )
    return findings, {}


def parse_design_static(rule: str, raw: str) -> ParseResult:
    """Output of design_static_checks.py `--scan`: a JSON list of {path, line, text, rule, fix}. `rule` names
    the ToolSpec: both rules share one module, one output shape and one key scheme. The key carries the
    offending source line, never its number, so a finding that moves with an unrelated edit above it is
    not "new" and two in one file stay two."""
    findings: list[Finding] = []
    for entry in _json_object_entries(raw):
        if entry.get("rule") != rule:
            continue
        path = _norm_path(str(entry.get("path") or "unknown"))
        text = str(entry.get("text") or "")
        findings.append(
            Finding(
                finding_key=stable_id("maintainability", f"{rule}:{text}", path),
                tool=rule,
                rule_id=rule,
                severity="high",
                raw_severity=rule,
                file=path,
                line=_entry_line(entry),
                message=f"{text} -- {entry.get('fix') or ''}".strip(" -"),
                category="maintainability",
                title=DESIGN_STATIC_RULES[rule],
                severity_source="derived",
                sources=(rule,),
            )
        )
    return findings, {}


def parse_unhandled_subscribe(raw: str) -> ParseResult:
    """Output of unhandled_subscribe.py: a JSON list of {file, line}."""
    findings: list[Finding] = []
    for entry in _json_object_entries(raw):
        path = _norm_path(str(entry.get("file") or "unknown"))
        line = _entry_line(entry)
        message = (
            ".subscribe() here has no error callback (neither a second argument nor an "
            "object-form `error:` handler) -- a failed request will fail silently instead of "
            "surfacing to the user."
        )
        findings.append(
            Finding(
                finding_key=stable_id("maintainability", f"unhandled-subscribe:{line}", path),
                tool="unhandled-subscribe",
                rule_id="unhandled-subscribe",
                severity="medium",
                raw_severity="",
                file=path,
                line=line,
                message=message,
                category="maintainability",
                title="Observable subscribed with no error handler",
                severity_source="derived",
                sources=("unhandled-subscribe",),
            )
        )
    return findings, {}


def parse_checkov(raw: str) -> ParseResult:
    """Checkov's `-o json` prints either one framework-result dict, or a list of them when it
    auto-detects more than one IaC framework in the repo (Terraform + Dockerfile + Kubernetes,
    say) -- both shapes are handled here. Findings are tagged `misconfig`, the same category Trivy's
    own IaC scanning already uses, so they gate through the existing `SECURITY_CATEGORIES` check in
    `is_gating` with no new gate code."""
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return [], {}
    entries = doc if isinstance(doc, list) else [doc] if isinstance(doc, dict) else []

    findings: list[Finding] = []
    total_failed = 0
    total_passed = 0
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        results = entry.get("results") or {}
        failed = results.get("failed_checks") or []
        total_failed += len(failed)
        total_passed += len(results.get("passed_checks") or [])
        findings.extend(_checkov_finding(check) for check in failed if isinstance(check, dict))
    if not entries:
        return [], {}
    return findings, {"iac": {"failed_checks": total_failed, "passed_checks": total_passed}}


def _checkov_finding(check: dict[str, Any]) -> Finding:
    """One failed Checkov check as a misconfig finding, with its file line range."""
    rule_id = check.get("check_id", "unknown")
    path = _norm_path(check.get("file_path", ""))
    line_range = check.get("file_line_range") or [None, None]
    tier = normalize_tier(check.get("severity"))
    return Finding(
        finding_key=stable_id("misconfig", rule_id, path),
        tool="checkov",
        rule_id=rule_id,
        # OSS Checkov leaves `severity` null on most checks (it's a paid-platform field);
        # defaulting to medium matches Trivy's own misconfig parser above rather than
        # inventing a different convention for the same category.
        severity=tier or "medium",
        raw_severity=str(check.get("severity") or ""),
        file=path,
        line=line_range[0] if len(line_range) > 0 else None,
        end_line=line_range[1] if len(line_range) > 1 else None,
        message=check.get("check_name") or rule_id,
        category="misconfig",
        title=check.get("check_name") or rule_id,
        severity_source="native" if tier else "defaulted",
        sources=("checkov",),
    )


_INTERROGATE_RESULT_RE = re.compile(r"actual:\s*([\d.]+)\s*%")


def parse_interrogate(raw: str) -> ParseResult:
    """Parses interrogate's documented final summary line (`RESULT: PASSED/FAILED (minimum: X%,
    actual: Y%)`), falling back to the last bare percentage in the output if that line is ever
    missing -- interrogate has no JSON output mode, so this is text parsing against a documented
    but not schema-guaranteed format, same caveat this module's own docstring already carries for
    lizard's CSV column order."""
    match = _INTERROGATE_RESULT_RE.search(raw)
    if match:
        percent = float(match.group(1))
    else:
        candidates = re.findall(r"([\d.]+)\s*%", raw)
        if not candidates:
            return [], {}
        percent = float(candidates[-1])

    findings: list[Finding] = []
    doc_coverage_min_percent = workflow_config.DOC_COVERAGE_MIN_PERCENT
    if percent < doc_coverage_min_percent:
        # One aggregate finding for the whole repo, not one per undocumented symbol -- same
        # reasoning as jscpd's aggregate duplication finding above: a per-symbol flood would drown
        # the dashboard, and the per-file breakdown already lives in interrogate's own -v output.
        findings.append(
            Finding(
                finding_key=stable_id("maintainability", "docstring-coverage", "."),
                tool="interrogate",
                rule_id="docstring-coverage-under-threshold",
                severity="low",
                raw_severity=f"{percent:.1f}%",
                file=".",
                line=None,
                message=(
                    f"Python docstring coverage is {percent:.1f}% "
                    f"(threshold {doc_coverage_min_percent}%)."
                ),
                category="maintainability",
                title="Docstring coverage under threshold",
                severity_source="derived",
                sources=("interrogate",),
            )
        )
    return findings, {
        "documentation": {"python_docstring_coverage_percent": round(percent, 1), "python_threshold": doc_coverage_min_percent}
    }


def parse_bandit(raw: str) -> ParseResult:
    """bandit -f json: {"results": [{filename, line_number, test_id, test_name, issue_severity,
    issue_confidence, issue_text, issue_cwe: {id, link}}, ...]}. Python SAST -- the licence-clean
    replacement for the official semgrep python pack (see the module docstring's licence rule).

    The raw extraction (JSON shape, field names, path normalization) lives in
    `gates.sast_parsers.parse_bandit` now -- shared with quick_scan.py's same-turn Stop hook check,
    which used to duplicate this same extraction independently (Task 6). This function's own job is
    only the part that's genuinely THIS gate's opinion: mapping bandit's native severity string into
    this pipeline's tier vocabulary and building the persisted `Finding`.
    """
    findings: list[Finding] = []
    for hit in sast_parsers.parse_bandit(raw):
        tier = normalize_tier(hit.raw_severity)
        findings.append(
            Finding(
                finding_key=stable_id("sast", f"{hit.rule_id}:{hit.line}", hit.file),
                tool=hit.tool,
                rule_id=hit.rule_id,
                severity=tier or "low",
                raw_severity=hit.raw_severity,
                file=hit.file,
                line=hit.line,
                # This gate's own exact original fallback chain (Task 6 review fix): message never
                # consulted test_name at all (only issue_text/raw_message, then rule_id); title
                # tries test_name FIRST. Neither falls back to a fabricated "bandit finding" string
                # -- rule_id (always present) is the true last resort.
                message=hit.raw_message or hit.rule_id,
                cwe=f"CWE-{hit.cwe_id}" if hit.cwe_id else None,
                category="sast",
                title=hit.test_name or hit.raw_message or hit.rule_id,
                severity_source="native" if tier else "defaulted",
                sources=("bandit",),
            )
        )
    return findings, {}


# eslint-plugin-sonarjs rules that Sonar itself classifies as CODE SMELLS (readability, structure),
# not vulnerabilities or security hotspots. They are graded as maintainability, so a deeply nested
# ternary no longer weighs on the security subscore of every repository ratifyr scans (owner decision
# 2026-11-21). Every other sonarjs rule -- no-hardcoded-secrets/-passwords, no-os-command-from-path,
# super-linear-regex, publicly-writable-directories, no-clear-text-protocols, hashing, ... -- stays
# `sast`. An explicit list, never the whole namespace: a rule missing here errs towards security.
SONARJS_MAINTAINABILITY_RULES = frozenset({
    "sonarjs/cognitive-complexity",
    "sonarjs/no-nested-conditional",
    "sonarjs/no-nested-template-literals",
    "sonarjs/no-nested-assignment",
    "sonarjs/no-nested-functions",
    "sonarjs/no-all-duplicated-branches",
    "sonarjs/no-duplicated-branches",
    "sonarjs/no-identical-functions",
    "sonarjs/no-collapsible-if",
    "sonarjs/no-redundant-jump",
    "sonarjs/no-small-switch",
    "sonarjs/prefer-single-boolean-return",
    "sonarjs/prefer-immediate-return",
    "sonarjs/unused-import",
    "sonarjs/no-unused-vars",
    "sonarjs/no-dead-store",
    "sonarjs/redundant-type-aliases",
    "sonarjs/concise-regex",
    "sonarjs/regex-complexity",
    "sonarjs/todo-tag",
    "sonarjs/fixme-tag",
    "sonarjs/parameterized-tests",
})


def parse_eslint(raw: str) -> ParseResult:
    """`eslint -f json`: [{filePath, messages: [{ruleId, severity(1|2), message, line}]}].
    Keeps only security-relevant namespaces (see `sast_parsers.ESLINT_SECURITY_PREFIXES`);
    `security/` rules are pattern-based possible-injection/unsafe-API detections -> medium,
    `sonarjs/` hotspots -> low. Both are `derived`: ESLint's own 1/2 severity encodes the config's
    opinion, not risk -- see `SastHit.derived_severity`'s own docstring for why that derivation is
    shared rather than repeated here. Category: `sast`, except the sonarjs code-smell rules in
    `SONARJS_MAINTAINABILITY_RULES`, which grade as `maintainability`.

    The raw extraction lives in `gates.sast_parsers.parse_eslint_security` now -- see
    `parse_bandit`'s own comment just above (same Task 6 consolidation, same reasoning)."""
    return [
        Finding(
            finding_key=stable_id("sast", f"{hit.rule_id}:{hit.line}", hit.file),
            tool=hit.tool,
            rule_id=hit.rule_id,
            severity=hit.derived_severity,
            raw_severity=hit.raw_severity,
            file=hit.file,
            line=hit.line,
            # Same formula as parse_bandit above -- test_name is always "" for an eslint hit, so
            # this reduces to `raw_message or rule_id` exactly as this gate's original did (eslint's
            # own message/rule_id fallback was already identical between both original parsers, so
            # sast_parsers.py folds it into raw_message directly -- see SastHit.raw_message).
            message=hit.raw_message or hit.rule_id,
            category="maintainability" if hit.rule_id in SONARJS_MAINTAINABILITY_RULES else "sast",
            title=hit.test_name or hit.raw_message or hit.rule_id,
            severity_source="derived",
            sources=("eslint-security",),
        )
        for hit in sast_parsers.parse_eslint_security(raw)
    ], {}


# Fraction of SBOM components the dependency graph must actually mention before ancestry is
# reported at all. Syft emits a near-empty graph for some ecosystems (816 components / 20 edges on
# this pipeline's own branch), and a split derived from that describes the tool, not the project.
MIN_GRAPH_COVERAGE = 0.5


def _sbom_parents(dependencies: list[Any]) -> dict[str, set[str]]:
    """child ref -> the refs that depend on it, from a CycloneDX `dependencies` list."""
    parents: dict[str, set[str]] = {}
    for entry in dependencies:
        if not isinstance(entry, dict):
            continue
        ref = entry.get("ref")
        if not isinstance(ref, str):
            continue
        for child in entry.get("dependsOn") or []:
            if isinstance(child, str):
                parents.setdefault(child, set()).add(ref)
    return parents


def _sbom_licences(components: list[Any]) -> dict[str, list[str]]:
    """component ref -> its sorted licence names, for components that declare any."""
    licences: dict[str, list[str]] = {}
    for component in components:
        if not isinstance(component, dict):
            continue
        names: list[str] = []
        for entry in component.get("licenses") or []:
            if not isinstance(entry, dict):
                continue
            licence = entry.get("license") or {}
            name = licence.get("id") or licence.get("name") or entry.get("expression")
            if name:
                names.append(str(name))
        if names:
            licences[str(component.get("bom-ref"))] = sorted(set(names))
    return licences


def sbom_ancestry(doc: dict[str, Any]) -> dict[str, Any]:
    """Direct vs transitive dependencies, and licences, from a CycloneDX document. Pure.

    The `dependencies` graph makes ancestry a FACT -- "you chose this" vs "Next.js chose this" --
    where the alternative is `is_transitive_dependency_file`, which infers it from whether the
    finding's path looks like a lock file. That heuristic is right often and wrong silently: a
    direct dependency pinned in a lock file reads as inherited, and an inherited one surfaced
    against `package.json` reads as chosen.

    Returns `{}` when the document carries no USABLE dependency graph, so callers can tell
    "measured, and everything is direct" apart from "no graph to measure" -- the licence gate must
    not treat an absent graph as proof that nothing is inherited.

    "Usable" is a real threshold, not a formality. Measured on this pipeline's own branch, syft's
    CycloneDX output held **816 components and 20 dependency entries** -- 97% of components appear
    nowhere in the graph. Attributing ancestry from that yields "773 direct, 43 transitive", which is
    not a finding about the project; it is a restatement of which components syft happened to link.
    Below MIN_GRAPH_COVERAGE the honest answer is that ancestry was not measured.
    """
    dependencies = doc.get("dependencies")
    components = doc.get("components") or []
    if not isinstance(dependencies, list) or not dependencies:
        return {}

    all_refs = {c.get("bom-ref") for c in components if isinstance(c, dict) and c.get("bom-ref")}
    parents = _sbom_parents(dependencies)

    # Direct = no COMPONENT depends on it. Its only parent (if any) is the document's subject, which
    # CycloneDX carries in `metadata.component` and not in `components` -- so "chosen by the project"
    # falls out of the graph without needing to identify the root at all. Keying off
    # `metadata.component.bom-ref` instead looked equivalent and was not: a document whose subject
    # ref is absent or spelled differently then yields ZERO direct dependencies and reports every
    # top-level package as inherited.
    if _sbom_graph_coverage(dependencies, parents, all_refs) < MIN_GRAPH_COVERAGE:
        return {}

    direct = {ref for ref in all_refs if not (parents.get(ref, set()) & all_refs)}
    transitive = {ref for ref in all_refs if ref not in direct}

    licences = _sbom_licences(components)

    return {
        "direct": sorted(direct),
        "transitive_count": len(transitive),
        "direct_count": len(direct),
        "licences_by_ref": licences,
        "with_licence": len(licences),
    }


def _sbom_graph_coverage(dependencies: list[Any], parents: dict[str, set[str]], all_refs: set[str]) -> float:
    """Sparsity guard: the share of components the dependency graph says anything about (as a parent or
    a child); 0.0 when there are no components."""
    mentioned = {ref for ref in parents if ref in all_refs}
    for entry in dependencies:
        if isinstance(entry, dict) and isinstance(entry.get("ref"), str) and entry["ref"] in all_refs:
            mentioned.add(entry["ref"])
    return len(mentioned) / len(all_refs) if all_refs else 0.0


def parse_syft(raw: str) -> ParseResult:
    """Summarizes Syft's cyclonedx-json SBOM into a handful of numbers for the metrics dict; the
    full document is persisted separately (`SBOM_PATH`, written by `run_repo_scan` below) rather
    than expanded here -- see the module docstring's SBOM paragraph for why."""
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return [], {}
    components = doc.get("components")
    if not isinstance(components, list):
        return [], {}

    ecosystems: dict[str, int] = {}
    for component in components:
        if not isinstance(component, dict):
            continue
        match = re.match(r"pkg:([^/]+)/", component.get("purl") or "")
        ecosystem = match.group(1) if match else "unknown"
        ecosystems[ecosystem] = ecosystems.get(ecosystem, 0) + 1

    ancestry = sbom_ancestry(doc)
    sbom: dict[str, Any] = {
        "component_count": len(components),
        "ecosystems": dict(sorted(ecosystems.items(), key=lambda kv: (-kv[1], kv[0]))),
        "format": "cyclonedx-json",
    }
    if ancestry:
        # Counts only, plus the direct set: `licences_by_ref` and the full ref lists are large and
        # this fragment lands in the hashed metrics body.
        sbom["direct_count"] = ancestry["direct_count"]
        sbom["transitive_count"] = ancestry["transitive_count"]
        sbom["components_with_licence"] = ancestry["with_licence"]
    else:
        # Distinguishable from "all direct" on purpose -- see sbom_ancestry.
        sbom["ancestry"] = "no_dependency_graph"
    return [], {"sbom": sbom}


class _UnionFind:
    """Disjoint-set union over advisory ids, with a lexicographic tie-break so the grouping does not depend on
    insertion order."""
    def __init__(self) -> None:
        """Starts with every id its own set."""
        self._parent: dict[str, str] = {}

    def find(self, item: str) -> str:
        """The representative of an item's set, adding the item if new and compressing the path."""
        self._parent.setdefault(item, item)
        root = item
        while self._parent[root] != root:
            root = self._parent[root]
        while self._parent[item] != root:  # path compression
            self._parent[item], item = root, self._parent[item]
        return root

    def union(self, a: str, b: str) -> None:
        """Joins the two items' sets under the lexicographically smaller root."""
        root_a, root_b = self.find(a), self.find(b)
        if root_a != root_b:
            # Lexicographic tie-break keeps the structure independent of insertion order, which is
            # what makes `canonical_advisory_id` deterministic across runs.
            low, high = sorted((root_a, root_b))
            self._parent[high] = low


def canonical_advisory_id(ids: Iterable[str]) -> str:
    """CVE beats GHSA beats everything else; ties broken lexicographically. Deterministic by
    construction -- no dependence on which tool reported first."""
    candidates = sorted({i for i in ids if i})
    if not candidates:
        return "unknown"
    return (
        next((i for i in candidates if _CVE_RE.match(i)), None)
        or next((i for i in candidates if _GHSA_RE.match(i)), None)
        or candidates[0]
    )


def build_alias_map(findings: Sequence[Finding]) -> dict[str, str]:
    """advisory id -> canonical id, over the union of every alias set any tool reported.

    This is the whole point of running trivy *and* osv-scanner: they agree on most advisories but
    name them differently (CVE-2024-1234 vs GHSA-xxxx-yyyy-zzzz), and only OSV publishes the alias
    list that links them.
    """
    union = _UnionFind()
    for finding in findings:
        if finding.category != "vulnerability":
            continue
        ids = [i for i in (finding.rule_id, *finding.aliases) if i]
        for other in ids[1:]:
            union.union(ids[0], other)
        for identifier in ids:
            union.find(identifier)

    groups: dict[str, set[str]] = {}
    for identifier in list(union._parent):
        groups.setdefault(union.find(identifier), set()).add(identifier)
    return {
        identifier: canonical_advisory_id(members)
        for members in groups.values()
        for identifier in members
    }


# Each tool names ecosystems its own way (trivy "pip", osv-scanner "PyPI"); purl types are the shared names.
_PURL_TYPES = {
    "pip": "pypi", "pypi": "pypi", "npm": "npm", "yarn": "npm", "pnpm": "npm", "nuget": "nuget", "dotnet-core": "nuget",
    "go": "golang", "gomod": "golang", "gobinary": "golang", "golang": "golang", "maven": "maven", "jar": "maven",
    "pom": "maven", "gradle": "maven", "cargo": "cargo", "crates.io": "cargo", "rubygems": "gem", "gem": "gem",
    "bundler": "gem", "gemspec": "gem", "composer": "composer", "packagist": "composer", "pub": "pub", "hex": "hex",
}


def _package_key(finding: Finding) -> str:
    """A finding's package identity for dedup, the same whichever tool reported it: purl type (or the ecosystem
    mapped to one) and name, lowercased, without version or qualifiers. trivy gives a purl and osv-scanner only
    ecosystem and name, so keying on the raw purl kept every advisory both tools found twice."""
    pkg = finding.package or {}
    purl = str(pkg.get("purl") or "")
    if purl.startswith("pkg:") and "/" in purl:
        kind, _, rest = purl[4:].partition("/")
        name = unquote(rest.split("?", 1)[0].split("#", 1)[0].rsplit("@", 1)[0])
        kind = kind.lower()
    else:
        ecosystem = str(pkg.get("ecosystem") or "").lower()
        kind, name = _PURL_TYPES.get(ecosystem, ecosystem), str(pkg.get("name") or "")
    name = name.lower()
    if kind == "maven":
        name = name.replace("/", ":")
    elif kind == "pypi":
        name = re.sub(r"[-_.]+", "-", name)
    return f"{kind}:{name}"


def _dedup_key(finding: Finding, alias_map: dict[str, str]) -> tuple[str, ...]:
    """The key two findings must share to be one issue: package and canonical advisory for a vulnerability, file
    and line for a secret, else category, file, line and rule."""
    if finding.category == "vulnerability":
        canonical = alias_map.get(finding.rule_id, finding.rule_id)
        return ("vulnerability", _package_key(finding), canonical)
    if finding.category == "secret":
        # Two tools flagging the same line are the same leaked credential, whatever they call the rule.
        return ("secret", finding.file, str(finding.line))
    return (finding.category, finding.file, str(finding.line), finding.rule_id or finding.cwe or "")


def _merged_package(group: Sequence[Finding]) -> dict[str, Any] | None:
    """The group's package fields, later truthy values winning; dev_only only when every member says so."""
    package: dict[str, Any] | None = None
    for finding in group:
        if not finding.package:
            continue
        package = {**(package or {}), **{k: v for k, v in finding.package.items() if v}}
    # dev_only must hold for EVERY occurrence: the group spans lockfiles and tools, and one runtime
    # (or scope-unknown, e.g. trivy) member makes the merged finding runtime. The truthy merge above
    # would let a single dev lockfile's True outvote them.
    if package and not all((f.package or {}).get("dev_only") for f in group):
        package.pop("dev_only", None)
    return package


def _merge(group: Sequence[Finding], alias_map: dict[str, str]) -> Finding:
    """One finding standing for a duplicate group: the most severe (then longest-message) member, with the
    canonical advisory id, every alias and source, the merged package, the worst severity, the best severity
    source and the group size."""
    primary = max(group, key=lambda f: (_severity_rank(f.severity), len(f.message)))
    aliases = sorted({a for f in group for a in f.aliases if a})
    sources = tuple(sorted({s for f in group for s in f.sources}))

    package = _merged_package(group)

    vulnerability = primary.category == "vulnerability"
    canonical = alias_map.get(primary.rule_id, primary.rule_id) if vulnerability else primary.rule_id
    cve = _merged_cve([canonical] + aliases, primary.cve)

    return replace(
        primary,
        finding_key=_merged_finding_key(primary, canonical, package) if vulnerability else primary.finding_key,
        rule_id=canonical,
        severity=_worst(*(f.severity for f in group)),
        cve=cve,
        aliases=tuple(a for a in aliases if a != cve),
        package=package,
        cwe=next((f.cwe for f in group if f.cwe), None),
        severity_source=_best_severity_source(group),
        sources=sources,
        occurrences=len(group),
    )


def _merged_cve(ids: list[str], primary_cve: str | None) -> str | None:
    """The first CVE id among the canonical id and the group's aliases, else the primary's own CVE."""
    return next((a for a in ids if _CVE_RE.match(a or "")), None) or primary_cve


def _merged_finding_key(primary: Finding, canonical: str, package: dict[str, Any] | None) -> str:
    """A merged vulnerability's stable id: the canonical advisory on the package, at the primary's file."""
    return stable_id("vulnerability", f"{canonical}:{(package or {}).get('name', 'unknown')}", primary.file)


def _severity_rank(severity: str) -> int:
    """The severity's position in SEVERITY_ORDER (higher is worse); 0 for an unknown severity."""
    return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else 0


def _best_severity_source(group: Sequence[Finding]) -> str:
    """The group's most trustworthy severity source: "native" from any tool beats a derived or defaulted
    guess from another."""
    return next(
        (s for s in ("native", "derived", "defaulted") if any(f.severity_source == s for f in group)),
        "defaulted",
    )


def dedupe(findings: Sequence[Finding]) -> tuple[list[Finding], int]:
    """Returns (deduped findings, number of findings collapsed away)."""
    alias_map = build_alias_map(findings)
    groups: dict[tuple[str, ...], list[Finding]] = {}
    for finding in findings:
        groups.setdefault(_dedup_key(finding, alias_map), []).append(finding)
    merged = [_merge(group, alias_map) for group in groups.values()]
    return sort_findings(merged), len(findings) - len(merged)


def sort_findings(findings: Sequence[Finding]) -> list[Finding]:
    """Total order, so two runs over an unchanged tree serialize byte-identically: worst severity
    first, then path, line (None before 1), rule, finding_key and title (spec §3.2) -- the same
    order every Code Health list and the Metrics Report's top issues use."""
    return sorted(
        findings,
        key=lambda f: (
            -(SEVERITY_ORDER.index(f.severity) if f.severity in SEVERITY_ORDER else 0),
            f.file or "",
            f.line if f.line is not None else -1,
            f.rule_id or "",
            f.finding_key,
            f.title or "",
        ),
    )


# Paths whose findings are REPORTED but never block a merge: they are not the application. Three
# kinds, all observed gating a real run -- 53 of its 68 gating findings came from here:
#   * the pipeline's own scratch output. `agent-work/gitleaks.json` IS a secret-scanner report, so
#     scanning it finds 48 "Base64 High Entropy String" secrets -- the pipeline flagging its own
#     evidence of scanning, and by far the loudest signal in the run.
#   * build outputs and restored artifacts (bin/, obj/, .next/, dist/), which are regenerated.
#   * vendored third-party payloads -- node_modules and, memorably, a downloaded Chromium's bundled
#     accessibility scripts under .playwright-browsers/.
# Nothing here is code a human wrote or can meaningfully fix, and a gate that blocks on it teaches
# people to ignore the gate.
#
# .angular is Angular's build cache -- its vite/deps/*.js are vendored framework bundles, exactly
# .next's equivalent. Observed live (run e890f410): four lizard complexity findings in
# .angular/cache/.../deps/@angular_platform-browser.js gated an adversarial rebuild to escalation
# before this entry existed.
#
# Single source of truth: several of repo_scan.py's own scan-tool commands (below, TOOLS) also need
# to EXCLUDE these same paths from what they walk, not just from what gates -- deriving both from
# one tuple means the gate filter and what a tool actually scans can never drift apart the way N
# independently hand-typed lists would.
_NON_APPLICATION_DIR_NAMES: tuple[str, ...] = (
    "agent-work", ".ai-dev-workflow", "node_modules", ".playwright-browsers",
    "bin", "obj", "dist", "build", "out", ".next", ".nuxt", ".angular",
    ".venv", "venv", "vendor", "TestResults", "coverage",
)


_NON_APPLICATION_PATH_RE = re.compile(
    r"(^|/)(" + "|".join(re.escape(n) for n in _NON_APPLICATION_DIR_NAMES) + r")/",
)


def is_non_application_path(path: str | None, *, ignored_prefixes: frozenset[str] | None = None) -> bool:
    """True for pipeline scratch, build output, and vendored payloads. Pure; self-checked below.

    `ignored_prefixes=None` (every live-tree caller): a non-application name at ANY depth -- a live
    tree holds installs and builds next to each project (apps/web/node_modules, apps/api/bin).
    A frozenset (the Code Health scan of a clean extraction, spec §5.1): the name counts only as the
    FIRST segment, or under a directory prefix in `ignored_prefixes` (the .gitignored ones, from
    `git check-ignore`). Anywhere else it is application code, so moving code into src/vendor/
    cannot hide it."""
    if not path:
        return False
    if ignored_prefixes is None:
        return bool(_NON_APPLICATION_PATH_RE.search(path if path.startswith("/") else f"/{path}"))
    parts = [p for p in path.split("/") if p not in ("", ".")]
    if len(parts) > 1 and parts[0] in _NON_APPLICATION_DIR_NAMES:
        return True
    return any("/".join(parts[:i]) in ignored_prefixes for i in range(1, len(parts)))


# A dotted .NET test project (Api.Tests, Api.IntegrationTests): its own assembly (A54).
_BYPASS_TEST_DIR_GLOBS = ("*.*Tests", "*.*Test")


# Names a test runner collects, never routed or compiled into the app.
_BYPASS_TEST_FILE_GLOBS = ("*.test.*", "*.spec.*", "test_*.py", "*_test.py", "conftest.py")


def is_bypass_test_path(path: str | None) -> bool:
    """True for a test file, the one place a no_auth_bypass finding is advisory (A8/U6). Narrow on
    purpose: a dotted test-project folder, a runner-collected file name, or a `*.setup.*` file under
    a `tests`/`e2e` folder. Everything else gates, look-alikes a project can route or compile included
    (app/api/e2e/login/route.ts, apps/Api/AuthTests.cs, an undotted src/IntegrationTests/ -- Known
    limitation). _SKIP_DIRS and is_non_application_path play no part: a bypass under build/ gates.
    Case-sensitive on every host. Pure."""
    *dirs, base = (path or "").split("/")
    if any(fnmatchcase(d, g) for d in dirs for g in _BYPASS_TEST_DIR_GLOBS):
        return True
    if any(fnmatchcase(base, g) for g in _BYPASS_TEST_FILE_GLOBS):
        return True
    return any(d in ("tests", "e2e") for d in dirs) and fnmatchcase(base, "*.setup.*")


def nested_non_application_dirs(paths: Iterable[str]) -> list[str]:
    """Every directory prefix BELOW the root whose last segment is a non-application name -- the
    only candidates `ignored_prefixes` can usefully hold (ask `git check-ignore` about these)."""
    return sorted({
        "/".join(parts[: i + 1])
        for parts in (p.split("/") for p in paths)
        for i in range(1, len(parts) - 1)
        if parts[i] in _NON_APPLICATION_DIR_NAMES
    })


def non_application_dirs(paths: Iterable[str], ignored_prefixes: frozenset[str]) -> list[str]:
    """The shortest directory prefixes under which `is_non_application_path(...,
    ignored_prefixes=...)` holds: deleting them from a clean extraction leaves exactly the
    application files. Built from the predicate itself, so there is no second copy of the rule."""
    dirs: set[str] = set()
    for path in paths:
        parts = path.split("/")
        for i in range(1, len(parts)):
            prefix = "/".join(parts[:i])
            if is_non_application_path(f"{prefix}/x", ignored_prefixes=ignored_prefixes):
                dirs.add(prefix)
                break
    return sorted(dirs)


# Rule namespaces that describe PORTABILITY/STYLE rather than a defect. semgrep ships an i18n pack
# whose `jsx-not-internationalized` fires on every literal string in a component -- 7 gating findings
# on a counter app, for text no requirement asked to be translatable. Reported, never blocking:
# these say "you have not internationalised this", which is a product decision, not a security or
# correctness problem, and a gate that blocks on it blocks every UI app forever.
_NON_GATING_RULE_RE = re.compile(
    r"\.portability\.|i18next|jsx-not-internationalized"
    # Fires once per dependency block in package.json -- a generic "you have dependencies" lint
    # rather than a finding about this code. Six identical copies gated one run.
    r"|package-dependencies-check"
    # bash-obfuscation-dev-null (malicious-code-ruleset): flags ANY `> /dev/null`/`2>/dev/null`
    # redirect as output-hiding obfuscation. Root-caused live (income-investor thread f0fef8ba,
    # 2026-09-26): fired on run-all-tests.sh's own `trap "... 2>/dev/null ..." EXIT` cleanup --
    # `kill $PID 2>/dev/null || true` silencing "no such process" on an already-dead PID, the most
    # ordinary shell-script idiom there is, not malware hiding its actions. Unfixable by the app
    # loop without breaking the script's own error handling, so it deadlocked adversarial-compliance's
    # rebuild cap every resume. Narrowly scoped to this ONE leaf rule -- every other
    # malicious-code-ruleset check (real obfuscation: base64/hex-encoded eval, etc.) stays fully
    # gating.
    r"|bash-obfuscation-dev-null"
)


# Lock files list TRANSITIVE dependencies -- packages this application never chose. A licence
# obligation on one of them is a decision for a human (and often has no action available at all:
# @img/sharp-* arrives with Next.js itself and cannot be removed from it), so it is reported and
# never blocking. A licence finding on the MANIFEST, which the app author does control, still gates.
_LOCK_FILE_RE = re.compile(r"(^|/)(package-lock\.json|packages\.lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Cargo\.lock|go\.sum)$")


def is_transitive_dependency_file(path: str | None) -> bool:
    """True for lock files, whose contents are resolved transitively rather than authored. Pure."""
    return bool(path) and bool(_LOCK_FILE_RE.search(path))


def is_advisory_rule(rule_id: str | None) -> bool:
    """True for rules that report a stylistic/portability preference, not a defect. Pure."""
    return bool(rule_id) and bool(_NON_GATING_RULE_RE.search(rule_id))


def risk_accepted_reason(finding: Finding) -> str | None:
    """The risk note for a vulnerability that is recorded, not gating -- or None when it gates.

    Both must hold: the package is dev-only on the scanner's own word (`dev_only`, set by
    parse_osv from `dependency_groups` and kept by _merge only when every occurrence agrees), AND
    no fixed version exists from any tool (`fixed_version` empty). No fix means no lap can clear
    it; dev-only means it never ships. Acceptance run 922d30c1 burned all 3 rebuild laps on exactly
    this (braces 3.0.3, devDependency, no fixed event) -> rebuild_cap_exceeded. Any fixed version,
    or any runtime occurrence, keeps it gating. Pure."""
    pkg = finding.package or {}
    if finding.category != "vulnerability" or not pkg.get("dev_only") or pkg.get("fixed_version"):
        return None
    return f"no fix available; dev-only: {finding.rule_id} in {pkg.get('name') or 'unknown'}@{pkg.get('version') or '?'}"


def is_gating(
    finding: Finding,
    *,
    severity_floor: str,
    introduced_ids: frozenset[str] | None,
    direct_dependencies: frozenset[str] | None = None,
    known_gap_ids: frozenset[str] | None = None,
    ignored_prefixes: frozenset[str] | None = None,
) -> bool:
    """Security gates absolutely, at or above the floor -- an inherited CVE is still exploitable.
    Quality gates only on what this pipeline introduced, so a brownfield repo's pre-existing debt
    cannot deadlock its first gate. With no baseline (greenfield) `introduced_ids` is None and
    every quality finding gates, which is the same rule.

    `known_gap_ids` is the finding_keys remediation's own `known_gaps` already explained (see
    gates/remediation_gate.accounted_for) -- security or quality, same as remediation's own gate
    draws no category distinction there. `None` (the default) excludes nothing, so every existing
    caller that predates this parameter is unaffected.

    Platform-artifact findings (the legacy test sign-in seam, its fixed password) are the
    exception: they gate whatever known_gap_ids, the floor or the path say -- a platform-generated
    backdoor is removed, never explained away, and a tests/ dir, a .gitignored build/ dir or
    .ai-dev-workflow/ is no place to hide one (R119: a project can compile or include any file).

    No_auth_bypass findings (Phase 2 U2) gate whatever the floor, known_gap_ids, the path rule or
    an advisory listing say -- except in a test file (is_bypass_test_path, U6) and, when
    `introduced_ids` is given (remediation's delta only), one already in the baseline. Code Health
    passes None, so every non-test bypass gates there; exit criterion 1 applies the run's baseline
    snapshot itself (inherited_bypass_keys).

    A design-static finding (DESIGN_STATIC_RULES) gates only when `introduced_ids` names it: a whole-tree
    scan can't tell a run's own line from legacy code, and neither can a baseline older than
    design/tokens.css, so the run says (design_tokens_gate.design_finding_keys). With None, nothing does.

    `ignored_prefixes`: see is_non_application_path -- None keeps the live-tree rule; a ScanReport
    from a clean extraction passes its own frozenset."""
    # Before the path rule (R119): a platform backdoor gates wherever it is.
    if is_platform_artifact_rule(finding.rule_id):
        return True
    if is_bypass_rule(finding.rule_id):
        return not is_bypass_test_path(finding.file) and (introduced_ids is None or finding.finding_key in introduced_ids)
    # Checked before category: a finding outside the application never gates, however severe it
    # looks, because there is nothing in the product to fix -- except a secret: one committed in vendored
    # code or build output is as live as any other, and rotating it is the fix (owner decision 2026-12-23).
    if is_non_application_path(finding.file, ignored_prefixes=ignored_prefixes) and finding.category != "secret":
        return False
    if finding.rule_id in DESIGN_STATIC_RULES:
        return introduced_ids is not None and finding.finding_key in introduced_ids
    if is_advisory_rule(finding.rule_id):
        return False
    if risk_accepted_reason(finding):
        return False
    if known_gap_ids is not None and finding.finding_key in known_gap_ids:
        return False
    return _gates_by_category(
        finding, severity_floor=severity_floor, introduced_ids=introduced_ids, direct_dependencies=direct_dependencies,
    )


def _gates_by_category(
    finding: Finding, *, severity_floor: str, introduced_ids: frozenset[str] | None,
    direct_dependencies: frozenset[str] | None,
) -> bool:
    """is_gating's category rule for a finding no earlier rule decided: an inherited lock-file licence never
    gates; security gates at or above the floor; quality gates at or above the floor and only when this
    pipeline introduced it (every quality finding with no baseline)."""
    if _is_inherited_licence(finding, direct_dependencies):
        return False
    if finding.category in SECURITY_CATEGORIES:
        return meets_or_exceeds(finding.severity, severity_floor)
    if finding.category in QUALITY_CATEGORIES:
        # The floor applies here TOO. Without it a `low` finding gates while a `low` security
        # finding does not -- observed: "Docstring coverage under threshold" (low) blocking a run
        # whose floor was `medium`, which is not a defensible reason to refuse a merge.
        if not meets_or_exceeds(finding.severity, severity_floor):
            return False
        return introduced_ids is None or finding.finding_key in introduced_ids
    return False


def _is_inherited_licence(finding: Finding, direct_dependencies: frozenset[str] | None) -> bool:
    """Whether a licence finding is an obligation inherited through a lock file, so not actionable here.

    Only when it really is inherited: with the lockfile's own direct-dependency set available, a
    licence on a package THIS project chose still gates -- it is a decision someone here made and
    can unmake. Without that set (`None`), every lock-file licence stays advisory, which is the
    older, blunter behaviour."""
    if finding.category != "license" or not is_transitive_dependency_file(finding.file):
        return False
    package_name = (finding.package or {}).get("name") if finding.package else None
    return direct_dependencies is None or not package_name or package_name not in direct_dependencies


def _unscoped_code_health_findings(
    findings: Sequence[Finding], *, ignored_prefixes: frozenset[str] | None = None
) -> list[Finding]:
    """code_health_findings before the repository's scan policy: the set a scope is counted against."""
    return [
        f for f in findings
        if (
            is_platform_artifact_rule(f.rule_id)
            or (not is_bypass_test_path(f.file) if is_bypass_rule(f.rule_id)
                else f.category == "secret" or not is_non_application_path(f.file, ignored_prefixes=ignored_prefixes))
        )
        and not is_advisory_rule(f.rule_id)
        and not risk_accepted_reason(f)
        and f.category != "license"
    ]


def code_health_findings(
    findings: Sequence[Finding], *, ignored_prefixes: frozenset[str] | None = None,
    scan_policy: Sequence[Mapping[str, Any]] = (),
) -> list[Finding]:
    """The ONE Code Health finding set (spec §5.1): application paths only (see
    is_non_application_path -- `ignored_prefixes` selects the rule, None = live tree; a secret counts on any
    path, as is_gating gates it), minus
    advisory rules, risk-accepted findings (dev-only, no fix: they never ship and no lap can clear
    them, run 922d30c1), licence findings (a legal signal, not a defect) and the findings the
    repository's declared scan policy scopes out (`scan_policy`, repo_scan_policy: a rule class that
    misfires on the repository's nature; never a secret, never a critical -- apply_scan_policy).
    No baseline, no known_gaps. ScanReport.summary()'s scored tallies, code_health_measure() and
    code_health.compute_code_health's findings/top issues all read this. A platform-artifact finding
    is kept on any path, and a no_auth_bypass one on any path but a test file, as is_gating gates
    them (R119, U6), so the score and the gate agree; an inherited bypass is taken back out per run
    (code_health.report_only_bypass, A49). Order-preserving. Pure."""
    kept, _rows = apply_scan_policy(_unscoped_code_health_findings(findings, ignored_prefixes=ignored_prefixes), scan_policy)
    return kept


def scan_policy_rows(
    findings: Sequence[Finding], *, ignored_prefixes: frozenset[str] | None = None,
    scan_policy: Sequence[Mapping[str, Any]] = (),
) -> list[dict[str, Any]]:
    """What the policy did to this scan: one row per declared scope, in policy order, with the number
    of Code Health findings it removed (0 included -- a declared scope is always disclosed). Pure."""
    _kept, rows = apply_scan_policy(_unscoped_code_health_findings(findings, ignored_prefixes=ignored_prefixes), scan_policy)
    return rows


def scope_matches(scope: Mapping[str, Any], finding: Finding) -> bool:
    """One scope against one finding: the tool (the ToolSpec name -- a finding's `sources` -- or the
    name the finding reports), the rule id (exact, or a prefix when the scope's ends in `*`), and the
    path under one of the scope's prefixes (none = anywhere). A `secret`-category or `critical`
    finding never matches, whatever the scope says: the policy is for rule classes that misfire on a
    repository's nature, not for hiding a real problem. Pure."""
    if finding.category == "secret" or finding.severity == "critical":
        return False
    tool = scope.get("tool")
    if tool != finding.tool and tool not in (finding.sources or ()):
        return False
    if not _scope_rule_matches(str(scope.get("rule_id") or ""), finding.rule_id or ""):
        return False
    return _scope_path_matches(scope.get("paths") or (), finding.file or "")


def _scope_rule_matches(rule: str, rule_id: str) -> bool:
    """A scope's rule id against a finding's: a prefix match when the scope's ends in `*`, else exact."""
    return rule_id.startswith(rule[:-1]) if rule.endswith("*") else rule_id == rule


def _scope_path_matches(paths: Any, file: str) -> bool:
    """Whether the finding's path is one of the scope's paths or under one of them; no paths = anywhere."""
    if not paths:
        return True
    path = file.lstrip("/")
    return any(path == p or path.startswith(p.rstrip("/") + "/") for p in (str(x).strip("/") for x in paths) if p)


def apply_scan_policy(
    findings: Sequence[Finding], scan_policy: Sequence[Mapping[str, Any]],
) -> tuple[list[Finding], list[dict[str, Any]]]:
    """(kept, rows): the findings no scope matched, and every scope with the count it removed. A
    finding matched by two scopes counts once, for the first. Order-preserving. Pure."""
    if not scan_policy:
        return list(findings), []
    counts = [0] * len(scan_policy)
    kept: list[Finding] = []
    for f in findings:
        hit = next((i for i, scope in enumerate(scan_policy) if scope_matches(scope, f)), None)
        if hit is None:
            kept.append(f)
        else:
            counts[hit] += 1
    rows = [
        {"tool": str(s.get("tool")), "rule_id": str(s.get("rule_id")), "paths": [str(p) for p in (s.get("paths") or [])],
         "reason": str(s.get("reason") or ""), "count": n}
        for s, n in zip(scan_policy, counts, strict=True)
    ]
    return kept, rows


def _assemble_metrics(fragments: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Merges parser fragments and computes the one cross-tool metric: hotspots, which need churn
    (git) joined against complexity (lizard). Neither tool can produce it alone."""
    metrics: dict[str, Any] = {}
    for fragment in fragments:
        for section, values in fragment.items():
            metrics.setdefault(section, {}).update(values)

    churn = metrics.get("churn") or {}
    per_file = churn.pop("_per_file", None)
    ccn_by_path = (metrics.get("complexity") or {}).pop("_by_path", {})
    if per_file:
        hotspots = sorted(
            (
                {
                    "path": path,
                    "commits": entry["commits"],
                    "lines_changed": entry["lines_changed"],
                    "ccn": ccn_by_path.get(path, 0),
                    # Churn x complexity: the file everyone keeps editing *and* nobody can read.
                    "hotspot_score": round(entry["lines_changed"] * max(ccn_by_path.get(path, 0), 1) / 100.0, 2),
                }
                for path, entry in per_file.items()
            ),
            key=lambda h: (-h["hotspot_score"], h["path"]),
        )
        churn["hotspots"] = hotspots[:20]
    return metrics


@dataclass(frozen=True)
class ToolSpec:
    """How one scanner runs: its license, command, output file, parser, version probe, applicability probe,
    accepted exit codes and whether it rebuilds the tree."""
    name: str
    license: str
    permissive: bool
    command: str
    output_path: str
    parse: Callable[[str], ParseResult]
    version_command: str
    # Applicability probe: a shell command exiting 0 when the tool has anything to look at
    # (same find-idiom the `outdated` command uses). None = always applicable. A tool ruled out
    # here records status="not_applicable" -- excluded from summary.degraded AND from the
    # security-coverage denominator, so "no Python in this repo" never reads as a degraded scan.
    applies: str | None = None
    # True when a clean, zero-finding run is expected to leave output_path unwritten (gitleaks --
    # see its own ToolSpec comment below). _run_one synthesizes an empty, successful ToolRun
    # instead of status="failed" ONLY when this is True AND the tool's own exit code says
    # "completed cleanly" (ok_exit_codes) -- a genuine crash (any other exit code) still fails.
    # False (the default) leaves every other tool's contract exactly as it is today.
    empty_output_ok: bool = False
    # The tool's own words for "there is nothing here for me to scan" (an empty repo, no package
    # manifests). When the run failed or produced no report and its output (or report) contains
    # this, the run is recorded as not_applicable -- the tool said so itself, so it is a fact about
    # the repo, not a degraded scan. Matching the tool's own message (not a find-probe of file names
    # we guessed) means a manifest type we never listed can't silently skip a security-critical tool.
    nothing_to_scan_marker: str | None = None
    # The exit codes that mean the tool ran to completion: findings or none (each tool's own
    # contract, documented on its ToolSpec and measured at its pin). Any other exit is a FAILED
    # run even when a report file exists -- a tool that errors out can still leave a valid-looking
    # empty report (osv-scanner wrote `{"results": []}` on exit 127, read as a clean scan for every
    # live-tree scan since the separate git dir; Auth Phase 3a fix round 1).
    ok_exit_codes: frozenset[int] = frozenset({0})
    # Who runs `command` (Auth Phase 3a, R2): a scanner reads repository content, so it runs as the
    # agent in the launcher's verify mode (root-owned PATH -- every tool here is a root-owned binary
    # -- fresh HOME, no user site), where a symlink to a platform secret fails like any agent read.
    # A tool that BUILDS or RESTORES the repo runs its code (MSBuild targets, npm scripts): "agent".
    runs_as: str = "agent:verify"
    # True for a tool that writes the tree's build output (bin/obj, a restore's assets file). It runs
    # under the sandbox's tree-build lock (tree_build_lock), in turn with every other platform
    # build or test, never concurrently: dotnet-docs' rebuild under a coverage replay's `dotnet test`
    # failed that run (thread ecb28cdf). A tool that only reads the tree leaves it False.
    builds_tree: bool = False


# Applicability probes (ToolSpec.applies). `-print -quit | grep -q .` = exit 0 on first hit.
_PYTHON_FILES_PROBE = (
    "find . -name '*.py' -not -path '*/node_modules/*' -not -path '*/.venv/*' "
    "-not -path '*/agent-work/*' -not -path '*/.ai-dev-workflow/*' -print -quit | grep -q ."
)


_PACKAGE_JSON_PROBE = "find . -maxdepth 3 -name package.json -not -path '*/node_modules/*' -print -quit | grep -q ."


_CSS_FILES_PROBE = (
    "find . \\( -name '*.css' -o -name '*.scss' \\) -not -path '*/node_modules/*' "
    "-not -path '*/agent-work/*' -not -path '*/.ai-dev-workflow/*' -print -quit | grep -q ."
)


_STYLE_FILES_PROBE = (
    "find . \\( " + " -o ".join(f"-name '*{suffix}'" for suffix in design_static_checks.STYLE_SUFFIXES) + " \\) "
    "-not -path '*/node_modules/*' -not -path '*/agent-work/*' -not -path '*/.ai-dev-workflow/*' -print -quit | grep -q ."
)


# Native exclude flags for the scan tools below that -- unlike scc/lizard/jscpd just above -- have
# no exclude scoping of their own, all built from _NON_APPLICATION_DIR_NAMES (the same tuple
# is_non_application_path uses), so the gate filter and what these tools actually walk can never
# drift apart the way independently hand-typed lists would.
_TRIVY_SKIP_DIRS = " ".join(
    f"--skip-dirs '{n}' --skip-dirs '**/{n}'" for n in _NON_APPLICATION_DIR_NAMES
)


_SEMGREP_EXCLUDES = " ".join(f"--exclude '{n}'" for n in _NON_APPLICATION_DIR_NAMES)


_SYFT_EXCLUDES = " ".join(
    f"--exclude './{n}/**' --exclude '**/{n}/**'" for n in _NON_APPLICATION_DIR_NAMES
)


def _checkov_skip_path_regex(names: Sequence[str]) -> str:
    """checkov's --skip-path is a regex, repeatable -- one alternation regex covers every name in one flag."""
    return r"(^|.*/)(" + "|".join(re.escape(n) for n in names) + r")(/|$)"


_CHECKOV_SKIP_PATH_REGEX = _checkov_skip_path_regex(_NON_APPLICATION_DIR_NAMES)


# Root mode (run_repo_scan(root=...)) scans a clean extraction that holds ONLY application files --
# code_health.extract_commit deletes the root-level and .gitignored non-application dirs -- so a
# non-application name deeper down is application code and must be walked (spec §5.1: moving code
# into src/vendor/ must not hide it). The tools then exclude only the scan's own output dir.
_ROOT_EXCLUDED: tuple[str, ...] = ("agent-work",)


# gitleaks has no CLI exclude flag at all (verified against its own pinned v8.30.1 source) -- its
# only mechanism is a --config TOML file's global [allowlist] block (paths/stopwords, verified
# directly against that tag's own shipped default config). The config extends gitleaks_base.py's
# base.toml (the binary's own default rules without the path entries that skip vendored code; owner
# decision 2026-12-23), never useDefault, whose allowlist would skip node_modules and vendor/.
#
# TOML LITERAL strings (single-quoted), not basic (double-quoted): a basic string only allows the
# TOML spec's own fixed escape set (\b \t \n \f \r \" \\ \uXXXX \UXXXXXXXX) -- re.escape's `\-`
# (produced for every name containing a hyphen, e.g. "agent-work" -> 'agent\-work') is NOT one of
# them, so a double-quoted rendering would make gitleaks fail to even load the config and exit
# non-zero on every run -- silently defeating this tool's own empty_output_ok handling below by
# turning a diagnosed "clean scan" case into an undiagnosed "bad config" one instead. A literal
# string has zero escape processing (its only forbidden character is a literal single quote, which
# none of these names or stopwords contain), so `\-`/`\.` from re.escape round-trip verbatim with no
# TOML-level meaning at all -- gitleaks' OWN shipped default config uses this exact convention
# (`'''...'''` for its own regex-bearing entries). Parsed with tomllib in this module's own
# self-check below, not just eyeballed.
def _gitleaks_allowlist_paths(names: Sequence[str]) -> str:
    """Top-level directory names as gitleaks TOML path patterns (literal strings), comma-joined. Anchored: a
    nested agent-work/ is application code (spec §5.1), and gitleaks reports paths relative to the scan root."""
    return ", ".join(f"'^{re.escape(n)}/'" for n in names)


# Generic, stack-agnostic placeholder-secret tokens -- broadly true regardless of which of this
# pipeline's 5 tech-stack templates generated the scanned app (none of them document a
# framework-specific false-positive pattern to encode instead, so there is nothing more specific to
# align to).
_GITLEAKS_STOPWORDS = ", ".join(
    f"'{w}'" for w in ("example", "changeme", "placeholder", "test", "xxxxxxxx", "your_api_key_here", "redacted")
)


def _gitleaks_exclude_config(extra_stopwords: Sequence[str] = (), extra_allow_paths: Sequence[str] = ()) -> str:
    """Builds gitleaks' --config TOML: the fixed base allowlist above, plus any org-configured
    extras (org_settings.py's gitleaks_extra_stopwords/gitleaks_extra_allow_paths, threaded in by
    org_gitleaks_allowlist() below). Extra stopwords get the SAME no-escaping treatment as
    _GITLEAKS_STOPWORDS (literal substrings, not regex) -- they're appended as-is. Extra
    allow-paths are appended UNESCAPED, unlike _gitleaks_allowlist_paths' `re.escape(n)` above:
    that escaping is specific to turning a plain directory NAME into a regex-safe literal
    fragment, not a general "how we handle path patterns" convention -- an org's own allow-path
    (e.g. "**/e2e/**") is meant to already BE a regex, and re.escape-ing it would silently turn a
    working pattern into one that can never match, with no error anywhere. Callers must reject
    any extra containing a literal single quote before it reaches here (org_settings.py's
    set_gitleaks_allowlist already does) -- see the TOML-literal-string comment above this
    function for why that one character is the only thing that can corrupt this."""
    base_paths = _gitleaks_allowlist_paths(_ROOT_EXCLUDED)
    paths = ", ".join((base_paths, *(f"'{p}'" for p in extra_allow_paths))) if extra_allow_paths else base_paths
    stopwords = ", ".join((_GITLEAKS_STOPWORDS, *(f"'{w}'" for w in extra_stopwords))) if extra_stopwords else _GITLEAKS_STOPWORDS
    base = posixpath.join(posixpath.dirname(posixpath.dirname(_bin("gitleaks"))), "base.toml")
    return (
        f"[extend]\npath = '{base}'\n\n"
        f"[allowlist]\npaths = [{paths}]\nstopwords = [{stopwords}]\n"
    )


def _build_gitleaks_command(extra_stopwords: Sequence[str] = (), extra_allow_paths: Sequence[str] = ()) -> str:
    """The gitleaks ToolSpec's own `command` (see that ToolSpec's own comment for the `dir` vs
    deprecated `detect` history and the nested-`sh -c` shell-grammar fix). Extracted into a
    function -- rather than a static f-string -- so run_repo_scan can rebuild it per-scan with an
    org's own extra allowlist entries merged in; called with no arguments, this returns exactly
    today's command, byte-for-byte.

    --ignore-gitleaks-allow: an inline `gitleaks:allow` comment never hides a secret (verified at the
    8.30.1 pin: 0 -> 1 finding, exit 0). `-i /dev/null` does NOT stop 8.30.1 loading <source>/.gitleaksignore
    (cmd/root.go always does): only Code Health's extraction is safe from one, because it deletes the file.
    `--config` already outranks a repo .gitleaks.toml (gitleaks' own precedence order)."""
    config = _gitleaks_exclude_config(extra_stopwords, extra_allow_paths)
    # Plain implicit concatenation of ordinary literals -- NOT one triple-quoted string: inside
    # '''...''' the quote marks, line break and indentation between the pieces are literal text, which
    # handed sh a command named newline+spaces+"gitleaks" (exit 127, see _demo).
    inner = (
        f"printf '%s' {shlex.quote(config)} > agent-work/gitleaks-exclude.toml && "
        f"{_bin('gitleaks')} dir --config agent-work/gitleaks-exclude.toml --ignore-gitleaks-allow -i /dev/null "
        "--report-format json "
        "--report-path agent-work/gitleaks.json --exit-code 0"
    )
    return f"sh -c {shlex.quote(inner)}"


# jscpd's ignore list, split in two: directories it never walks on a live tree (.git plus every
# non-application name -- root mode keeps only the output dir), and the duplication-policy patterns
# that apply everywhere (tests, migrations, minified and generated files).
_JSCPD_DIR_IGNORES: tuple[str, ...] = (".git", *_NON_APPLICATION_DIR_NAMES)


_JSCPD_POLICY_IGNORES: tuple[str, ...] = (
    "**/*.min.js", "**/*.d.ts", "**/migrations/**", "**/*.test.*", "**/*.spec.*", "**/tests/**",
    "**/__tests__/**", "**/*Tests.cs", "**/*.Tests/**", "**/drizzle/meta/**", "**/.wrangler/**", "**/*.snap",
)


def _build_jscpd_command(
    max_duplication_percent: float | None = None, *, dir_ignores: Sequence[str] = _JSCPD_DIR_IGNORES,
) -> str:
    """The jscpd ToolSpec's own `command` (see that ToolSpec's own comment for why the ignore list
    is load-bearing). Extracted into a function -- rather than a static f-string -- so
    run_repo_scan can rebuild it per-scan against config.py's live MAX_DUPLICATION_PERCENT; called
    with no arguments, this reads that live value itself. `dir_ignores`: root mode passes
    _ROOT_EXCLUDED."""
    if max_duplication_percent is None:
        max_duplication_percent = workflow_config.MAX_DUPLICATION_PERCENT
    ignores = ",".join([f"**/{d}/**" for d in dir_ignores] + list(_JSCPD_POLICY_IGNORES))
    return (
        "printf '{}' > agent-work/jscpd-platform.json && "
        f"{_bin('jscpd')} . --config agent-work/jscpd-platform.json --threshold {max_duplication_percent} "
        "--reporters json --output agent-work/jscpd --silent "
        # jscpd's C# format is `csharp`; `c-sharp` matched nothing, so C# duplication went unmeasured.
        "--format 'typescript,tsx,javascript,jsx,csharp,python' "
        f'--ignore "{ignores}"'
    )


def _build_trivy_command(skip_dirs: str = _TRIVY_SKIP_DIRS) -> str:
    """`--ignorefile /dev/null --config /dev/null`: a repo .trivyignore or trivy.yaml never narrows
    the scan (verified at the 0.74.0 pin: 4 -> 7 vulnerabilities, and a repo `severity: CRITICAL`
    -> 0 without the flag). `skip_dirs`: root mode passes "--skip-dirs 'agent-work'" (root-anchored
    -- a nested src/agent-work/ is still scanned, verified).
    `--skip-check-update --skip-version-check`: no network at all, so every container scans alike.
    Without the first, trivy downloads its misconfig check bundle on first use (from a registry, at
    whatever version is current) and then reports it in `--version` -- a long-lived session sandbox
    and a fresh light-job sandbox disagreed on the Code Health toolchain digest for the same commit.
    With it, trivy uses the checks embedded in the pinned binary (it logs "Falling back to embedded
    checks" -- expected, exit 0; verified at the 0.74.0 pin, same findings)."""
    return (
        f"{_trivy_db_guard()}{_bin('trivy')} fs --offline-scan --skip-db-update --skip-java-db-update --skip-check-update --skip-version-check "
        f"--cache-dir {workflow_config.TRIVY_DB_DIR} --ignorefile /dev/null --config /dev/null "
        "--scanners vuln,misconfig,license,secret --format json --output agent-work/trivy.json "
        f"{skip_dirs} ."
    )


# Root mode, both semgrep passes (fix round 1): the extraction sits in a sandbox-writable dir, so a
# `.git` planted in a parent would make semgrep git-aware -- its info/exclude, and the .gitignore and
# .semgrepignore files from that repo's root down, would hide files while the SARIF still lists every
# rule. `--no-git-ignore` stops the git listing and .gitignore reads; `--project-root .` keeps the
# scan dir the project root, so only its own .semgrepignore (the platform's) is read. Verified at the
# 1.175.0 pin with a parent repo excluding `*`: --no-git-ignore alone still read the parent's
# .semgrepignore. A security boundary, not a tunable.
_SEMGREP_ROOT_MODE_FLAGS = "--no-git-ignore --project-root ."


def _build_semgrep_command(excludes: str = _SEMGREP_EXCLUDES, config: str | None = None) -> str:
    """`--disable-nosem`: an inline nosem/nosemgrep comment never hides a finding (spec §6.2(3);
    verified at the 1.175.0 pin -- its SARIF already kept them, tagged `suppressions`, which
    parse_semgrep ignores). The `nosem` tool reports each comment. Root mode passes
    _SEMGREP_ROOT_MODE_FLAGS in place of the excludes: code_health.extract_commit writes the platform
    .semgrepignore instead. `--timeout`/`--timeout-threshold 0`: semgrep's default 5 s per-rule limit
    dropped matches on a busy host (measured: 36, 41 and 45 matches for one tree), and its default
    threshold then skipped the rest of the file; the limit is a live setting, so callers rebuild this
    command at point of use (_with_live_commands, root mode). `config`: the --config argument(s) in place of
    the whole SEMGREP_RULES_DIR (codescan's default profile lists each vendored pack, leaving the platform
    pack out: semgrep prefixes a rule id with its rule file's path, so the ids are the same either way)."""
    config = config or f"--config {workflow_config.SEMGREP_RULES_DIR}"
    return (
        f"{_bin('semgrep')} scan {config} --metrics=off --disable-nosem "
        f"--timeout {int(workflow_config.SEMGREP_RULE_TIMEOUT_SECONDS)} --timeout-threshold 0 --sarif --output "
        f"agent-work/semgrep.sarif {excludes} ."
    )


def unfiltered_root(root: str) -> str:
    """Root mode: where ratifyr's code_health.extract_commit keeps the commit's UNFILTERED tracked tree (hard
    links, made before it drops anything), beside the extraction `root`. Only the platform pass reads it."""
    return f"{root}.full"


def _build_semgrep_platform_command(root: str | None = None, tree: str | None = None) -> str:
    """The platform rule pack's own pass (Task 0c, R119): the pack alone, read from the fixed
    PLATFORM_RULES_DIR that no setting moves (R148), over every path. No ignore
    file (`--x-ignore-semgrepignore-files`: neither the repo's .semgrepignore nor semgrep's built-in
    default, which skips tests/, build/, vendor/ at any depth), no size limit (`--max-target-bytes 0`;
    the default skips files over 1 MB), no per-file time limit (`--timeout 0`; a timed-out file is
    otherwise skipped silently) -- each verified at the 1.175.0 pin. Live tree (and codescan's prepared
    copy, which holds no .git): semgrep's git-aware file list (tracked files, a .gitignored one included, plus
    untracked unignored ones) minus the scanners' own output dir. `root`: scan unfiltered_root(root) instead
    -- the commit's tracked files before any drop -- writing into root's agent-work/, never git-aware
    (_SEMGREP_ROOT_MODE_FLAGS). `tree`: with `root`, scan this folder instead of unfiltered_root(root) (codescan's
    --platform-tree). ratifyr drops its platform-written paths after parsing, as for every tool."""
    rules = f"--config {PLATFORM_RULES_DIR} --metrics=off --disable-nosem --x-ignore-semgrepignore-files"
    limits = "--max-target-bytes 0 --timeout 0"
    if root is None:
        return f"{_bin('semgrep')} scan {rules} {limits} --exclude /agent-work --sarif --output agent-work/semgrep-platform.sarif ."
    output = shlex.quote(f"{root}/agent-work/semgrep-platform.sarif")
    return (f"cd {shlex.quote(tree or unfiltered_root(root))} && {_bin('semgrep')} scan {rules} {limits} {_SEMGREP_ROOT_MODE_FLAGS} "
            f"--sarif --output {output} .")


# semgrep's success exit codes -- see the `semgrep` ToolSpec for the measured contract.
_SEMGREP_OK_EXIT_CODES = frozenset({0, 1, 2})


def _build_checkov_command(skip_path_regex: str = _CHECKOV_SKIP_PATH_REGEX) -> str:
    """No flag makes checkov 3.3.16 ignore a repo .checkov.yaml (verified: `--config-file <platform>`
    still applies it, `--config-file /dev/null` is a usage error), so the Code Health extraction
    deletes that file instead (code_health.extract_commit)."""
    return (
        f"{_bin('checkov')} --directory . --compact --quiet --skip-path '{skip_path_regex}' "
        "--output json > agent-work/checkov.json"
    )


# The model credentials every provisioner bakes into the sandbox env (sandbox.provider.
# runtime_auth_env). Stripped from every scan exec: scanners parse repository content, and a
# repo-controlled config, plugin or shimmed binary must never see the org's coding-agent credential
# (spec §5.1). _demo pins this tuple to runtime_auth_env, so a new credential name cannot slip by.
_TOOL_ENV_STRIP: tuple[str, ...] = ("ANTHROPIC_API_KEY", "COPILOT_GITHUB_TOKEN")


def tool_shell(command: str, *, root: str | None = None) -> str:
    """Every scan exec's shell line: the credentials unset, `LC_ALL=C` (determinism),
    `PYTHONNOUSERSITE=1` (see _run_one), `SEMGREP_ENABLE_VERSION_CHECK=0` (no network call, and
    `semgrep --version` prints only the version), then an explicit `sh -c` so that environment
    reaches EVERY part of a compound command -- a bare `VAR=x a && b` prefix reaches only `a`.
    `root`: run inside that directory (run_repo_scan's root mode). Output is 2>&1-merged."""
    inner = f"cd {shlex.quote(root)} && {command}" if root else command
    unset = " ".join(f"-u {name}" for name in _TOOL_ENV_STRIP)
    return f"env {unset} LC_ALL=C PYTHONNOUSERSITE=1 SEMGREP_ENABLE_VERSION_CHECK=0 sh -c {shlex.quote(inner)} 2>&1"


def _unusable_output(
    spec: ToolSpec, result: Any, raw: str | None, tool_output: str, exited_ok: bool,
) -> tuple[dict[str, str], str] | None:
    """(run.update fields, failure reason or "") when the tool's output must not be parsed; None
    when it can be. Empty fields: a clean empty scan. A reason: _run_one logs it as a failure."""
    if not exited_ok or raw is None or not raw.strip():
        if exited_ok and spec.empty_output_ok:
            # A clean run can legitimately leave --report-path unwritten -- a successful exit with no
            # output IS the empty scan, not a crash (gitleaks' own exit-code contract: a genuine
            # internal error always exits non-zero, checked BEFORE --exit-code's value is ever
            # consulted -- verified against the pinned v8.30.1 tag's own cmd/root.go). run["status"]
            # and run["findings"] already default to "ok"/0 above; return shape matches
            # parse_gitleaks's own empty-result return exactly, so downstream aggregation treats this
            # identically to a real empty scan.
            return {}, ""
        marker = spec.nothing_to_scan_marker
        if marker and (marker in tool_output or marker in (raw or "")):
            return {"status": "not_applicable", "notes": marker}, ""
        why = (
            f"exited {result.returncode}, outside its success codes {sorted(spec.ok_exit_codes)}" if not exited_ok
            else f"no readable output at {spec.output_path} (exit {result.returncode})"
        )
        return {"status": "failed", "notes": f"{why} -- command output: {tool_output}"}, why
    return None


def _extract_db_version(version_output: str) -> str | None:
    """trivy prints its baked vulnerability DB's UpdatedAt alongside its own version. Recording it
    is what lets a delta distinguish "the code changed" from "the database changed"."""
    match = _TRIVY_DB_RE.search(version_output)
    return match.group(1).strip() if match else None
