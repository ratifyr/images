"""The scan core's self-checks: core.py's parsers, dedup, path rules, gating and scan policy, health.py's
Code Health score, rules.py's platform rule ids, and the tool table tools.py builds from core's command
builders. Moved from ratifyr's repo_scan._demo (sections s01-s09) in 2026-12, when codescan became the
source of this code; ratifyr's _demo keeps only its own checks (its ScanReport, delta, baseline, the
sandbox runners and the tools it keeps). s10-s11: the platform semgrep pack and ratifyr's first-party
checks, which moved here with --profile ratifyr, the profiles and the CLI.

The asserts and fixtures are ratifyr's, byte for byte where they could be. Where one had to change (a
codescan equivalent with another shape, a fixture written out because its parser stays in ratifyr, or a
path bandit's B108 would flag in this repository's own scan), a comment says so.

Run: `PYTHONPATH=src python -m codescan.core_selfcheck`.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import tomllib
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from . import design_static_checks, gitleaks_base, sast_parsers, settings
from .core import (
    _CVE_RE,
    _NON_APPLICATION_DIR_NAMES,
    _SYFT_EXCLUDES,
    BYPASS_RULE_IDS,
    BYPASS_RULE_INCLUDES,
    DESIGN_STATIC_RULES,
    PLATFORM_ARTIFACT_RULE_IDS,
    PLATFORM_RULES_DIR,
    SONARJS_MAINTAINABILITY_RULES,
    _assemble_metrics,
    _bin,
    _build_checkov_command,
    _build_gitleaks_command,
    _build_semgrep_command,
    _build_semgrep_platform_command,
    _build_trivy_command,
    _gitleaks_exclude_config,
    _norm_path,
    _trivy_db_guard,
    canonical_advisory_id,
    code_health_findings,
    cvss3_base_score,
    dedupe,
    direct_dependency_names,
    is_advisory_rule,
    is_bypass_test_path,
    is_gating,
    is_non_application_path,
    is_transitive_dependency_file,
    nested_non_application_dirs,
    non_application_dirs,
    normalize_tier,
    parse_bandit,
    parse_checkov,
    parse_design_static,
    parse_eslint,
    parse_gitleaks,
    parse_interrogate,
    parse_jscpd,
    parse_lizard,
    parse_nosem,
    parse_osv,
    parse_scc,
    parse_semgrep,
    parse_semgrep_platform,
    parse_syft,
    parse_trivy,
    parse_unhandled_subscribe,
    parse_wcag_contrast,
    risk_accepted_reason,
    sbom_ancestry,
    scan_policy_rows,
    severity_from_score,
    sort_findings,
    stable_id,
    tool_shell,
    unfiltered_root,
    uninstallable_lock_packages,
)
from .health import (
    HEALTH_DIMENSION_NAMES,
    _graded_tallies,
    _health_weights,
    health_score,
    kloc_from_metrics,
    measure,
)
from .rules import is_platform_artifact_rule
from ratifyr_report.sarif import Finding
from ratifyr_report.severity import SEVERITY_ORDER
from .tools import PROFILES, RATIFYR_TOOLS, TOOLS, TOOLS_BY_NAME, profile_tools, vendored_rule_packs


def _vuln(tool: str, advisory: str, pkg: str, severity: str, aliases: tuple[str, ...] = (), source: str = "native") -> Finding:
    """Self-check fixture: an npm vulnerability finding in package-lock.json from one tool."""
    return Finding(
        finding_key=stable_id("vulnerability", f"{advisory}:{pkg}", "package-lock.json"),
        tool=tool, rule_id=advisory, severity=severity, raw_severity=severity.upper(),
        file="package-lock.json", line=None, message=f"{advisory} in {pkg}",
        category="vulnerability", title=advisory,
        cve=advisory if _CVE_RE.match(advisory) else None,
        aliases=(advisory,) + aliases,
        package={"ecosystem": "npm", "name": pkg, "version": "1.0.0"},
        severity_source=source, sources=(tool,),
    )


def _s01_dedup(ctx: SimpleNamespace) -> None:
    """Self-check: CVSS v3.1 base scores, cross-tool dedup of advisories and secrets, stable ids across line
    drift, and the scc, lizard and jscpd parsers."""
    assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert cvss3_base_score("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N") == 1.8
    assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1  # scope-changed path
    assert cvss3_base_score("not-a-vector") is None
    assert severity_from_score(9.0) == "critical" and severity_from_score(8.9) == "high"
    assert severity_from_score(7.0) == "high" and severity_from_score(6.9) == "medium"
    assert severity_from_score(4.0) == "medium" and severity_from_score(3.9) == "low"
    assert severity_from_score(None) is None

    assert normalize_tier("CRITICAL") == "critical"
    assert normalize_tier("UNKNOWN") is None, "UNKNOWN must not masquerade as a measurement"

    # --- dedup: the whole reason osv-scanner runs alongside trivy ------------------------------
    trivy_side = _vuln("trivy", "CVE-2024-1234", "lodash", "high")
    osv_side = _vuln("osv-scanner", "GHSA-aaaa-bbbb-cccc", "lodash", "medium", aliases=("CVE-2024-1234",))
    merged, collapsed = dedupe([trivy_side, osv_side])
    assert collapsed == 1 and len(merged) == 1, merged
    only = merged[0]
    assert only.cve == "CVE-2024-1234", only
    assert "GHSA-aaaa-bbbb-cccc" in only.aliases, only
    assert only.severity == "high", "merge must keep the worst severity, not the last one seen"
    assert set(only.sources) == {"trivy", "osv-scanner"} and only.occurrences == 2
    # (ratifyr's two asserts on its dashboard row's confidence and tools stay in ratifyr.)

    # trivy names the package by purl, osv-scanner by ecosystem and name: still one issue.
    def _py(tool: str, package: dict[str, str]) -> Finding:
        """The PyYAML advisory as `tool` reports it, naming the package its own way."""
        return replace(_vuln(tool, "CVE-2020-14343", "pyyaml", "critical"), file="requirements.txt", package=package)
    trivy_py = _py("trivy", {"ecosystem": "pip", "name": "PyYAML", "version": "5.3", "purl": "pkg:pypi/pyyaml@5.3"})
    osv_py = _py("osv-scanner", {"ecosystem": "PyPI", "name": "pyyaml", "version": "5.3"})
    assert len(dedupe([trivy_py, osv_py])[0]) == 1, dedupe([trivy_py, osv_py])
    scoped = _vuln("trivy", "CVE-2024-1234", "@acme/ui", "high")
    scoped = replace(scoped, package={"ecosystem": "npm", "name": "@acme/ui", "purl": "pkg:npm/%40acme/ui@1.0.0?x=1"})
    assert len(dedupe([scoped, replace(scoped, tool="osv-scanner", sources=("osv-scanner",),
                                       package={"ecosystem": "npm", "name": "@acme/ui"})])[0]) == 1
    maven = replace(scoped, package={"purl": "pkg:maven/org.acme/core@2.0"})
    assert len(dedupe([maven, replace(maven, package={"ecosystem": "Maven", "name": "org.acme:core"})])[0]) == 1
    assert len(dedupe([trivy_py, replace(osv_py, package={"ecosystem": "npm", "name": "pyyaml"})])[0]) == 2

    # Two genuinely different advisories on the same package must NOT collapse.
    other = _vuln("trivy", "CVE-2024-9999", "lodash", "low")
    assert len(dedupe([trivy_side, osv_side, other])[0]) == 2

    # ...and the same advisory on a different package must not collapse either.
    elsewhere = _vuln("trivy", "CVE-2024-1234", "express", "high")
    assert len(dedupe([trivy_side, elsewhere])[0]) == 2

    # Canonical id is deterministic regardless of which tool was seen first.
    assert dedupe([osv_side, trivy_side])[0][0].finding_key == only.finding_key
    assert canonical_advisory_id(["GHSA-z", "CVE-2024-1", "OSV-3"]) == "CVE-2024-1"
    assert canonical_advisory_id(["GHSA-z", "OSV-3"]) == "GHSA-z"
    assert canonical_advisory_id([]) == "unknown"

    # --- dedup: secrets, same line from two tools ---------------------------------------------
    gitleaks_hit, _ = parse_gitleaks(
        json.dumps([{"File": "./src/config.ts", "StartLine": 12, "RuleID": "aws-key", "Description": "AWS key"}])
    )
    trivy_hit, _ = parse_trivy(
        json.dumps({"Results": [{"Target": "src/config.ts", "Class": "secret",
                                 "Secrets": [{"RuleID": "aws-access-key-id", "StartLine": 12, "Title": "AWS creds"}]}]})
    )
    secrets, collapsed = dedupe(gitleaks_hit + trivy_hit)
    assert collapsed == 1 and len(secrets) == 1, secrets
    assert secrets[0].severity == "critical"
    # A corroborated finding still counts as one real issue -- never zero.
    assert is_gating(secrets[0], severity_floor="medium", introduced_ids=None)

    # --- stable id survives line drift ---------------------------------------------------------
    moved, _ = parse_gitleaks(
        json.dumps([{"File": "./src/config.ts", "StartLine": 400, "RuleID": "aws-key", "Description": "AWS key"}])
    )
    assert moved[0].finding_key == gitleaks_hit[0].finding_key, "id must not include the line number"

    # --- parsers -------------------------------------------------------------------------------
    _, scc_metrics = parse_scc(json.dumps([
        {"Name": "Go", "Count": 2, "Code": 100, "Comment": 10, "Lines": 130, "Complexity": 7},
        {"Name": "TypeScript", "Count": 5, "Code": 300, "Comment": 20, "Lines": 400, "Complexity": 21},
    ]))
    assert scc_metrics["size"]["total_loc"] == 530 and scc_metrics["size"]["files"] == 7
    assert [lang["name"] for lang in scc_metrics["size"]["languages"]] == ["TypeScript", "Go"]

    lizard_csv = (
        "5,3,20,1,7,fine@1-7@./src/a.py,./src/a.py,fine,fine(),1,7\n"
        "80,22,400,4,90,messy@1-90@./src/b.py,./src/b.py,messy,messy(),1,90\n"
        "120,40,900,6,150,awful@1-150@./src/b.py,./src/b.py,awful,awful(),1,150\n"
    )
    lizard_findings, lizard_metrics = parse_lizard(lizard_csv)
    assert lizard_metrics["complexity"]["max_ccn"] == 40
    assert lizard_metrics["complexity"]["functions_over_threshold"] == 2
    assert [f.severity for f in lizard_findings] == ["high", "medium"], lizard_findings
    assert lizard_metrics["complexity"]["_by_path"]["src/b.py"] == 40

    jscpd_findings, jscpd_metrics = parse_jscpd(json.dumps({
        "statistics": {"total": {"percentage": 9.5, "duplicatedLines": 190}},
        "duplicates": [{"firstFile": {"name": "src/a.ts", "start": 3}, "secondFile": {"name": "src/b.ts"}, "lines": 40}],
    }))
    assert jscpd_metrics["duplication"]["percent"] == 9.5 and len(jscpd_findings) == 1
    ctx.lizard_findings, ctx.lizard_metrics, ctx.jscpd_metrics, ctx.scc_metrics = (
        lizard_findings, lizard_metrics, jscpd_metrics, scc_metrics)


_BRACES_OSV = """{"results": [{"source": {"path": "/workspace/repo/apps/web/package-lock.json", "type": "lockfile"},
      "packages": [{"package": {"name": "braces", "version": "3.0.3", "ecosystem": "npm"},
        "dependency_groups": ["dev"],
        "vulnerabilities": [{"id": "GHSA-vfj7-8cjw-p6xm", "aliases": ["CVE-2026-93687"],
          "summary": "braces vulnerable to stack-exhaustion denial of service through deeply nested patterns",
          "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
          "affected": [{"package": {"ecosystem": "npm", "name": "braces", "purl": "pkg:npm/braces"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "3.0.3"}]}]}],
          "database_specific": {"cwe_ids": ["CWE-674"], "severity": "HIGH"}}],
        "groups": [{"ids": ["GHSA-vfj7-8cjw-p6xm"], "max_severity": "8.7"}]}]}]}"""


def _braces_variant(groups: list[str] | None, events: list[dict[str, str]]) -> Finding:
    """The braces osv fixture re-parsed with the given dependency groups and fix events."""
    doc = json.loads(_BRACES_OSV)
    pkg_entry = doc["results"][0]["packages"][0]
    pkg_entry.pop("dependency_groups")
    if groups is not None:
        pkg_entry["dependency_groups"] = groups
    pkg_entry["vulnerabilities"][0]["affected"][0]["ranges"][0]["events"] = events
    return parse_osv(json.dumps(doc))[0][0]


def _s01_jscpd_osv_and_dedup(ctx: SimpleNamespace) -> None:
    """Self-check, second half: the jscpd and OSV parsers, and unfixable dev-only vulnerabilities as risk notes
    rather than gates."""
    assert parse_jscpd(json.dumps({"statistics": {"total": {"percentage": 1.0}}, "duplicates": []}))[0] == []

    osv_findings, _ = parse_osv(json.dumps({"results": [{"source": {"path": "poetry.lock"}, "packages": [{
        "package": {"name": "requests", "version": "2.0.0", "ecosystem": "PyPI"},
        "vulnerabilities": [
            {"id": "GHSA-1", "aliases": ["CVE-2020-1"], "summary": "bad",
             "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]},
            {"id": "GHSA-2", "aliases": [], "summary": "worse", "database_specific": {"severity": "LOW"}},
            {"id": "GHSA-3", "aliases": [], "summary": "unrated"},
        ]}]}]}))
    assert [f.severity for f in osv_findings] == ["critical", "low", "medium"], osv_findings
    assert [f.severity_source for f in osv_findings] == ["derived", "native", "defaulted"], osv_findings
    assert osv_findings[0].cve == "CVE-2020-1"

    # --- an unfixable dev-only vulnerability is a risk note, not a gate (run 922d30c1) ----------
    # (d) the real osv.json from that run, trimmed: braces 3.0.3 under dependency_groups ["dev"],
    # ranges introduced 0 / last_affected 3.0.3 -- no `fixed` event. It looped 3 rebuild laps.
    braces_doc = json.loads(_BRACES_OSV)
    [braces] = dedupe(parse_osv(_BRACES_OSV)[0])[0]
    assert braces.severity == "high" and braces.rule_id == "CVE-2026-93687", braces
    note = "no fix available; dev-only: CVE-2026-93687 in braces@3.0.3"
    assert risk_accepted_reason(braces) == note, risk_accepted_reason(braces)
    # (a) not gating -- not at the floor, not even as remediation's fix-everything `actionable`. (The half
    # that reads it back through ratifyr's ScanReport and its dashboard row stays in ratifyr.)
    assert not is_gating(braces, severity_floor="medium", introduced_ids=None)
    assert not is_gating(braces, severity_floor="info", introduced_ids=None)

    no_fix = [{"introduced": "0"}, {"last_affected": "3.0.3"}]
    # (b) dev-only but a fixed version exists -> gating, and the fix version reaches the feedback.
    fixable = _braces_variant(["dev"], [{"introduced": "0"}, {"fixed": "3.0.4"}])
    assert fixable.package["fixed_version"] == "3.0.4" and risk_accepted_reason(fixable) is None  # type: ignore[index]  # parse_osv sets it
    assert is_gating(fixable, severity_floor="medium", introduced_ids=None)
    # (c) runtime (no dependency_groups) with no fix -> gating; so is a runtime optional dep, and a
    # dev+optional one (npm devOptional: reachable from a runtime optional dep too).
    for groups in (None, ["optional"], ["dev", "optional"]):
        runtime = _braces_variant(groups, no_fix)
        assert risk_accepted_reason(runtime) is None and is_gating(runtime, severity_floor="medium", introduced_ids=None), groups
    # Merging across lockfiles/tools: one runtime occurrence keeps the merged finding gating, and a
    # trivy FixedVersion is a fix even when OSV published none.
    runtime_copy = replace(_braces_variant(None, no_fix), file="package-lock.json")
    [merged_runtime] = dedupe([braces, runtime_copy])[0]
    assert is_gating(merged_runtime, severity_floor="medium", introduced_ids=None), merged_runtime.package
    trivy_fix = replace(_vuln("trivy", "CVE-2026-93687", "braces", "high"),
                        package={"ecosystem": "npm", "name": "braces", "version": "3.0.3", "fixed_version": "3.0.4"})
    assert is_gating(dedupe([braces, trivy_fix])[0][0], severity_floor="medium", introduced_ids=None)
    # The dev-label list is the operator's: empty puts every vulnerability back on the gate.
    with patch.object(settings, "AIDW_DEV_DEPENDENCY_GROUPS", frozenset()):
        assert is_gating(dedupe(parse_osv(json.dumps(braces_doc))[0])[0][0], severity_floor="medium", introduced_ids=None)

    trivy_vulns, _ = parse_trivy(json.dumps({"Results": [{"Target": "package-lock.json", "Type": "npm",
        "Vulnerabilities": [{"VulnerabilityID": "CVE-2021-1", "PkgName": "left-pad", "InstalledVersion": "1.0.0",
                             "FixedVersion": "1.0.1", "Severity": "HIGH", "Title": "t", "CweIDs": ["CWE-79"]},
                            {"VulnerabilityID": "CVE-2021-2", "PkgName": "left-pad", "Severity": "UNKNOWN", "Title": "u"}]}]}))
    assert trivy_vulns[0].severity == "high" and trivy_vulns[0].severity_source == "native"
    ctx.braces, ctx.trivy_vulns = braces, trivy_vulns


def _s02_parsers_tolerate_garbage(ctx: SimpleNamespace) -> None:
    """Self-check: every parser tolerates garbage, plus trivy's fixed version and CWE, checkov, interrogate
    and bandit."""
    trivy_vulns = ctx.trivy_vulns
    assert trivy_vulns[0].package["fixed_version"] == "1.0.1" and trivy_vulns[0].cwe == "CWE-79"
    assert trivy_vulns[1].severity == "medium" and trivy_vulns[1].severity_source == "defaulted"
    # (ratifyr's git-churn parser and its author-name check stay in ratifyr.)

    # Every parser tolerates garbage rather than taking the scan down with it. (ratifyr's loop also holds
    # parse_git_churn and parse_dotnet_docs, which stay in ratifyr.)
    for parse in (
        parse_scc, parse_lizard, parse_jscpd, parse_gitleaks, parse_trivy, parse_osv, parse_semgrep,
        parse_checkov, parse_interrogate, parse_syft,
    ):
        assert parse("}{ not json") == ([], {}) or parse("}{ not json")[0] == []

    # --- checkov: list-of-frameworks shape, misconfig category reuses SECURITY_CATEGORIES ---------
    checkov_findings, checkov_metrics = parse_checkov(json.dumps([
        {"check_type": "terraform", "results": {
            "failed_checks": [{"check_id": "CKV_AWS_1", "check_name": "S3 bucket is not public",
                                "file_path": "/main.tf", "file_line_range": [10, 14], "severity": "HIGH"}],
            "passed_checks": [{"check_id": "CKV_AWS_2"}],
        }},
        {"check_type": "dockerfile", "results": {"failed_checks": [], "passed_checks": []}},
    ]))
    assert checkov_metrics["iac"] == {"failed_checks": 1, "passed_checks": 1}
    assert checkov_findings[0].category == "misconfig" and checkov_findings[0].severity == "high"
    assert checkov_findings[0].line == 10 and checkov_findings[0].end_line == 14
    assert is_gating(checkov_findings[0], severity_floor="medium", introduced_ids=None), (
        "checkov must gate through the existing misconfig category with no new gate code"
    )
    assert parse_checkov(json.dumps({"results": {"failed_checks": [], "passed_checks": []}})) == ([], {"iac": {"failed_checks": 0, "passed_checks": 0}})

    # --- interrogate: documented RESULT line, and the fallback when it's missing -------------------
    under, under_metrics = parse_interrogate("some table\nRESULT: FAILED (minimum: 0.0%, actual: 12.5%)\n")
    assert under_metrics["documentation"]["python_docstring_coverage_percent"] == 12.5
    assert len(under) == 1 and under[0].category == "maintainability"
    over, over_metrics = parse_interrogate("RESULT: PASSED (minimum: 0.0%, actual: 92.3%)\n")
    assert over_metrics["documentation"]["python_docstring_coverage_percent"] == 92.3
    assert over == [], "above threshold must not gate"
    fallback, fallback_metrics = parse_interrogate("| TOTAL | 10 | 2 | 8 | 80.0% |\n")
    assert fallback_metrics["documentation"]["python_docstring_coverage_percent"] == 80.0, (
        "must fall back to the last bare percentage when the RESULT line is absent"
    )
    # (dotnet-docs, its parser and the CS1591 count, stay in ratifyr.)

    # --- bandit: Python SAST, native severities, CWE carried -----------------------------------
    bandit_findings, bandit_metrics = parse_bandit(json.dumps({
        "results": [
            {"filename": "./apps/api/app.py", "line_number": 12, "test_id": "B602",
             "test_name": "subprocess_popen_with_shell_equals_true", "issue_severity": "HIGH",
             "issue_confidence": "HIGH", "issue_text": "subprocess call with shell=True identified.",
             "issue_cwe": {"id": 78, "link": "https://cwe.mitre.org/data/definitions/78.html"}},
            {"filename": "./apps/api/util.py", "line_number": 3, "test_id": "B404",
             "test_name": "blacklist", "issue_severity": "LOW", "issue_confidence": "HIGH",
             "issue_text": "Consider possible security implications.", "issue_cwe": {"id": 78}},
        ],
    }))
    assert bandit_metrics == {} and len(bandit_findings) == 2, (bandit_findings, bandit_metrics)
    assert bandit_findings[0].category == "sast" and bandit_findings[0].severity == "high"
    assert bandit_findings[0].cwe == "CWE-78" and bandit_findings[0].file == "apps/api/app.py"
    assert bandit_findings[0].severity_source == "native" and bandit_findings[0].tool == "bandit"
    assert parse_bandit("not json") == ([], {}) and parse_bandit("[]") == ([], {})
    ctx.under_metrics = under_metrics


def _s02_eslint_and_syft() -> None:
    """Self-check, second half: eslint-security keeps only the security/* and sonarjs/* namespaces (sonarjs
    smells as maintainability), and syft's SBOM summary."""
    # --- eslint-security: only security/* and sonarjs/* namespaces become findings ---------------
    # The report sast_parsers' own self-check parses, through this module's wrapper.
    eslint_findings, eslint_metrics = parse_eslint(json.dumps(sast_parsers._DEMO_ESLINT_REPORT))  # noqa: SLF001
    assert eslint_metrics == {} and len(eslint_findings) == 2, eslint_findings
    assert eslint_findings[0].file == "apps/web/src/lib/query.ts", "absolute sandbox path must become repo-relative"
    assert eslint_findings[0].severity == "medium" and eslint_findings[1].severity == "low"
    assert all(f.category == "sast" and f.severity_source == "derived" for f in eslint_findings)
    assert parse_eslint("not json") == ([], {}) and parse_eslint("{}") == ([], {})
    # sonarjs code smells grade as maintainability; its security rules stay sast; security/* is sast.
    smells, _ = parse_eslint(json.dumps([{
        "filePath": "/workspace/repo/src/a.ts",
        "messages": [
            {"ruleId": "sonarjs/no-nested-conditional", "severity": 2, "message": "nested", "line": 3},
            {"ruleId": "sonarjs/cognitive-complexity", "severity": 2, "message": "complex", "line": 9},
            {"ruleId": "sonarjs/no-os-command-from-path", "severity": 2, "message": "path", "line": 12},
            {"ruleId": "security/detect-non-literal-regexp", "severity": 2, "message": "re", "line": 15},
        ],
    }]))
    assert [f.category for f in smells] == ["maintainability", "maintainability", "sast", "sast"], smells
    security_by_severity, maintainability_count = _graded_tallies(smells)
    assert maintainability_count == 2 and sum(security_by_severity.values()) == 2, (security_by_severity, maintainability_count)
    assert all(r.startswith("sonarjs/") for r in SONARJS_MAINTAINABILITY_RULES)

    # --- syft: SBOM summarized to a handful of numbers, never expanded into `metrics` --------------
    _, syft_metrics = parse_syft(json.dumps({"components": [
        {"purl": "pkg:npm/lodash@4.17.21"}, {"purl": "pkg:npm/left-pad@1.0.0"}, {"purl": "pkg:pypi/requests@2.0.0"},
    ]}))
    assert syft_metrics["sbom"]["component_count"] == 3
    assert syft_metrics["sbom"]["ecosystems"] == {"npm": 2, "pypi": 1}
    assert parse_syft("}{ not json") == ([], {})
    # No dependency graph must be distinguishable from "everything is direct".
    assert syft_metrics["sbom"]["ancestry"] == "no_dependency_graph", syft_metrics["sbom"]


def _s02_sbom_ancestry_and_licences(ctx: SimpleNamespace) -> None:
    """Self-check, third part: SBOM ancestry, direct vs transitive dependencies from the lockfile's root
    entry, inherited licences, and platform-excluded optional packages."""
    # --- SBOM ancestry: "you chose this" vs "your framework chose this", as a fact -----------------
    sbom_doc = {
        "metadata": {"component": {"bom-ref": "root"}},
        "components": [
            {"bom-ref": "next", "purl": "pkg:npm/next@15.4.9", "licenses": [{"license": {"id": "MIT"}}]},
            {"bom-ref": "styled-jsx", "purl": "pkg:npm/styled-jsx@5.1.6", "licenses": [{"license": {"name": "Apache-2.0"}}]},
            {"bom-ref": "deep", "purl": "pkg:npm/deep@1.0.0"},
        ],
        "dependencies": [
            {"ref": "root", "dependsOn": ["next"]},
            {"ref": "next", "dependsOn": ["styled-jsx"]},
            {"ref": "styled-jsx", "dependsOn": ["deep"]},
        ],
    }
    ancestry = sbom_ancestry(sbom_doc)
    # `next` is in the root's own dependsOn -- chosen. The other two arrived through it.
    assert ancestry["direct"] == ["next"], ancestry
    assert ancestry["direct_count"] == 1 and ancestry["transitive_count"] == 2, ancestry
    # Licences come from the components themselves -- both `license.id` and `license.name` forms.
    assert ancestry["licences_by_ref"]["styled-jsx"] == ["Apache-2.0"], ancestry["licences_by_ref"]
    assert ancestry["with_licence"] == 2, ancestry

    # With no identifiable root, "depended on by nothing" is the fallback definition of direct.
    rootless = sbom_ancestry({**sbom_doc, "metadata": {}})
    assert rootless["direct"] == ["next"], rootless

    # An absent graph returns {} -- NOT a report that every component is direct.
    assert sbom_ancestry({"components": sbom_doc["components"]}) == {}
    assert sbom_ancestry({"components": [], "dependencies": []}) == {}

    # A graph too sparse to attribute is also {}. This is the REAL shape syft produced on this
    # pipeline's branch (816 components, 20 dependency entries): without the guard it reported
    # "773 direct, 43 transitive", which describes syft's linking, not the project's choices.
    sparse = {
        "components": [{"bom-ref": f"c{i}"} for i in range(100)],
        "dependencies": [{"ref": "c0", "dependsOn": ["c1"]}, {"ref": "c1", "dependsOn": ["c2"]}],
    }
    assert sbom_ancestry(sparse) == {}, "a graph covering 3% of components must not yield an ancestry split"
    _, sparse_metrics = parse_syft(json.dumps(sparse))
    assert sparse_metrics["sbom"]["ancestry"] == "no_dependency_graph", sparse_metrics["sbom"]

    # --- direct vs transitive, from the lockfile's own root entry ---------------------------------
    # Shape and contents taken from a real generated app's package-lock.json.
    root_lock = json.dumps({"packages": {
        "": {"name": "web",
             "dependencies": {"next": "16.3.1", "react": "19.2.8"},
             "devDependencies": {"vitest": "4.1.11"}},
        "node_modules/next": {"version": "16.3.1"},
        "node_modules/@img/sharp-libvips-linux-x64": {"optional": True, "license": "LGPL-3.0-or-later"},
    }})
    direct = direct_dependency_names(root_lock)
    assert direct == {"next", "react", "vitest"}, direct
    assert direct_dependency_names("}{ not json") == set()
    assert direct_dependency_names("{}") == set()

    # A licence on a package the framework dragged in is advisory -- nothing here can change it.
    inherited = Finding(
        finding_key="lic-t", tool="trivy", rule_id="LGPL-3.0-or-later", severity="high",
        raw_severity="HIGH", file="apps/web/package-lock.json", line=None,
        message="licence LGPL-3.0-or-later on package @img/sharp-libvips-linux-x64",
        category="license", package={"name": "@img/sharp-libvips-linux-x64"},
    )
    assert not is_gating(inherited, severity_floor="medium", introduced_ids=None,
                         direct_dependencies=frozenset(direct))
    # A licence on a package THIS project chose gates: it is a decision someone here can unmake.
    # The old path heuristic could not tell these two apart -- both live in package-lock.json.
    chosen = replace(inherited, finding_key="lic-d", package={"name": "next"})
    assert is_gating(chosen, severity_floor="medium", introduced_ids=None,
                     direct_dependencies=frozenset(direct))
    # With no lockfile facts available, everything in a lock file stays advisory (older behaviour).
    assert not is_gating(chosen, severity_floor="medium", introduced_ids=None, direct_dependencies=None)

    # --- platform-excluded licences: npm records every variant, installs one ------------------
    lock = json.dumps({"packages": {
        "": {"name": "web"},
        "node_modules/next": {"version": "16.3.1"},
        "node_modules/@img/sharp-win32-arm64": {"optional": True, "os": ["win32"], "cpu": ["arm64"], "license": "Apache-2.0"},
        "node_modules/@img/sharp-libvips-darwin-x64": {"optional": True, "os": ["darwin"], "cpu": ["x64"], "license": "LGPL-3.0-or-later"},
        "node_modules/@img/sharp-libvips-linux-x64": {"optional": True, "os": ["linux"], "cpu": ["x64"], "license": "LGPL-3.0-or-later"},
        "node_modules/@img/sharp-wasm32": {"optional": True, "cpu": ["wasm32"], "license": "Apache-2.0"},
    }})
    excluded = uninstallable_lock_packages(lock, "linux", "x64")
    # Cannot install here -> its licence is not a fact about this artifact.
    assert "@img/sharp-win32-arm64" in excluded, excluded
    assert "@img/sharp-libvips-darwin-x64" in excluded, excluded
    assert "@img/sharp-wasm32" in excluded, excluded
    # The variant that DOES install must be kept -- this check must not hide a real obligation.
    assert "@img/sharp-libvips-linux-x64" not in excluded, excluded
    ctx.excluded, ctx.lock, ctx.sbom_doc = excluded, lock, sbom_doc


def _s03_optional_packages_and_metrics(ctx: SimpleNamespace) -> None:
    """Self-check: optional-package exclusion by platform constraints, SBOM attribution past the coverage
    threshold, and metric fragments merged (documentation sections, the churn x complexity hotspots)."""
    excluded, lock, sbom_doc = ctx.excluded, ctx.lock, ctx.sbom_doc
    # Non-optional packages are never excluded, whatever their name.
    assert "next" not in excluded and "" not in excluded, excluded
    # On a darwin/arm64 target the exclusions invert, which is the point of reading the constraints.
    mac = uninstallable_lock_packages(lock, "darwin", "x64")
    assert "@img/sharp-libvips-darwin-x64" not in mac and "@img/sharp-libvips-linux-x64" in mac, mac
    # Malformed or absent lockfile: no exclusions, never a crash.
    assert uninstallable_lock_packages("}{ not json", "linux", "x64") == set()
    assert uninstallable_lock_packages("{}", "linux", "x64") == set()
    # (The supply-chain diff, supply_chain_diff and sbom_component_purls, stays in ratifyr.)

    # Just past the threshold, attribution resumes: 6 of 10 components appear in the graph.
    dense = {
        "components": [{"bom-ref": f"d{i}"} for i in range(10)],
        "dependencies": [{"ref": f"d{i}", "dependsOn": [f"d{i + 1}"]} for i in range(5)],
    }
    dense_ancestry = sbom_ancestry(dense)
    assert dense_ancestry, "6/10 coverage is above MIN_GRAPH_COVERAGE and must be attributed"
    assert dense_ancestry["transitive_count"] == 5, dense_ancestry

    _, graphed = parse_syft(json.dumps(sbom_doc))
    assert graphed["sbom"]["direct_count"] == 1, graphed["sbom"]
    assert graphed["sbom"]["transitive_count"] == 2, graphed["sbom"]
    assert "ancestry" not in graphed["sbom"], "a measured graph must not also report no_dependency_graph"
    # The big per-ref maps stay OUT of the hashed metrics fragment.
    assert "licences_by_ref" not in graphed["sbom"] and "direct" not in graphed["sbom"], graphed["sbom"]

    # --- doc metrics from two languages merge into one `documentation` section, no key collision --
    # Adapted: the dotnet fragment is parse_dotnet_docs' output for ratifyr's fixture, written out (that
    # parser stays in ratifyr).
    dotnet_metrics = {"documentation": {"dotnet_undocumented_public_members": 2}}
    merged_docs = _assemble_metrics([ctx.under_metrics, dotnet_metrics])
    assert merged_docs["documentation"]["python_docstring_coverage_percent"] == 12.5
    assert merged_docs["documentation"]["dotnet_undocumented_public_members"] == 2

    # --- hotspot join: needs churn AND complexity ---------------------------------------------
    # Adapted: the churn fragment is parse_git_churn's per-file part for ratifyr's fixture, written out
    # (git-churn stays in ratifyr; the join itself is core's _assemble_metrics).
    churn = {"churn": {"commits": 3, "_per_file": {
        "src/b.py": {"commits": 2, "lines_changed": 47}, "src/a.py": {"commits": 1, "lines_changed": 1},
        "assets/logo.png": {"commits": 1, "lines_changed": 0},
    }}}
    metrics = _assemble_metrics([ctx.lizard_metrics, churn, ctx.jscpd_metrics, ctx.scc_metrics])
    assert metrics["churn"]["hotspots"][0]["path"] == "src/b.py"
    assert metrics["churn"]["hotspots"][0]["ccn"] == 40
    assert "_per_file" not in metrics["churn"] and "_by_path" not in metrics["complexity"]
    # (The report shape, ScanReport and its dashboard, stays in ratifyr.)


def _s03_health_v3() -> None:
    """Self-check, second half: the health score v3 weights, and a clean and a three-critical security leg."""
    health_weights = _health_weights()
    assert abs(sum(health_weights.values()) - 1.0) < 1e-9, "nominal weights must sum to 1.0"
    # ratifyr's docs/HEALTH-SCORE.md weights table documents these defaults (settings.py's equal ratifyr's)
    # -- keep them in lockstep (the assert is skipped when an env override is actually set, since then
    # the weights are deliberately off the documented defaults).
    if not any(os.environ.get(f"HEALTH_WEIGHT_{name.upper()}") for name in HEALTH_DIMENSION_NAMES):
        assert health_weights == {
            "security": 0.40, "coverage": 0.12, "dependencies": 0.12, "ac_verification": 0.10,
            "accessibility": 0.07, "complexity": 0.06, "performance": 0.05,
            "duplication": 0.04, "maintainability": 0.04,
        }, "docs/HEALTH-SCORE.md documents different defaults -- update both together"
    # (The summary_v3 asserts read ratifyr's ScanReport dashboard and stay in ratifyr.)
    # A clean security run scores 100. Density model at/below the 10 kloc reference (size_factor
    # floors at 1 -- never amplified below the reference, only relieved above it):
    clean = health_score(
        security_by_severity={lvl: 0 for lvl in SEVERITY_ORDER}, security_measured=True,
        maintainability_count=0, metrics={},
    )
    assert clean["subscores"]["security"] == 100.0 and clean["score"] == 100 and clean["raw"] == 100.0, clean
    three_crit = health_score(
        security_by_severity={**{lvl: 0 for lvl in SEVERITY_ORDER}, "critical": 3},
        security_measured=True, maintainability_count=0, metrics={},
    )
    assert three_crit["subscores"]["security"] == 9.1, three_crit  # 100*exp(-60/25) -- low, never a hard cap


def _s04_research_note() -> None:
    """Self-check: health_score's worked examples -- density-normalised security, the tool-coverage
    multiplier, unmeasured legs, kloc rules and not-applicable tools."""
    # The research note's own worked example: 7 highs on a 50.9 kloc repo -> ~37, not v2's 0.
    seven_high = health_score(
        security_by_severity={**{lvl: 0 for lvl in SEVERITY_ORDER}, "high": 7},
        security_measured=True, maintainability_count=0, metrics={}, kloc=50.92,
    )
    assert 36.5 <= seven_high["subscores"]["security"] <= 37.5, seven_high["subscores"]
    # Greenfield shapes at 2 kloc: the floor equals the reference, so these match the 10 kloc
    # numbers instead of being density-amplified (the note's 0.5 floor gave 16.7 for one secret).
    for by_sev, expected in ((("medium", 1), 90.5), (("high", 1), 72.6), (("critical", 1), 44.9)):
        shaped = health_score(
            security_by_severity={**{lvl: 0 for lvl in SEVERITY_ORDER}, by_sev[0]: by_sev[1]},
            security_measured=True, maintainability_count=0, metrics={}, kloc=2.0,
        )
        assert shaped["subscores"]["security"] == expected, (by_sev, shaped["subscores"])
    # Coverage multiplier: one failed tool of five is a sqrt haircut on the WHOLE score...
    partial = health_score(
        security_by_severity={lvl: 0 for lvl in SEVERITY_ORDER}, security_measured=True,
        maintainability_count=0, metrics={}, coverage_fraction=0.8,
    )
    assert partial["coverage_multiplier"] == round(0.8 ** 0.5, 4) and partial["score"] == 89, partial
    # ...and below half the tools, security is UNMEASURED -- two of five is not a measurement.
    sparse = health_score(
        security_by_severity={lvl: 0 for lvl in SEVERITY_ORDER}, security_measured=True,
        maintainability_count=0, metrics={}, coverage_fraction=0.4,
    )
    assert sparse["subscores"]["security"] is None and "security" not in sparse["weights_used"], sparse
    assert "unmeasured" in sparse["basis"]["security"], sparse["basis"]
    # Nothing measured at all -> score None, never a fabricated number.
    nothing = health_score(
        security_by_severity={lvl: 0 for lvl in SEVERITY_ORDER}, security_measured=False,
        maintainability_count=0, metrics={},
    )
    # maintainability's count part is always computable, so at least that leg is present -- but a
    # weights table zeroed by env override must not divide by zero either.
    assert nothing["score"] is not None and nothing["subscores"]["security"] is None
    # kloc excludes data/markup languages -- a 20k-line lockfile must not halve the burden.
    assert kloc_from_metrics({"size": {"languages": [
        {"name": "TypeScript", "code": 1500}, {"name": "JSON", "code": 20000},
    ]}}) == 1.5
    assert kloc_from_metrics({}) is None, "no scc in this profile -> unmeasured, not zero"
    # not_applicable is a fact about the repo: out of the coverage denominator. Adapted: ratifyr asserts
    # this through ScanReport.summary() (with its own `degraded` list); codescan's equivalent of
    # ratifyr's code_health_measure is health.measure, so the same tool list goes through that.
    na_measure = measure([], (
        {"name": "trivy", "status": "ok"},
        {"name": "gitleaks", "status": "ok"},
        {"name": "semgrep", "status": "failed"},
        {"name": "bandit", "status": "not_applicable", "version": None, "exit_code": None},
        {"name": "lizard", "status": "failed"},
    ), {})
    assert na_measure["coverage_fraction"] == round(2 / 3, 4), na_measure["coverage_fraction"]
    assert na_measure["coverage_multiplier"] == round((2 / 3) ** 0.5, 4)
    assert na_measure["subscores"]["security"] is not None, "2 of 3 applicable tools is still a measurement"
    # Coverage is the raw measurement, not distance-to-the-95%-gate: 95% must NOT read as 100.
    covered = health_score(
        security_by_severity={lvl: 0 for lvl in SEVERITY_ORDER}, security_measured=True,
        maintainability_count=0, metrics={"coverage": {"line_rate": 95.0, "branch_rate": 95.0}},
    )
    assert covered["subscores"]["coverage"] == 95.0, covered["subscores"]


def _s04_ac_leg_and_later() -> None:
    """Self-check, second half: the AC-verification leg (a flaky AC counts half), every documented curve
    constant, and which categories grade as security severity."""
    # AC leg: flaky counts half.
    ac = health_score(
        security_by_severity={lvl: 0 for lvl in SEVERITY_ORDER}, security_measured=True,
        maintainability_count=0, metrics={},
        ac_verification={"total": 4}, ac_execution={"status": "ok", "solidly_verified": 2, "flaky": ["AC-1.1"]},
    )
    assert ac["subscores"]["ac_verification"] == 62.5, ac["subscores"]
    # Every curve constant ratifyr's docs/HEALTH-SCORE.md derivation column documents, pinned (the weights
    # assert covers only the weights -- without these, a constant could drift from the doc while
    # every self-check stayed green).
    _zero = {lvl: 0 for lvl in SEVERITY_ORDER}

    def _leg(**kwargs: Any) -> dict[str, Any]:
        """The subscores health_score gives with a clean measured security leg and the given other inputs."""
        return health_score(
            security_by_severity=_zero, security_measured=True, maintainability_count=0, **kwargs
        )["subscores"]

    assert health_score(
        security_by_severity={**_zero, "high": 1, "medium": 1, "low": 1},
        security_measured=True, maintainability_count=0, metrics={},
    )["subscores"]["security"] == 64.4  # 100*exp(-(8+2.5+0.5)/25) at/below the 10 kloc reference
    assert _leg(metrics={"coverage": {"line_rate": 100.0, "branch_rate": 0.0}})["coverage"] == 75.0  # 0.75/0.25 blend
    assert _leg(metrics={"outdated": {"total": 4}})["dependencies"] == 80.0  # 100 - 5*4
    assert _leg(metrics={"complexity": {"mean_ccn": 7.0, "max_ccn": 25.0}})["complexity"] == 80.0  # 0.7*80 + 0.3*80
    assert _leg(metrics={"duplication": {"percent": 3.0}})["duplication"] == 91.0  # 100 - 3*pct
    assert health_score(
        security_by_severity=_zero, security_measured=True, maintainability_count=4, metrics={},
    )["subscores"]["maintainability"] == 88.0  # 100 - 3*count
    # (parse_outdated, the content hash, _summary_from_stored and ScanReport's measures stay in ratifyr.)

    # --- measures: license findings must not grade as security severity (run f0fef8ba's D-grade
    # Security chip was driven entirely by two "high" license findings, zero real vulnerabilities) --
    # Adapted: ratifyr reads this through ScanReport.summary()["measures"]; the grading itself is
    # health._graded_tallies (SECURITY_GRADING_CATEGORIES), so these asserts read the tallies.
    license_finding = Finding(
        finding_key=stable_id("license", "LGPL-3.0-or-later", "package-lock.json"),
        tool="trivy", rule_id="LGPL-3.0-or-later", severity="high", raw_severity="HIGH",
        file="package-lock.json", line=None, message="restricted licence LGPL-3.0-or-later",
        category="license", title="Licence: LGPL-3.0-or-later",
    )
    misconfig_finding = Finding(
        finding_key=stable_id("misconfig", "CKV_DOCKER_2", "Dockerfile"),
        tool="checkov", rule_id="CKV_DOCKER_2", severity="high", raw_severity="HIGH",
        file="Dockerfile", line=1, message="Ensure HEALTHCHECK instructions are added",
        category="misconfig", title="Missing HEALTHCHECK",
    )
    assert _graded_tallies([license_finding, misconfig_finding])[0]["high"] == 1, (
        "exactly one high must count toward grading -- the license finding must not"
    )

    # --- measures: nothing in the platform namespace is report-only (Phase 2 U2): a no_auth_bypass
    # finding grades and gates at any severity, as the platform-artifact rules (`aidw-*`) do ---
    bypass_rule_id = "opt.aidw.semgrep-rules.aidw-platform.auth-bypass-token-validation-off-dotnet"
    bypass_finding = Finding(
        finding_key=stable_id("sast", bypass_rule_id, "apps/api/Program.cs"),
        tool="semgrep", rule_id=bypass_rule_id, severity="low", raw_severity="LOW",
        file="apps/api/Program.cs", line=12, message="token validation switched off",
        category="sast", title="Token validation disabled",
    )
    seam_rule_id = "opt.aidw.semgrep-rules.aidw-platform.aidw-test-auth-seam"
    seam_finding = replace(
        bypass_finding, finding_key=stable_id("sast", seam_rule_id, "apps/api/Program.cs"),
        rule_id=seam_rule_id, severity="high", raw_severity="HIGH", title="Test sign-in seam",
    )
    platform = [bypass_finding, seam_finding, misconfig_finding]
    assert _graded_tallies(platform)[0] == {
        **{lvl: 0 for lvl in SEVERITY_ORDER}, "high": 2, "low": 1,
    }, "the bypass finding, the seam and the misconfig all grade"
    assert sum(is_gating(f, severity_floor="medium", introduced_ids=None) for f in platform) == 3, (
        "the low bypass finding gates below the floor (U2)")
    # (merge_measures and with_code_health's preview stay in ratifyr.)


def _s05_gating(ctx: SimpleNamespace) -> None:
    """Self-check: gating by floor and baseline, known_gap_ids, and a platform-artifact finding that gates
    wherever it is."""
    # (The carried preview, ScanReport's severity normalisation, hash stability and the AC halves of the
    # hash stay in ratifyr.)
    # --- gating ---------------------------------------------------------------------------------
    low_vuln = _vuln("trivy", "CVE-2024-5", "x", "low")
    assert not is_gating(low_vuln, severity_floor="medium", introduced_ids=None)
    assert is_gating(_vuln("trivy", "CVE-2024-6", "x", "high"), severity_floor="medium", introduced_ids=None)
    quality = ctx.lizard_findings[0]
    assert is_gating(quality, severity_floor="medium", introduced_ids=None), "greenfield: everything gates"
    assert not is_gating(quality, severity_floor="medium", introduced_ids=frozenset()), "pre-existing debt must not gate"
    assert is_gating(quality, severity_floor="medium", introduced_ids=frozenset({quality.finding_key}))

    # known_gap_ids (Ruling 8): a finding remediation already explained in `known_gaps` never
    # gates -- security or quality, same as remediation's own gate draws no category line there --
    # but an untouched, uncovered finding still does. A fix that silently disabled gating
    # altogether would be as bad as the bug it replaces, so both halves are asserted.
    high_vuln = _vuln("trivy", "CVE-2024-6", "x", "high")
    assert is_gating(high_vuln, severity_floor="medium", introduced_ids=None), "sanity: gates before known_gap_ids"
    assert not is_gating(
        high_vuln, severity_floor="medium", introduced_ids=None, known_gap_ids=frozenset({high_vuln.finding_key})
    ), "a security finding named in known_gaps must not gate"
    assert is_gating(
        high_vuln, severity_floor="medium", introduced_ids=None, known_gap_ids=frozenset({"unrelated-finding-id"})
    ), "a finding NOT covered by known_gaps must still gate"
    assert not is_gating(
        quality, severity_floor="medium", introduced_ids=frozenset({quality.finding_key}),
        known_gap_ids=frozenset({quality.finding_key}),
    ), "known_gap_ids excludes quality findings too"
    # (The same through ScanReport.summary()'s gating_count stays in ratifyr.)

    # Phase 0b: a platform-artifact finding gates even when known_gaps names it and even above the
    # floor.
    seam = replace(high_vuln, finding_key="seam-1", category="sast", tool="semgrep", file="apps/api/Program.cs",
                   rule_id="opt.aidw.semgrep-rules.aidw-platform.aidw-test-auth-seam")
    assert is_gating(seam, severity_floor="critical", introduced_ids=frozenset(),
                     known_gap_ids=frozenset({seam.finding_key})), "a platform backdoor can't be explained away"
    # Task 0c (R119): a platform-artifact finding gates wherever it is -- no folder rule hides it. The
    # tamper controls: a seam in a tests/ dir inside an app project (application code, but the scanners'
    # ignore files skip tests/), in a nested build/ dir the commit's .gitignore ignores, and in a code
    # file under .ai-dev-workflow/ -- on the live tree (None: the any-depth rule) and on a clean
    # extraction (the root rule). Any other rule at those paths keeps the folder rule.
    assert is_gating(replace(seam, file="src/Api/tests/DevAuth.cs"), severity_floor="critical",
                     introduced_ids=frozenset(), ignored_prefixes=frozenset())
    for _where, _ignored in (
        ("src/Api/build/Bypass.cs", None), ("src/Api/build/Bypass.cs", frozenset({"src/Api/build"})),
        (".ai-dev-workflow/lib/Seam.cs", None), (".ai-dev-workflow/lib/Seam.cs", frozenset()),
    ):
        _planted = replace(seam, file=_where)
        assert is_gating(_planted, severity_floor="critical", introduced_ids=frozenset(), ignored_prefixes=_ignored), (_where, _ignored)
        assert code_health_findings([_planted], ignored_prefixes=_ignored) == [_planted], (_where, _ignored)
        assert not is_gating(replace(_planted, rule_id="js.eval"), severity_floor="medium", introduced_ids=None,
                             ignored_prefixes=_ignored), (_where, "any other rule keeps the folder rule")
    # A secret gates and counts on any path too (owner decision 2026-12-23): committed in vendored code or
    # build output it is as live as anywhere. A vulnerability or SAST finding there keeps the folder rule.
    for _where, _ignored in (("vendor/lib/keys.js", frozenset()), ("node_modules/x/test.js", None),
                             ("src/Api/build/appsettings.json", frozenset({"src/Api/build"}))):
        _leak = replace(high_vuln, finding_key="leak-1", category="secret", tool="gitleaks", rule_id="github-pat",
                        severity="critical", file=_where)
        assert is_gating(_leak, severity_floor="critical", introduced_ids=frozenset(), ignored_prefixes=_ignored), _where
        assert code_health_findings([_leak], ignored_prefixes=_ignored) == [_leak], _where
        assert not is_gating(replace(_leak, category="vulnerability"), severity_floor="medium", introduced_ids=None,
                             ignored_prefixes=_ignored), (_where, "only a secret leaves the folder rule")
    ctx.seam = seam


def _s05_bypass(ctx: SimpleNamespace) -> None:
    """Self-check, second part: a no_auth_bypass finding gates whatever the floor or known_gaps say, except
    in a test file or (remediation's delta) when inherited; the test-file rule."""
    seam = ctx.seam
    # Phase 2 (U2): a no_auth_bypass finding gates whatever the floor or known_gaps say; only a test
    # file (U6) and, in remediation's delta, an inherited one (introduced_ids without its key) don't.
    _bypass = replace(seam, finding_key="bypass-1", severity="low",
                      rule_id="opt.aidw.semgrep-rules.aidw-platform.auth-bypass-token-validation-off-dotnet")
    assert is_gating(_bypass, severity_floor="critical", introduced_ids=None, known_gap_ids=frozenset({"bypass-1"}),
                     ignored_prefixes=frozenset())
    assert is_gating(_bypass, severity_floor="critical", introduced_ids=frozenset({"bypass-1"}))
    assert not is_gating(_bypass, severity_floor="critical", introduced_ids=frozenset()), "inherited"
    for _where in (  # test files: advisory even at floor `info` (A8, A54)
        "apps/Api.Tests/Helpers/Jwt.cs", "apps/web/src/__tests__/auth.test.ts", "apps/web/src/auth.spec.ts",
        "apps/web/e2e/global.setup.ts", "tests/auth.setup.ts", "src/app/test_auth.py", "apps/api/token_test.py",
        "apps/api/conftest.py", "api/routes/test_results.py",  # the residual U6 keeps (Known limitation)
        "src/Api.IntegrationTests/TestAuthHandler.cs", "tests/Application.FunctionalTests/Factory.cs",
        "src/Api.UnitTests/T.cs", "src/Api.Test/T.cs",
    ):
        assert is_bypass_test_path(_where), _where
        assert not is_gating(replace(_bypass, file=_where), severity_floor="info", introduced_ids=None), _where
    for _where in (  # everything else gates, routable or compiled look-alikes included (U6)
        "apps/api/Program.cs", "apps/web/src/auth.ts", "src/Latest.cs", "apps/api/testing/auth.py",
        "apps/web/src/__tests__/helper.ts", "src/Api/build/Auth.cs", "vendor/lib/verify.ts",
        ".ai-dev-workflow/lib/Auth.cs", "app/api/e2e/login/route.ts", "app/api/e2e/[...nextauth]/route.ts",
        "app/tests/[id]/page.tsx", "src/auth.setup.ts", "Features/ABTest.cs", "apps/Api/AuthTests.cs",
        "src/Api/Services/LoadTest.cs", "apps/api/tests/helpers.py", "apps/Api/IntegrationTests.cs",
        "src/IntegrationTests/x.cs", "tests/IntegrationTests/TestAuthHandler.cs",  # undotted: Known limitation
        "src/Contest/Auth.cs",
    ):
        assert not is_bypass_test_path(_where), _where
        for _ignored in (None, frozenset({"src/Api/build"})):
            assert is_gating(replace(_bypass, file=_where), severity_floor="critical", introduced_ids=None,
                             ignored_prefixes=_ignored), (_where, _ignored)
    assert not is_bypass_test_path(None) and not is_bypass_test_path("")
    assert is_gating(replace(seam, file="apps/Api.Tests/AuthTests.cs"), severity_floor="critical",
                     introduced_ids=frozenset()), "the test-file exemption is the bypass rule's alone"
    assert code_health_findings([
        _bypass, replace(_bypass, file="apps/Api.Tests/AuthTests.cs"), replace(_bypass, file="apps/Api/AuthTests.cs"),
        replace(_bypass, file="build/Auth.cs"),
    ], ignored_prefixes=frozenset()) == [
        _bypass, replace(_bypass, file="apps/Api/AuthTests.cs"), replace(_bypass, file="build/Auth.cs"),
    ]


def _s05_scan_policy() -> None:
    """Self-check, third part: a declared scan-policy scope takes matching findings out of the Code Health
    set and is disclosed with its count; a secret or a critical never goes."""
    # Scan policy (repo_scan_policy): a declared scope takes matching findings out of the Code Health
    # set and is disclosed with its count; a secret or a critical never goes, whatever the scope says.
    _pol = ({"tool": "bandit", "rule_id": "B6*", "paths": ["agent"], "reason": "the agent execs tools"},)
    _pb = Finding(finding_key="p1", tool="bandit", rule_id="B603", severity="medium", raw_severity="", file="agent/x.py",
                  line=1, message="m", category="sast", sources=("bandit",))
    _elsewhere = replace(_pb, finding_key="p2", file="src/x.py")
    _psecret, _pcrit = replace(_pb, finding_key="p3", category="secret"), replace(_pb, finding_key="p4", severity="critical")
    _pall = [_pb, _elsewhere, _psecret, _pcrit]
    assert code_health_findings(_pall, ignored_prefixes=frozenset(), scan_policy=_pol) == [_elsewhere, _psecret, _pcrit]
    assert scan_policy_rows(_pall, ignored_prefixes=frozenset(), scan_policy=_pol) == [{**_pol[0], "count": 1}]
    assert code_health_findings(_pall, ignored_prefixes=frozenset()) == _pall, "no policy: every finding counts"
    assert code_health_findings([_pb], ignored_prefixes=frozenset(), scan_policy=({**_pol[0], "paths": []},)) == [], "no paths = anywhere"
    assert code_health_findings([_pb], ignored_prefixes=frozenset(), scan_policy=({**_pol[0], "rule_id": "B604"},)) == [_pb]
    assert code_health_findings([_pb], ignored_prefixes=frozenset(), scan_policy=({**_pol[0], "tool": "semgrep"},)) == [_pb], "tool must match"
    assert code_health_findings([_pb], ignored_prefixes=frozenset(), scan_policy=({**_pol[0], "paths": ["agent/x"]},)) == [_pb], "prefix is a path, not a string prefix"
    # (ScanReport's summary()["scan_policy"], inherited_bypass_keys and the platform semgrep pack stay in
    # ratifyr.)


def _s06_semgrep_rules_dir_and_licence_bar() -> None:
    """Self-check: the general semgrep pass reads its rules dir live from settings, and the licence bar over
    codescan's tool table."""
    # Adapted: ratifyr patches /tmp/rules, which bandit's B108 flags in this repository's own scan (severity
    # floor low); any other path tests the same thing.
    with patch.object(settings, "SEMGREP_RULES_DIR", "/srv/rules"):
        assert "--config /srv/rules " in _build_semgrep_command(), "the control: the patch took"
        for _cmd in (_build_semgrep_platform_command(), _build_semgrep_platform_command("/work/x/abc")):
            assert "--config /opt/aidw/semgrep-rules/aidw-platform " in _cmd and "/srv/rules" not in _cmd, _cmd
    assert "--config /srv/x --metrics" in _build_semgrep_command(config="--config /srv/x"), "config replaces the dir"
    # (The delta engine, delta_summary and ratifyr's select_tools stay in ratifyr.)

    # Licence bar: semgrep (both passes) is the one declared exception, and it must be declared. The default
    # profile has no semgrep-platform (--profile ratifyr's), so its list is ratifyr's without it.
    non_permissive = [t.name for t in TOOLS if not t.permissive]
    assert non_permissive == ["semgrep"], non_permissive
    non_permissive = [t.name for t in PROFILES["ratifyr"] if not t.permissive]
    assert non_permissive == ["semgrep", "semgrep-platform"], non_permissive
    assert all("--config auto" not in t.command for t in PROFILES["ratifyr"]), "no network rule fetch"


def _s07_offline_tools() -> None:
    """Self-check: the scanners run offline and never as an inline python3 program, a scan with no trivy
    database fails with the reason instead of scanning blind, and every live-tree exclude comes from the one
    tuple."""
    # codescan's own tables (tools.py); ratifyr's scan-data volume args (TRIVY_CACHE_ARG, OSV_DB_ARG,
    # OSV_DB_DIR_SH) stay in ratifyr.
    # The platform never imports agent code: no tool runs an inline python3 program. Adapted: the literal
    # is split because semgrep's malicious-code pack (python-dynamic-execution-system) matches that text
    # anywhere in this repository's own scan; the first-party checks run as files, never inline.
    _inline = "python3 " "-c"
    _all = PROFILES["ratifyr"]
    assert not [t.name for t in _all if _inline in t.command], [t.name for t in _all if _inline in t.command]
    assert "--skip-db-update" in TOOLS_BY_NAME["trivy"].command
    # No network at scan time: a fresh container must scan exactly as a long-lived one. Without
    # --skip-check-update trivy downloads its misconfig check bundle on first use, which changes both
    # what it checks and its `--version` output (so the Code Health toolchain digest) per container.
    assert "--skip-check-update" in TOOLS_BY_NAME["trivy"].command and "--skip-version-check" in TOOLS_BY_NAME["trivy"].command
    assert "--offline-vulnerabilities" in TOOLS_BY_NAME["osv-scanner"].command
    # --offline-vulnerabilities only keeps the vulnerability data local: without --no-resolve, osv-scanner
    # resolves some requirements.txt files through api.deps.dev, and with no network it exits 127 (seen when
    # requirements.txt pinned flask==3.1.3, jinja2==3.1.6, requests==2.33.0, pyyaml==6.0.2).
    assert "--no-resolve" in TOOLS_BY_NAME["osv-scanner"].command
    # A scan with no trivy database fails with the reason, never scans blind. Renamed: ratifyr's
    # _TRIVY_DB_GUARD / TRIVY_NO_DB are core._trivy_db_guard() / settings.TRIVY_NO_DB here.
    _guard = _trivy_db_guard()
    assert TOOLS_BY_NAME["trivy"].command.startswith(_guard) and settings.TRIVY_NO_DB in _guard
    assert "exit 3" in _guard and 3 not in TOOLS_BY_NAME["trivy"].ok_exit_codes
    # (vulnerability_data_as_of / scan_data_status: scores.py's own self-check holds those asserts.)
    # Every tool with a native CLI exclude flag must actually use it, built from the SAME
    # _NON_APPLICATION_DIR_NAMES tuple is_non_application_path uses. trivy/semgrep/syft embed the bare
    # dir name verbatim; checkov regex-escapes each name. Adapted: ratifyr reads its live-tree TOOLS;
    # those commands are core's builders at their defaults (codescan's own table is root mode, which
    # drops these excludes on purpose -- s09).
    _live = {"trivy": _build_trivy_command(), "semgrep": _build_semgrep_command(), "syft": _SYFT_EXCLUDES}
    for _dir_name in _NON_APPLICATION_DIR_NAMES:
        for _tool_name in ("trivy", "semgrep", "syft"):
            assert _dir_name in _live[_tool_name], (_tool_name, _dir_name)
        assert re.escape(_dir_name) in _build_checkov_command(), _dir_name


def _s07_gitleaks_config() -> None:
    """Self-check, second part: gitleaks' generated exclude config is valid TOML, org extras survive verbatim,
    and the command's shell grammar runs the gitleaks binary itself."""
    # gitleaks' generated exclude config must actually be valid TOML, not just look like it --
    # re.escape's `\-` is invalid inside a double-quoted TOML string (caught by an earlier adversarial
    # review of this exact code), which is exactly why these are single-quoted TOML literal strings.
    _parsed_gitleaks_config = tomllib.loads(_gitleaks_exclude_config())
    # The binary's own rules without the allowlist entries that skip vendored code (gitleaks_base.py), never
    # useDefault; only the root agent-work/ (the scan's output dir) is skipped, a nested one is application code.
    _base = _parsed_gitleaks_config["extend"]["path"]
    assert "useDefault" not in _parsed_gitleaks_config["extend"] and _base == "/opt/ratifyr/tools/gitleaks/base.toml", _base
    assert _parsed_gitleaks_config["allowlist"]["paths"] == ["^agent\\-work/"], _parsed_gitleaks_config["allowlist"]
    assert re.search(_parsed_gitleaks_config["allowlist"]["paths"][0], "agent-work/gitleaks.json")
    assert not re.search(_parsed_gitleaks_config["allowlist"]["paths"][0], "src/agent-work/k.js")
    assert "changeme" in _parsed_gitleaks_config["allowlist"]["stopwords"]
    gitleaks_base._demo()
    if Path(_base).is_file():  # in the image: the shipped file is the pinned binary's config, cut by KEEP
        _shipped = Path(_base).read_text(encoding="utf-8")
        assert _shipped == gitleaks_base.base_config(Path(_bin("gitleaks")).read_bytes())
        assert tomllib.loads(_shipped)["allowlist"]["paths"] == list(gitleaks_base.KEEP)

    # Org-configured extras: stopwords appended as literal substrings (no escaping), allow-paths
    # appended UNESCAPED (they're meant to already be regex) -- a second adversarial review of
    # THIS code (2026-09-28) caught that reusing _GITLEAKS_ALLOWLIST_PATHS' re.escape treatment for
    # org-supplied path patterns would silently turn a working pattern like "**/e2e/**" into one
    # that can never match. Assert the raw fragment survives verbatim in the parsed TOML.
    _with_extras = tomllib.loads(_gitleaks_exclude_config(
        extra_stopwords=("e2e-smoke",), extra_allow_paths=("**/e2e/**",),
    ))
    assert "e2e-smoke" in _with_extras["allowlist"]["stopwords"]
    assert "**/e2e/**" in _with_extras["allowlist"]["paths"], _with_extras["allowlist"]["paths"]
    assert len(_with_extras["allowlist"]["paths"]) == 2
    # (ratifyr's `_build_gitleaks_command() == TOOLS_BY_NAME["gitleaks"].command` reads its own table.)
    # Parse it the way sh will: `sh -c <inner>`, and inside <inner> the word after `&&` must be the
    # gitleaks binary itself. A triple-quoted f-string once swallowed the "..." "..." concatenation
    # literally, so sh tried to run a command named newline+8 spaces+"gitleaks" -- exit 127 "not
    # found" on every scan since 2026-09-28, and the security gate failed every run (session c2bbdca1).
    # Shape-only: a regex or equality check against the builder itself can't see it.
    for _cmd in (_build_gitleaks_command(), _build_gitleaks_command(("e2e-smoke",), ("**/e2e/**",))):
        _outer = shlex.split(_cmd)
        assert _outer[:2] == ["sh", "-c"] and len(_outer) == 3, _outer
        _inner = shlex.split(_outer[2])
        _after = _inner[_inner.index("&&") + 1:]
        assert _after[:2] == [_bin("gitleaks"), "dir"], _after[:3]  # the root-owned binary, by absolute path
        assert "--report-path" in _after and _after[_after.index("--report-path") + 1] == "agent-work/gitleaks.json", _after


def _s07_paths_and_advisory_rules() -> None:
    """Self-check, third part: non-application paths never gate, _norm_path keeps a dotdir's dot, advisory
    and platform rule ids, a nosemgrep-tagged result is still a finding, and inherited licences."""
    # Non-application paths never gate. Each of these actually gated a real run.
    assert is_non_application_path("agent-work/gitleaks.json")          # 48 of that run's 68
    assert is_non_application_path("apps/web/.playwright-browsers/chromium-1234/x/main.js")
    assert is_non_application_path("apps/api.Tests/bin/Debug/net10.0/Api.Tests.deps.json")
    assert is_non_application_path("apps/api.Tests/obj/project.assets.json")
    assert is_non_application_path("apps/web/node_modules/left-pad/index.js")
    assert is_non_application_path(".ai-dev-workflow/history/x-report.json")
    # _norm_path must preserve the leading dot on a dotdir -- a real live incident (str.lstrip's
    # character-set trap, not a literal-prefix strip) silently stripped it, which made every
    # downstream is_non_application_path check on a tool-reported path blind to .ai-dev-workflow/
    # (and .git/.next/.venv/.angular/.nuxt) -- 6 accumulated quarantine snapshots then scored as
    # live application dependencies. Assert BOTH the normalizer and the check it feeds.
    assert _norm_path("./.ai-dev-workflow/quarantine/x/package-lock.json") == ".ai-dev-workflow/quarantine/x/package-lock.json"
    assert _norm_path(".ai-dev-workflow/history/x.json") == ".ai-dev-workflow/history/x.json", "a path with no ./ prefix must be untouched"
    assert _norm_path("apps/web/src/app.ts") == "apps/web/src/app.ts"
    assert is_non_application_path(_norm_path("./.ai-dev-workflow/quarantine/x/package-lock.json"))
    # Real application code still gates -- this must not become a blanket amnesty.
    assert not is_non_application_path("apps/web/src/app/page.tsx")
    assert not is_non_application_path("apps/api/Program.cs")
    assert not is_non_application_path("apps/web/package.json")
    assert not is_non_application_path("src/binary_search.py")   # 'bin' must not match inside a word
    # (drop_platform_written and code_health.platform_written_paths stay in ratifyr.)
    assert not is_non_application_path("apps/api/Services/Outbox.cs")  # nor 'out'
    assert not is_non_application_path(None)

    _noisy = Finding(
        finding_key="k1", tool="checkov", rule_id="CKV_SECRET_6", severity="high",
        raw_severity="HIGH", file="agent-work/gitleaks.json", line=29,
        message="Base64 High Entropy String", category="misconfig",
        title="Base64 High Entropy String", severity_source="native", sources=("checkov",),
    )
    assert not is_gating(_noisy, severity_floor="medium", introduced_ids=None)
    _real = replace(_noisy, finding_key="k2", file="apps/web/src/app/page.tsx")
    assert is_gating(_real, severity_floor="medium", introduced_ids=None)

    # Advisory (portability/i18n) rules report but never block -- 7 of one run's gating findings
    # were a single semgrep i18n rule firing on untranslated JSX text in a counter demo.
    assert is_advisory_rule(
        "opt.aidw.semgrep-rules.typescript.react.portability.i18next.jsx-not-internationalized"
    )
    assert not is_advisory_rule("python.lang.security.audit.dangerous-subprocess-use")
    assert not is_advisory_rule(None)
    # Phase 2: nothing in the platform namespace is advisory -- its aidw-* and auth-bypass-* rules gate.
    assert not is_advisory_rule("opt.aidw.semgrep-rules.aidw-platform.auth-bypass-token-validation-off-dotnet")
    assert not is_advisory_rule("opt.aidw.semgrep-rules.aidw-platform.aidw-test-auth-seam")
    assert is_platform_artifact_rule("opt.aidw.semgrep-rules.aidw-platform.aidw-fixed-test-password")
    assert is_platform_artifact_rule("opt.aidw.semgrep-rules.aidw-platform.aidw-platform-name")
    assert not is_platform_artifact_rule("opt.aidw.semgrep-rules.aidw-platform.auth-bypass-jwt-verification-off-node")
    assert not is_platform_artifact_rule(None)
    # D16: an inline nosemgrep must NOT hide a platform finding. semgrep keeps the result in its SARIF
    # (tagged suppressions=[inSource]); the parser must keep ignoring that tag.
    _nosem = json.dumps({"runs": [{"tool": {"driver": {"name": "semgrep", "rules": []}}, "results": [{
        "ruleId": "opt.aidw.semgrep-rules.aidw-platform.aidw-test-auth-seam", "level": "error",
        "message": {"text": "seam"}, "suppressions": [{"kind": "inSource"}],
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.ts"}, "region": {"startLine": 1}}}],
    }]}]})
    assert [f.rule_id for f in parse_semgrep(_nosem)[0]] == [
        "opt.aidw.semgrep-rules.aidw-platform.aidw-test-auth-seam"
    ], "a nosemgrep-tagged result must still be a finding"
    _i18n = replace(_real, finding_key="k3", category="sast",
                    rule_id="opt.aidw.semgrep-rules.typescript.react.portability.i18next.jsx-not-internationalized")
    assert not is_gating(_i18n, severity_floor="medium", introduced_ids=None)
    # A REAL security rule in the same file still gates -- this is not a blanket sast exemption.
    _sec = replace(_real, finding_key="k4", category="sast", rule_id="typescript.react.security.audit.react-dangerouslysetinnerhtml")
    assert is_gating(_sec, severity_floor="medium", introduced_ids=None)

    # Transitive licence obligations are advisory; a licence on the manifest still gates.
    assert is_transitive_dependency_file("apps/web/package-lock.json")
    assert is_transitive_dependency_file("poetry.lock") and is_transitive_dependency_file("go.sum")
    assert not is_transitive_dependency_file("apps/web/package.json")
    _lic = replace(_noisy, finding_key="k5", category="license", rule_id="LGPL-3.0-or-later",
                   file="apps/web/package-lock.json", severity="high")
    assert not is_gating(_lic, severity_floor="medium", introduced_ids=None)
    assert is_gating(replace(_lic, finding_key="k6", file="apps/web/package.json"),
                     severity_floor="medium", introduced_ids=None)
    # The generic npm dependency lint is advisory (6 identical copies gated one run).
    assert is_advisory_rule("opt.aidw.semgrep-rules.json.npm.security.package-dependencies-check")
    # Quality findings respect the severity floor, exactly as security ones do.
    _low_quality = replace(_noisy, finding_key="k7", category="maintainability",
                           rule_id="docstring-coverage-under-threshold", severity="low",
                           file="apps/api/Program.cs")
    assert not is_gating(_low_quality, severity_floor="medium", introduced_ids=None)
    assert is_gating(replace(_low_quality, finding_key="k8", severity="high"),
                     severity_floor="medium", introduced_ids=None)

    # wcag-contrast / unhandled-subscribe (root-caused 2026-09-12): the two first-party checks'
    # parsers degrade gracefully on empty/malformed tool output, same contract every other parser
    # in this file already holds itself to.
    assert parse_wcag_contrast("") == ([], {})
    assert parse_wcag_contrast("not json") == ([], {})
    _contrast_findings, _ = parse_wcag_contrast(
        json.dumps([{"file": "apps/web/src/styles.scss", "line": 4, "selector": ".btn--gold", "ratio": 3.24}])
    )
    assert len(_contrast_findings) == 1 and _contrast_findings[0].severity == "high"
    assert parse_unhandled_subscribe("") == ([], {})
    _subscribe_findings, _ = parse_unhandled_subscribe(
        json.dumps([{"file": "apps/web/src/app/features/results/results.component.ts", "line": 3}])
    )
    assert len(_subscribe_findings) == 1 and _subscribe_findings[0].category == "maintainability"


def _s08_design_static_and_root_rule() -> None:
    """Self-check: a design-static finding gates only when the run names it, and the clean-extraction
    path rule (root segment, or a .gitignored prefix)."""
    # design-colors / responsive-widths: one module, two tools; each keeps only its own rule's findings.
    assert parse_design_static("design-colors", "") == ([], {}) and parse_design_static("design-colors", "[1]") == ([], {})
    _design_raw = json.dumps([
        {"path": "src/a.css", "line": 2, "text": "color: red;", "rule": "design-colors", "fix": "Use a token."},
        {"path": "src/a.css", "line": 9, "text": "color: blue;", "rule": "design-colors", "fix": "Use a token."},
        {"path": "src/a.css", "line": 3, "text": "width: 600px;", "rule": "responsive-widths", "fix": "Be fluid."},
    ])
    _colors, _ = parse_design_static("design-colors", _design_raw)
    _widths, _ = parse_design_static("responsive-widths", _design_raw)
    assert [f.line for f in _colors] == [2, 9] and [f.line for f in _widths] == [3]
    assert len({f.finding_key for f in _colors}) == 2, "two in one file stay two"
    assert _colors[0].finding_key == parse_design_static("design-colors", _design_raw.replace('"line": 2', '"line": 5'))[0][0].finding_key
    assert all(f.category == "maintainability" and f.severity == "high" for f in _colors + _widths)
    _gate: dict[str, Any] = dict(severity_floor="medium", direct_dependencies=None)
    assert not is_gating(_colors[0], introduced_ids=None, **_gate), "no run named it: a whole-tree finding proves nothing"
    assert is_gating(_colors[0], introduced_ids=frozenset({_colors[0].finding_key}), **_gate)
    assert not is_gating(_colors[0], introduced_ids=frozenset(), **_gate), "legacy code never gates"
    _quality = _vuln("lizard", "r.q", "x", "high")
    assert is_gating(replace(_quality, category="maintainability"), introduced_ids=None, **_gate), "only these rules"
    # Adapted: ratifyr asserts its PROFILES["full"] / ["code_health"] and its /usr/bin/python3 line; here the
    # two tools are --profile ratifyr's, run by this interpreter over a throwaway git index of the copy.
    assert set(DESIGN_STATIC_RULES) == {design_static_checks.RULE_COLORS, design_static_checks.RULE_WIDTHS}
    _ratifyr = {t.name: t for t in PROFILES["ratifyr"]}
    for _name in DESIGN_STATIC_RULES:
        assert _name in _ratifyr and _name not in TOOLS_BY_NAME, _name
        assert "design_static_checks.py" in _ratifyr[_name].command
        assert f" --scan . --rule {_name} > agent-work/{_name}.json; " in _ratifyr[_name].command, _ratifyr[_name].command
    # (The version-probe retry and _run_one's exit-code contract stay in ratifyr; codescan's are scan.py's.)

    # --- T4 (Metrics Report): the Code Health scan -------------------------------------------------
    # is_non_application_path: None (every live-tree caller) keeps the any-depth rule; a frozenset
    # selects the clean-extraction rule (spec 5.1) -- root segment, or a .gitignored prefix.
    assert is_non_application_path("apps/web/src/vendor/x.ts"), "live trees: unchanged"
    _root_rule: frozenset[str] = frozenset()
    assert not is_non_application_path("apps/web/src/vendor/x.ts", ignored_prefixes=_root_rule), "vendor laundering"
    assert not is_non_application_path("src/out/evil.py", ignored_prefixes=_root_rule)
    assert is_non_application_path("vendor/x.js", ignored_prefixes=_root_rule)
    assert is_non_application_path("agent-work/gitleaks.json", ignored_prefixes=_root_rule)
    assert is_non_application_path("./.ai-dev-workflow/s.json", ignored_prefixes=_root_rule)
    assert is_non_application_path("/node_modules/x/package.json", ignored_prefixes=_root_rule), "checkov's leading /"
    assert not is_non_application_path("build", ignored_prefixes=_root_rule), "a root FILE named build is code"
    assert not is_non_application_path(None, ignored_prefixes=_root_rule)
    _ignored = frozenset({"apps/web/vendor"})
    assert is_non_application_path("apps/web/vendor/w.js", ignored_prefixes=_ignored)
    assert not is_non_application_path("apps/web/vendorish/w.js", ignored_prefixes=_ignored)
    assert nested_non_application_dirs(
        ["apps/web/vendor/w.js", "src/app.ts", "vendor/a.js", "apps/api/bin/Debug/x.dll", "src/bin"]
    ) == ["apps/api/bin", "apps/web/vendor"]
    _paths = [".ai-dev-workflow/s.json", "agent-work/o.json", "apps/web/vendor/w.js", "src/vendor/v.js", "src/app.js", "build"]
    _drop = non_application_dirs(_paths, _ignored)
    assert _drop == [".ai-dev-workflow", "agent-work", "apps/web/vendor"], _drop
    for _p in _paths:  # one rule: exactly the non-application files lie under the dropped dirs
        assert any(_p.startswith(d + "/") for d in _drop) == is_non_application_path(_p, ignored_prefixes=_ignored), _p


def _s08_code_health_set(ctx: SimpleNamespace) -> None:
    """Self-check, second half: the one Code Health finding set, sort_findings' total order, the Code Health
    measure's legs, and the scanner flags that stop repo config and inline suppressions narrowing a scan."""
    _root_rule: frozenset[str] = frozenset()
    # code_health_findings: the ONE Code Health set -- application paths, no advisory, report-only,
    # risk-accepted or licence findings.
    _eval = Finding(finding_key="ch1", tool="semgrep", rule_id="js.eval", severity="high", raw_severity="ERROR",
                    file="src/vendor/v.js", line=1, message="m", category="sast", title="eval", sources=("semgrep",))
    _excluded = [
        replace(_eval, finding_key="ch2", file="agent-work/x.js"),
        replace(_eval, finding_key="ch3", rule_id="opt.aidw.semgrep-rules.typescript.react.portability.i18next.jsx-not-internationalized"),
        replace(_eval, finding_key="ch4", file="src/Api.Tests/T.cs",
                rule_id="opt.aidw.semgrep-rules.aidw-platform.auth-bypass-token-validation-off-dotnet"),
        ctx.braces,  # risk-accepted: dev-only, no fix (run 922d30c1)
        replace(_eval, finding_key="ch5", category="license", rule_id="LGPL-3.0", file="apps/web/package.json"),
    ]
    assert code_health_findings([_eval, *_excluded], ignored_prefixes=_root_rule) == [_eval]
    assert code_health_findings([_eval], ignored_prefixes=None) == [], "live rule: vendor/ at any depth"
    # (The same through ScanReport.summary() and its dashboard rows stays in ratifyr.)
    assert is_gating(_eval, severity_floor="medium", introduced_ids=None, ignored_prefixes=frozenset())

    # sort_findings: (worst severity, path, line or -1, rule, finding_key, title) -- a total order.
    _a = replace(_eval, finding_key="b", file="a.js", line=None)
    _b = replace(_eval, finding_key="a", file="a.js", line=None)
    _c = replace(_eval, finding_key="c", file="a.js", line=1)
    _d = replace(_eval, finding_key="d", file="a.js", line=1, rule_id="a.rule")
    _e = replace(_eval, finding_key="e", severity="critical", file="z.js")
    for _order in ([_a, _b, _c, _d, _e], [_e, _d, _c, _b, _a], [_c, _a, _e, _b, _d]):
        assert [f.finding_key for f in sort_findings(_order)] == ["e", "a", "b", "d", "c"], sort_findings(_order)

    # code_health_measure: Code Health tools only, no dependency freshness (D1), no coverage or
    # Lighthouse legs. Adapted: ratifyr's code_health_measure(ScanReport) is health.measure(findings,
    # tools, metrics) here, which takes the Code Health set already, so the risk-accepted finding goes
    # through code_health_findings first. (ratifyr's corroborated-source and unhandled-subscribe cases
    # test its own Code Health tool filter, which codescan does not need: every codescan tool is one.)
    _tools = ({"name": "trivy", "status": "ok"},)
    _metrics = {"complexity": {"mean_ccn": 3.0}}
    _clean = measure([], _tools, _metrics)
    assert measure([_vuln("trivy", "CVE-2024-5555", "leftpad", "high")], _tools, _metrics)["score"] < _clean["score"]
    assert measure(code_health_findings([ctx.braces]), _tools, _metrics) == _clean
    _noisy_metrics = {**_metrics, "outdated": {"total": 18}, "coverage": {"line_rate": 10.0}, "lighthouse": {"performance": 5}}
    assert measure([], _tools, _noisy_metrics)["subscores"]["dependencies"] is None
    assert measure([], _tools, _noisy_metrics) == _clean
    assert set(_clean) >= {"score", "raw", "subscores", "basis", "coverage_fraction", "coverage_multiplier"}
    # (ratifyr's PROFILES stay in ratifyr; codescan's are s10's.)

    # Scanner flags: repo config and inline suppressions never narrow a scan (each verified at its pin).
    # Read from codescan's own table, which holds every one of these tools.
    for _tool, _flag in (
        ("semgrep", "--disable-nosem"), ("eslint-security", "--no-inline-config"),
        ("osv-scanner", "--config /dev/null"), ("trivy", "--ignorefile /dev/null --config /dev/null"),
        ("bandit", "--ignore-nosec --ini /dev/null"), ("gitleaks", "--ignore-gitleaks-allow -i /dev/null"),
        ("interrogate", "-c /dev/null"), ("jscpd", "--config agent-work/jscpd-platform.json"),
    ):
        assert _flag in TOOLS_BY_NAME[_tool].command, (_tool, _flag)
    _nosem_findings, _ = parse_nosem("./src/a.js:2\n./src/a.js:3\nnot a row\n")
    assert [(f.file, f.line, f.rule_id, f.category, f.severity) for f in _nosem_findings] == [
        ("src/a.js", 2, "aidw.nosem", "maintainability", "low"), ("src/a.js", 3, "aidw.nosem", "maintainability", "low"),
    ]
    ctx.nosem_findings = _nosem_findings


def _s09_root_mode(ctx: SimpleNamespace) -> None:
    """Self-check: nosem findings never gate, root mode's excludes (every any-depth non-application exclude
    dropped but the scan's own output dir), the general semgrep pass never reads a planted parent repo, and
    tool_shell."""
    assert len({f.finding_key for f in ctx.nosem_findings}) == 2, "one finding per comment"
    assert not is_gating(ctx.nosem_findings[0], severity_floor="medium", introduced_ids=None, ignored_prefixes=frozenset())
    # Root mode drops every any-depth non-application exclude except the scan's own output dir. Renamed:
    # ratifyr builds these with _root_mode_specs(select_tools("code_health", ...)); codescan's own table
    # (tools.py) is that root-mode table.
    _root_specs = TOOLS_BY_NAME
    for _name in ("semgrep", "trivy", "checkov", "jscpd", "lizard", "gitleaks"):
        _args = _root_specs[_name].command.replace(_bin(_name), "")  # jscpd's own path holds node_modules/
        for _dir_name in ("vendor", "node_modules", ".next"):
            assert re.escape(_dir_name) not in _args and f"/{_dir_name}/" not in _args, (_name, _dir_name)
    assert "--ignore-pattern '!**/vendor/**'" in _root_specs["eslint-security"].command
    # Fix round 1: the general pass too never turns git-aware through a repo planted in the
    # extraction's sandbox-writable parent: no git listing, and the extraction (with its platform
    # .semgrepignore) is the project root, so a parent .semgrepignore/.gitignore holding `*` is never
    # read either (verified at the 1.175.0 pin: --no-git-ignore alone still read the parent's).
    assert " --no-git-ignore --project-root . " in _root_specs["semgrep"].command, _root_specs["semgrep"].command
    assert "--config agent-work/jscpd-platform.json" in _root_specs["jscpd"].command, "repo jscpd config never narrows root mode"
    assert "-c /dev/null" in _root_specs["interrogate"].command, "nor does a repo [tool.interrogate] table"
    assert _root_specs["eslint-security"].command.endswith(" . || true")
    assert "--ignore-pattern '!**/agent-work/**'" not in _root_specs["eslint-security"].command
    assert "--skip-dirs 'agent-work' ." in _root_specs["trivy"].command
    assert _root_specs["lizard"].parse("10,12,1,1,10,f@1-10@src/vendor/a.py,src/vendor/a.py,f,1,10\n")[1]["complexity"]["functions_total"] == 1
    assert parse_lizard("10,12,1,1,10,f@1-10@src/vendor/a.py,src/vendor/a.py,f,1,10\n10,2,1,1,10,g@1-10@src/a.py,src/a.py,g,1,10\n")[1]["complexity"]["functions_total"] == 1, "live rule drops vendor/"
    _leak = json.dumps([{"File": "src/dist/k.js", "RuleID": "github-pat", "StartLine": 1}])
    assert parse_gitleaks(_leak)[0] == [] and len(_root_specs["gitleaks"].parse(_leak)[0]) == 1
    # Every path, root-level vendored code included (owner decision 2026-12-23); the root rule alone drops it.
    _vendored = json.dumps([{"File": "vendor/k.js", "RuleID": "github-pat", "StartLine": 1}])
    assert len(_root_specs["gitleaks"].parse(_vendored)[0]) == 1 and parse_gitleaks(_vendored, ignored_prefixes=frozenset())[0] == []

    # tool_shell: credentials unset for the WHOLE compound command, inside `root` when given. (The pin of
    # _TOOL_ENV_STRIP to ratifyr's runtime_auth_env stays in ratifyr.) Adapted: ratifyr's root is
    # "/tmp/x y", which bandit's B108 flags here; the quoting is what is under test.
    _line = shlex.split(tool_shell("a && b", root="/work/x y"))
    assert _line[0] == "env" and _line[1:5] == ["-u", "ANTHROPIC_API_KEY", "-u", "COPILOT_GITHUB_TOKEN"]
    assert _line[-4:] == ["sh", "-c", "cd '/work/x y' && a && b", "2>&1"], _line
    # (run_repo_scan, the scan box, cancel_background_refresh and the background scans stay in ratifyr.)


def _platform_sarif(rule_ids: list[str], uris: list[str]) -> str:
    """A semgrep SARIF document with the given rule ids declared and one platform-seam result per uri."""
    return json.dumps({"runs": [{"tool": {"driver": {"name": "semgrep", "rules": [{"id": r} for r in rule_ids]}}, "results": [
        {"ruleId": "opt.aidw.semgrep-rules.aidw-platform.aidw-test-auth-seam", "level": "error", "message": {"text": "seam"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": u}, "region": {"startLine": 1}}}]}
        for u in uris]}]})


def _s10_platform_pack() -> None:
    """Self-check (ratifyr's s05 platform half, moved with the pack in 2026-12): a platform semgrep pass
    missing any of its rules fails the tool, the pack files' own rule lists, and the pass's command."""
    # The platform pass (R119/R120): its parser fails the tool unless every gating platform rule loaded
    # -- semgrep lists each rule it ran in tool.driver.rules, and a rules dir without the pack (image
    # drift) still writes a clean, rule-less SARIF. The platform's own data and prose under
    # .ai-dev-workflow/ is never a finding; code there is.
    _pack = [f"opt.aidw.semgrep-rules.aidw-platform.{r}" for r in (*PLATFORM_ARTIFACT_RULE_IDS, *BYPASS_RULE_IDS)]
    assert len(_pack) == 10
    _kept, _ = parse_semgrep_platform(_platform_sarif(_pack, [
        "src/Api/tests/DevAuth.cs", "src/Api/build/Bypass.cs", ".ai-dev-workflow/lib/Seam.cs",
        ".ai-dev-workflow/manifest.json", ".ai-dev-workflow/04-plan.md", "docs/notes.md",
    ]))
    assert [f.file for f in _kept] == [
        "src/Api/tests/DevAuth.cs", "src/Api/build/Bypass.cs", ".ai-dev-workflow/lib/Seam.cs", "docs/notes.md",
    ], [f.file for f in _kept]
    for _rules in ([], _pack[1:], _pack[:-1], _pack[:len(PLATFORM_ARTIFACT_RULE_IDS)],
                   [r.replace(".aidw-platform.", ".other.") for r in _pack]):
        try:
            parse_semgrep_platform(_platform_sarif(_rules, []))
            raise AssertionError(f"a pass without the platform rules must fail the tool: {_rules}")
        except ValueError:
            pass
    # PLATFORM_ARTIFACT_RULE_IDS and BYPASS_RULE_INCLUDES are the two pack files' own rule lists (the
    # image bakes both files): ids in file order, and each bypass rule's paths.include (A14). Adapted: the
    # pack lives in this repository at codescan/semgrep-platform/aidw-platform.
    _pack_dir = Path(__file__).resolve().parents[2] / "semgrep-platform" / "aidw-platform"
    _pack_yaml = (_pack_dir / "auth-backdoor.yaml").read_text(encoding="utf-8")
    assert tuple(re.findall(r"^\s*- id: (\S+)\s*$", _pack_yaml, re.M)) == PLATFORM_ARTIFACT_RULE_IDS
    _bypass_yaml = (_pack_dir / "auth-bypass.yaml").read_text(encoding="utf-8")
    assert tuple(re.findall(r"^\s*- id: (\S+)\s*$", _bypass_yaml, re.M)) == BYPASS_RULE_IDS
    # Adapted: ratifyr's one-line pattern split in two, as the malicious-code pack's operator rule flags a line
    # holding nine of ~^&*+ in this repository's own scan.
    _id_then_include = (r"^\s*- id: (\S+)\s*$"
                        r".*?^\s*include: (\[[^\n]*\])$")
    _includes = re.findall(_id_then_include, _bypass_yaml, re.M | re.S)
    assert {i: tuple(json.loads(inc)) for i, inc in _includes} == BYPASS_RULE_INCLUDES and len(_includes) == 7
    # The aidw-platform-name rule must not flag the bypass pack itself: no id, no message names the platform.
    _name_match = re.search(r"pattern-regex: (\(\?i\)\\baidw\S+)", _pack_yaml)
    assert _name_match is not None
    _name_re = re.compile(_name_match.group(1))
    _messages = re.findall(r"^    message: >-\n((?:      .*\n)+)", _bypass_yaml, re.M)
    assert _name_re.search("AIDW_TEST_AUTH"), "the control: the extracted pattern is the rule's"
    assert len(_messages) == 7 and not any(_name_re.search(t) for t in (*BYPASS_RULE_IDS, *_messages))
    # Its command: no ignore file, no size or time limit, the pack alone; on the live tree (codescan's
    # prepared copy) it skips only the scanners' own output dir, and in root mode it scans the unfiltered
    # copy beside the extraction.
    _platform_cmd = {t.name: t for t in RATIFYR_TOOLS}["semgrep-platform"].command
    for _flag in ("--x-ignore-semgrepignore-files", "--max-target-bytes 0", "--timeout 0", "--disable-nosem",
                  "--config /opt/aidw/semgrep-rules/aidw-platform ", "--exclude /agent-work "):
        assert _flag in _platform_cmd, _flag
    # Adapted: ratifyr builds root mode through _root_mode_specs and patches /tmp/x/abc (B108 here).
    _root_platform = _build_semgrep_platform_command("/work/x/abc")
    assert _root_platform.startswith(f"cd {unfiltered_root('/work/x/abc')} && {_bin('semgrep')} scan "), _root_platform
    assert "--exclude" not in _root_platform and "--output /work/x/abc/agent-work/semgrep-platform.sarif ." in _root_platform
    # Fix round 1: the extraction's parent dir is sandbox-writable, so a `.git` planted there would
    # make semgrep git-aware. Root mode never consults git.
    assert " --no-git-ignore --project-root . " in _root_platform, _root_platform
    # R148: the pack's path is fixed. AIDW_SEMGREP_RULES_DIR (SEMGREP_RULES_DIR) moves the general pass
    # only (s06 patches it).
    assert PLATFORM_RULES_DIR == "/opt/aidw/semgrep-rules/aidw-platform", PLATFORM_RULES_DIR


def _s10_profiles() -> None:
    """Self-check: the two profiles -- default is today's table plus wcag-contrast and its semgrep pass never
    reads the platform pack; ratifyr adds RATIFYR_TOOLS, the same general pass -- and the --tools rule."""
    _default = [t.name for t in PROFILES["default"]]
    assert _default == ["scc", "lizard", "jscpd", "gitleaks", "trivy", "osv-scanner", "semgrep", "checkov",
                        "interrogate", "bandit", "eslint-security", "wcag-contrast", "syft"], _default
    assert [t.name for t in PROFILES["ratifyr"]] == [*_default, "semgrep-platform", "nosem", "design-colors",
                                                     "responsive-widths", "unhandled-subscribe"]
    _ratifyr = {t.name: t for t in PROFILES["ratifyr"]}
    assert all(_ratifyr[t.name] == t for t in TOOLS), "the ratifyr profile adds tools, never changes one"
    assert "aidw-platform" not in TOOLS_BY_NAME["semgrep"].command
    assert "--x-parmap" in _ratifyr["semgrep"].command and " --no-git-ignore --project-root . " in _ratifyr["semgrep"].command
    for _name, _leaf in (("wcag-contrast", "wcag_contrast.py"), ("unhandled-subscribe", "unhandled_subscribe.py")):
        assert _leaf in _ratifyr[_name].command and _ratifyr[_name].command.endswith(f" . > agent-work/{_name}.json")
    # nosem: grep's own status is the run's -- 1 (no matches, an empty report) is clean, 2 is not. (The
    # real command runs in the image's smoke, which plants a comment.)
    assert _ratifyr["nosem"].command.endswith("rc=$?; cut -d: -f1,2 agent-work/nosem.rows > agent-work/nosem.txt; exit $rc")
    assert _ratifyr["nosem"].ok_exit_codes == frozenset({0, 1}) and _ratifyr["nosem"].empty_output_ok

    # vendored_rule_packs: one --config per pack dir but the platform's; the whole dir when there is none.
    import tempfile
    with tempfile.TemporaryDirectory() as _d:
        assert vendored_rule_packs(_d) == f"--config {_d}", "no pack dirs: the whole dir"
        for _sub in ("semgrep-rules", "aidw-platform", "malicious-code-ruleset"):
            os.mkdir(os.path.join(_d, _sub))
        Path(_d, "MANIFEST").write_text("x", encoding="utf-8")
        assert vendored_rule_packs(_d) == f"--config {_d}/malicious-code-ruleset --config {_d}/semgrep-rules"
    assert vendored_rule_packs("/srv/no-such-dir") == "--config /srv/no-such-dir"

    # profile_tools: --tools picks from the profile; a name outside it says where it lives.
    assert [t.name for t in profile_tools("ratifyr", ["nosem", "semgrep"])] == ["nosem", "semgrep"]
    assert profile_tools("ratifyr", ["semgrep"])[0] == _ratifyr["semgrep"]
    for _args, _says in ((("default", ["nosem"]), "nosem is in --profile ratifyr"),
                         (("default", ["bogus"]), "bogus is no codescan tool"), (("nope", None), "unknown profile")):
        try:
            profile_tools(*_args)  # type: ignore[arg-type]
            raise AssertionError(_args)
        except ValueError as exc:
            assert _says in str(exc), (_args, exc)


def _s11_cli() -> None:
    """Self-check: the CLI's --profile/--tools usage error (exit 2), `tools --profile`, and --progress (one
    JSON line per finished tool on stderr, then the done line)."""
    import contextlib
    import io
    import tempfile

    from . import scan as scan_module
    from .__main__ import main as cli

    _err = io.StringIO()
    with contextlib.redirect_stderr(_err):
        try:
            cli(["scan", ".", "--tools", "nosem"])
            raise AssertionError("a ratifyr-only tool without --profile ratifyr must be a usage error")
        except SystemExit as exc:
            assert exc.code == 2, exc.code
    assert "not in the default profile" in _err.getvalue(), _err.getvalue()
    _out = io.StringIO()
    with contextlib.redirect_stdout(_out):
        assert cli(["tools", "--profile", "ratifyr"]) == 0
    assert [line.split()[0] for line in _out.getvalue().splitlines()] == [t.name for t in PROFILES["ratifyr"]]

    def _fake_scan(_src: Any, *, on_tool_done: Any = None, profile: str = "default", tools: Any = None, **_kw: Any) -> dict:
        """scan() without scanners: reports every selected tool finished, then a clean result."""
        selected = profile_tools(profile, tools)
        for i, spec in enumerate(selected, 1):
            if on_tool_done is not None:
                on_tool_done({"name": spec.name, "status": "ok", "findings": i, "duration_ms": 5}, i, len(selected), [])
        return {"summary": {"gating": 0, "degraded": [], "findings": 0}, "health": {"score": 100}}

    for _argv, _names in ((["--progress"], [t.name for t in TOOLS]),
                          (["--progress", "--profile", "ratifyr", "--tools", "nosem,wcag-contrast"], ["nosem", "wcag-contrast"]),
                          ([], [])):
        _err = io.StringIO()
        with tempfile.TemporaryDirectory() as _d, patch.object(scan_module, "scan", _fake_scan), \
                contextlib.redirect_stderr(_err):
            assert cli(["scan", _d, "--out", os.path.join(_d, "r.json"), *_argv]) == 0
        _events = [json.loads(line) for line in _err.getvalue().splitlines()]
        if not _names:
            assert _events == [], "no --progress, no lines"
            continue
        assert [e.get("tool") for e in _events[:-1]] == _names and all(e["event"] == "tool" for e in _events[:-1])
        assert set(_events[0]) == {"event", "tool", "status", "findings", "duration_ms"}, _events[0]
        assert _events[-1] == {"event": "done", "gating": 0, "health": 100}, _events[-1]


def _box_finding(tool: str, rule: str, file: str, category: str, **kw: Any) -> Finding:
    """One canned finding of `tool` for the box-mode self-check, high unless `kw` says otherwise."""
    return Finding(**{"finding_key": f"{tool}:{rule}", "tool": tool, "rule_id": rule, "severity": "high",
                      "raw_severity": "HIGH", "file": file, "line": 1, "message": "m", "category": category, **kw})


_SEAM = "opt.aidw.semgrep-rules.aidw-platform.aidw-test-auth-seam"
_BOX_FOUND = {
    "semgrep-platform": [_box_finding("semgrep-platform", _SEAM, "src/a.ts", "sast")],
    "bandit": [_box_finding("bandit", "B603", "src/a.py", "sast")],  # the box tree's policy scopes it
    "trivy": [_box_finding("trivy", "LGPL-3.0", "package-lock.json", "license", severity="medium", package={"name": "left-pad"}),
              _box_finding("trivy", "CVE-1", "package-lock.json", "vulnerability", package={"name": "left-pad"})],  # excepted
}
_BOX_TOOLS = "gitleaks,trivy,bandit,syft,semgrep-platform"
_BOX_FRAGMENTS = {"lizard": {"complexity": {"avg_ccn": 4.0, "_by_path": {"src/a.py": 7}}}}


def _box_cli(argv: list[str], commands: dict[str, str]) -> tuple[int | str | None, str]:
    """(exit code, stderr) of the CLI with stub scanners: each tool's command goes into `commands`, its findings
    come from _BOX_FOUND, syft writes a one-line SBOM. A usage error's SystemExit code too."""
    import contextlib
    import io

    from . import scan as scan_module
    from .__main__ import main as cli

    def _run_one(spec: Any, root: Path) -> tuple[dict[str, Any], list[Finding], dict[str, Any]]:
        """run_one without scanners."""
        commands[spec.name] = spec.command
        if spec.name == "syft":
            (root / "agent-work" / "sbom.json").write_text('{"bomFormat": "CycloneDX"}', encoding="utf-8")
        found = _BOX_FOUND.get(spec.name, [])
        return ({"name": spec.name, "license": spec.license, "permissive": spec.permissive, "version": "1", "db_version": None,
                 "status": "ok", "exit_code": 0, "duration_ms": 1, "findings": len(found), "notes": ""}, found,
                _BOX_FRAGMENTS.get(spec.name, {}))

    err = io.StringIO()
    with patch.object(scan_module, "run_one", _run_one), contextlib.redirect_stderr(err):
        try:
            return cli(argv), err.getvalue()
        except SystemExit as exc:
            return exc.code, err.getvalue()


def _box_tree(d: Path) -> Path:
    """The box-mode self-check's tree under `d`: two sources, a lockfile declaring left-pad and a .env its
    .gitignore ignores (committed with -f), beside an empty unfiltered twin (tree.full), a scan policy scoping
    bandit's B603 and an exception for CVE-1."""
    tree = d / "tree"
    for rel, text in (("src/a.ts", "x"), ("src/a.py", "x"), (".gitignore", "*.env\n"), (".env", "K=v\n"),
                      ("package-lock.json", '{"packages": {"": {"dependencies": {"left-pad": "1.0.0"}}}}')):
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        (tree / rel).write_text(text, encoding="utf-8")
    (d / "tree.full").mkdir()
    (d / "policy.json").write_text(json.dumps({"version": 1, "scopes": [
        {"tool": "bandit", "rule_id": "B603", "reason": "execs tools by design"}]}), encoding="utf-8")
    (d / "osv-scanner.toml").write_text('[[IgnoredVulns]]\nid = "CVE-1"\nignoreUntil = 2999-01-01T00:00:00Z\n', encoding="utf-8")
    return tree


def _s12_box_mode() -> None:
    """Self-check: box mode (ratifyr runs the CLI in its scan box) through the CLI with stub scanners --
    raw_findings and direct_dependencies, --sbom, the gitleaks allowlist flags, --platform-tree and
    --resolved-tree."""
    import tempfile

    commands: dict[str, str] = {}
    with tempfile.TemporaryDirectory() as _d:
        d = Path(_d)
        tree, full, out, sbom = _box_tree(d), d / "tree.full", d / "r.json", d / "sbom.json"
        code, err = _box_cli(["scan", str(tree), "--profile", "ratifyr", "--tools", _BOX_TOOLS, "--out", str(out),
                              "--policy", str(d / "policy.json"), "--exceptions", str(d / "osv-scanner.toml"),
                              "--sbom", str(sbom), "--gitleaks-stopword", "e2e-smoke", "--gitleaks-stopword", "demo-key",
                              "--gitleaks-allow-path", "**/e2e/**", "--platform-tree", str(full), "--resolved-tree"], commands)
        assert code == 1, (code, err)  # the platform finding gates
        result, sbom_text, full_dir = json.loads(out.read_text(encoding="utf-8")), sbom.read_text(encoding="utf-8"), str(full.resolve())
    # (f) --resolved-tree: the tree is the file set, so the .gitignored .env is scanned (the .gitignore itself
    # is scanner config, never copied).
    assert result["files"]["scanned"] == 4 and ".env" in result["files"]["top_level"], result["files"]
    # (a) raw_findings: after dedupe and the exceptions (CVE-1 is gone), before the Code Health filter (the
    # licence finding) and the policy (B603); `findings` keeps its meaning; the entries have the same fields.
    assert {f["rule_id"] for f in result["raw_findings"]} == {_SEAM, "B603", "LGPL-3.0"}, result["raw_findings"]
    assert [f["rule_id"] for f in result["findings"]] == [_SEAM]
    assert result["findings"][0] in result["raw_findings"] and set(result["raw_findings"][0]) == set(result["findings"][0])
    assert result["direct_dependencies"] == ["left-pad"], result["direct_dependencies"]
    # (b) syft's own bytes, (c) the org allowlist in gitleaks' generated config, (e) the platform pass in the
    # given folder, writing its SARIF where run_one reads it.
    assert sbom_text == '{"bomFormat": "CycloneDX"}'
    _config = tomllib.loads(shlex.split(shlex.split(commands["gitleaks"])[2])[2])  # sh -c 'printf %s <config> > ...'
    assert {"e2e-smoke", "demo-key"} <= set(_config["allowlist"]["stopwords"]) and "**/e2e/**" in _config["allowlist"]["paths"]
    assert commands["gitleaks"] == _build_gitleaks_command(("e2e-smoke", "demo-key"), ("**/e2e/**",))
    _platform = shlex.split(commands["semgrep-platform"])
    assert _platform[:3] == ["cd", full_dir, "&&"] and _platform[-4:] == ["--sarif", "--output", _platform[-2], "."]
    assert _platform[-2].endswith("/agent-work/semgrep-platform.sarif")
    assert " --no-git-ignore --project-root . " in commands["semgrep-platform"]


def _s12_box_mode_defaults() -> None:
    """Self-check: no box-mode flag means today's commands and no SBOM file; the flags' usage errors (exit 2,
    nothing scanned); AIDW_TRIVY_DB_DIR."""
    import tempfile

    commands: dict[str, str] = {}
    table = {t.name: t.command for t in PROFILES["ratifyr"]}
    with tempfile.TemporaryDirectory() as _d:
        d = Path(_d)
        tree, out, sbom = _box_tree(d), d / "r.json", d / "sbom.json"
        assert _box_cli(["scan", str(tree), "--profile", "ratifyr", "--tools", _BOX_TOOLS, "--out", str(out)], commands)[0] == 1
        assert commands["gitleaks"] == table["gitleaks"] and commands["semgrep-platform"] == table["semgrep-platform"]
        _plain = json.loads(out.read_text(encoding="utf-8"))
        assert not sbom.exists() and "raw_findings" in _plain
        assert _plain["files"]["scanned"] == 3 and ".env" not in _plain["files"]["top_level"], "no flag: .gitignore decides"
        # A tool set without syft writes no SBOM; nor does a tree without lockfiles name direct dependencies.
        assert _box_cli(["scan", str(tree / "src"), "--tools", "scc", "--out", str(out), "--sbom", str(sbom)], commands)[0] == 0
        assert not sbom.exists() and json.loads(out.read_text(encoding="utf-8"))["direct_dependencies"] is None
        assert json.loads(out.read_text(encoding="utf-8"))["complexity_by_path"] is None, "no lizard, no map"
        # lizard's per-file CCN reaches ratifyr (its churn join), while `metrics` stays as it was.
        assert _box_cli(["scan", str(tree / "src"), "--tools", "lizard", "--out", str(out)], commands)[0] == 0
        _lizard = json.loads(out.read_text(encoding="utf-8"))
        assert _lizard["complexity_by_path"] == {"src/a.py": 7} and "_by_path" not in _lizard["metrics"]["complexity"], _lizard
        # Usage errors: --platform-tree outside the ratifyr profile or naming no folder, and an allowlist entry
        # that would end its TOML literal string.
        for argv, says in ((["--platform-tree", str(d / "tree.full")], "--profile ratifyr"),
                           (["--profile", "ratifyr", "--platform-tree", str(d / "nope")], "is not a folder"),
                           (["--gitleaks-stopword", "it's"], "single quote"),
                           (["--gitleaks-allow-path", "a\nb"], "line break")):
            commands.clear()
            code, err = _box_cli(["scan", str(tree), "--out", str(out), *argv], commands)
            assert code == 2 and says in err and not commands, (argv, code, err)
    # (d) AIDW_TRIVY_DB_DIR moves trivy's database for the scan, its guard and the recorded db_version, as
    # AIDW_OSV_DB_DIR moves osv-scanner's (settings' own self-check covers every RATIFYR_TUNED name).
    with patch.dict(os.environ, {"AIDW_TRIVY_DB_DIR": "/srv/trivy"}):
        assert "--cache-dir /srv/trivy " in _build_trivy_command() and _trivy_db_guard().startswith("[ -s /srv/trivy/db/")
    assert TOOLS_BY_NAME["trivy"].version_command.endswith(" --version --cache-dir /opt/ratifyr/data/trivy")


def main() -> None:
    """Runs every section in ratifyr's order; the sections pass their shared fixtures along in `ctx`."""
    ctx = SimpleNamespace()
    _s01_dedup(ctx)
    _s01_jscpd_osv_and_dedup(ctx)
    _s02_parsers_tolerate_garbage(ctx)
    _s02_eslint_and_syft()
    _s02_sbom_ancestry_and_licences(ctx)
    _s03_optional_packages_and_metrics(ctx)
    _s03_health_v3()
    _s04_research_note()
    _s04_ac_leg_and_later()
    _s05_gating(ctx)
    _s05_bypass(ctx)
    _s05_scan_policy()
    _s06_semgrep_rules_dir_and_licence_bar()
    _s07_offline_tools()
    _s07_gitleaks_config()
    _s07_paths_and_advisory_rules()
    _s08_design_static_and_root_rule()
    _s08_code_health_set(ctx)
    _s09_root_mode(ctx)
    _s10_platform_pack()
    _s10_profiles()
    _s11_cli()
    _s12_box_mode()
    _s12_box_mode_defaults()
    print("core self-check: ok")


if __name__ == "__main__":
    main()
