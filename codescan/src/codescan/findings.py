"""What codescan says about each finding, for the assistant (mcp_server) and the report (report): the
problem, where it is, what to do about it, in the order to fix them. Every text field passes through
repo_text, since file names and messages come from the scanned repository."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .core import SECURITY_CATEGORIES
from ratifyr_report.redaction import redact_text
from ratifyr_report.report_text import clean_text, clip, clip_middle
from ratifyr_report.severity import SEVERITY_ORDER

PROBLEM_CHARS = 300
FIX_CHARS = 400
FILE_CHARS = 200
RULE_CHARS = 200  # semgrep ids run past 140; clipped in the middle, since the end tells rules apart


def repo_text(value: object, limit: int) -> str:
    """Repository text for the assistant: cleaned, secrets redacted, clipped."""
    return clip(redact_text(clean_text(value)), limit)


def fix_text(finding: Mapping[str, Any], untracked: frozenset[str] | None) -> str:
    """What to do about one finding: generic per category, never per framework. `untracked`: the files
    git does not track (None: the folder is no git checkout, so unknown)."""
    kind = finding.get("category")
    if kind == "vulnerability":
        pkg = finding.get("package") or {}
        name, fixed = clean_text(pkg.get("name")) or "the package", clean_text(pkg.get("fixed_version"))
        if not fixed:
            return "No fix exists yet; it does not block. Tell the user."
        return (f"Raise {name} to {fixed} or newer in the file that declares it, then refresh the lock file with the "
                f"package manager. Never edit a lock file by hand. If {name} is not declared directly, upgrade the "
                "package that brings it in, or add an override.")
    if kind == "secret":
        if untracked is not None and finding.get("file") in untracked:
            return "This file is not in git. Keep it out (add it to .gitignore). Do not delete the file or its values."
        move = "Remove it from the code, read it from an environment variable or secret store, and rotate it"
        return f"{move}: git history still has it." if untracked is not None else f"{move}."
    message = repo_text(finding.get("message"), FIX_CHARS)
    ref = " ".join(clean_text(x) for x in (finding.get("cwe"), finding.get("cve")) if x)
    if message and message != repo_text(finding.get("title"), FIX_CHARS):
        return clip(f"{message} ({ref})" if ref else message, FIX_CHARS)
    return clip(f"Fix what rule {clean_text(finding.get('rule_id'))} reports" + (f" ({ref})." if ref else "."), FIX_CHARS)


def rule_text(rule_id: object) -> str:
    """A rule id as the assistant reads it."""
    return clip_middle(clean_text(rule_id), RULE_CHARS)


def fix_order(finding: Mapping[str, Any]) -> tuple[int, int, str, int]:
    """Security before messy code, then worst severity first, then file and line."""
    severity = finding.get("severity")
    rank = SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else 0
    line = finding.get("line")
    return (0 if finding.get("category") in SECURITY_CATEGORIES else 1, -rank, str(finding.get("file") or ""),
            line if isinstance(line, int) else -1)


def problem_text(finding: Mapping[str, Any]) -> str:
    """What is wrong, in words. A title that is only the rule id (semgrep's: the rule file's dotted path
    plus the rule's own id) reads as the rule's own id: "javascript-obfuscation-blatant" becomes
    "Javascript obfuscation blatant"."""
    title, rule = finding.get("title"), finding.get("rule_id")
    if title and title == rule:
        name = str(rule).rsplit(".", 1)[-1].replace("-", " ").replace("_", " ").strip()
        title = name[:1].upper() + name[1:] if name else title
    return repo_text(title or finding.get("message") or rule, PROBLEM_CHARS)


def findings_view(result: Mapping[str, Any], folder: str = "") -> list[dict[str, Any]]:
    """Every Code Health finding (plus any gating one outside that set) as the assistant reads it, in the
    order it should fix them. `folder`: the scanned sub-folder ("" for the whole project), put in front of
    each file so the path is the project's."""
    seen: dict[str, Mapping[str, Any]] = {}
    for f in [*(result.get("findings") or []), *(result.get("gating_findings") or [])]:
        seen.setdefault(str(f.get("finding_key")), f)
    files = result.get("files") or {}
    untracked = frozenset(files.get("untracked") or ()) if files.get("git") else None
    return [
        {
            "severity": f.get("severity"),
            "file": clip_middle(clean_text(in_folder(folder, f.get("file"))), FILE_CHARS),
            "line": f.get("line"),
            "problem": problem_text(f),
            "fix": fix_text(f, untracked),
            "rule": rule_text(f.get("rule_id")),
            "id": str(f.get("finding_key")),
        }
        for f in sorted(seen.values(), key=fix_order)
    ]


def in_folder(folder: str, path: object) -> object:
    """`path` (relative to the scanned folder) as the project's path."""
    return f"{folder}/{path}" if folder and path else path


def _demo() -> None:
    """Self-check: a semgrep title (the rule's dotted path) reads as the rule's own id; others stay."""
    rule = "opt.aidw.semgrep-rules.malicious-code-ruleset.obfuscation.javascript_typescript.javascript-obfuscation-blatant"
    assert problem_text({"title": rule, "rule_id": rule}) == "Javascript obfuscation blatant"
    assert problem_text({"title": "Prototype Pollution in lodash", "rule_id": "GHSA-x"}) == "Prototype Pollution in lodash"
    assert problem_text({"title": None, "message": "m", "rule_id": "r"}) == "m"
    print("findings self-check: ok")


if __name__ == "__main__":
    _demo()
