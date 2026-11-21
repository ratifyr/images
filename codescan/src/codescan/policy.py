"""The scan-policy document (the agent's per-repository scan policy) for `codescan scan --policy`.
`policy_problems`, `_scope_problems`, `_path_problem` and `normalize_policy` are COPIED from ai-dev-workflow
agent/src/repo_scan_policy.py at 2186fbb; new here: `_known_tools` (codescan's tools plus the agent-only
ones, so a policy written for the agent validates and its agent-only scopes simply match nothing), the
scope cap read from the same env var, and `load_policy`. Applying a policy is the copied
repo_scan.apply_scan_policy (a secret or critical finding is never removed)."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

# The agent's tools codescan does not run (ai-dev-workflow repo_scan.TOOLS at 2186fbb).
_AGENT_ONLY_TOOLS = frozenset({"semgrep-platform", "nosem", "git-churn", "dotnet-docs", "outdated", "wcag-contrast",
                               "design-colors", "responsive-widths", "unhandled-subscribe"})


def _known_tools() -> tuple[frozenset[str], frozenset[str]]:
    from .tools import TOOLS_BY_NAME
    return frozenset(TOOLS_BY_NAME) | _AGENT_ONLY_TOOLS, frozenset({"gitleaks"})


def load_policy(path: Path) -> list[dict[str, Any]]:
    """The scopes of a policy file; refuses an invalid one with every problem listed."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    problems = policy_problems(doc)
    if problems:
        raise SystemExit(f"invalid scan policy {path}:\n  " + "\n  ".join(problems))
    return normalize_policy(doc)["scopes"]


POLICY_VERSION = 1


RULE_ID_MAX_CHARS = 120


PATH_MAX_CHARS = 200


PATHS_MAX = 20


REASON_MAX_CHARS = 240


def _path_problem(path: Any) -> str | None:
    if not isinstance(path, str) or not path.strip():
        return "every path must be a non-empty string"
    p = path.strip()
    if len(p) > PATH_MAX_CHARS or not p.isprintable():
        return f"a path must be printable and at most {PATH_MAX_CHARS} characters"
    if p.startswith("/") or "\\" in p or any(seg in ("..", ".", "") for seg in p.strip("/").split("/")):
        return f"path '{p}' must be repo-relative (no leading '/', no '.' or '..' segments, no '\\')"
    return None


def policy_problems(value: Any) -> list[str]:
    """Every problem with a policy document, in the server's words; [] when it is valid."""
    if not isinstance(value, dict):
        return ["send the policy as an object with 'version' and 'scopes'"]
    if value.get("version") != POLICY_VERSION:
        return [f"policy version must be {POLICY_VERSION}"]
    scopes = value.get("scopes")
    if not isinstance(scopes, list) or not all(isinstance(s, dict) for s in scopes):
        return ["'scopes' must be a list of objects"]
    cap = int(os.environ.get("AIDW_SCAN_POLICY_MAX_SCOPES", "50"))
    if len(scopes) > cap:
        return [f"at most {cap} scopes (AIDW_SCAN_POLICY_MAX_SCOPES); this policy has {len(scopes)}"]
    known, secret_tools = _known_tools()
    problems: list[str] = []
    seen: set[tuple[str, str, tuple[str, ...]]] = set()
    for i, scope in enumerate(scopes, 1):
        where = f"scope {i}"
        scope_problems, key = _scope_problems(where, scope, known, secret_tools)
        problems.extend(scope_problems)
        if key in seen:
            problems.append(f"{where}: repeats an earlier scope ({key[0]} {key[1]})")
        seen.add(key)
    return problems


def _scope_problems(
    where: str, scope: dict, known: Any, secret_tools: Any,
) -> tuple[list[str], tuple[str, str, tuple[str, ...]]]:
    """One scope's problems, in field order, and its identity key (tool, rule, sorted paths)."""
    problems: list[str] = []
    tool = scope.get("tool")
    if not isinstance(tool, str) or tool not in known:
        problems.append(f"{where}: unknown tool {tool!r}; known tools: {', '.join(sorted(known))}")
    elif tool in secret_tools:
        problems.append(f"{where}: a scan policy never hides secrets ({tool}); fix or rotate them instead")
    rule = scope.get("rule_id")
    if not isinstance(rule, str) or not rule.strip():
        problems.append(f"{where}: 'rule_id' must be a non-empty string (exact id, or a prefix ending in *)")
    elif len(rule) > RULE_ID_MAX_CHARS or not rule.isprintable() or "*" in rule.rstrip("*"):
        problems.append(f"{where}: 'rule_id' may use '*' only at its end and must be printable, at most {RULE_ID_MAX_CHARS} characters")
    paths = scope.get("paths", [])
    if paths is None:
        paths = []
    if not isinstance(paths, list):
        problems.append(f"{where}: 'paths' must be a list of repo-relative prefixes")
    elif len(paths) > PATHS_MAX:
        problems.append(f"{where}: at most {PATHS_MAX} paths")
    else:
        problems.extend(f"{where}: {p}" for p in (_path_problem(x) for x in paths) if p)
    reason = scope.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        problems.append(f"{where}: needs a reason -- why this rule class does not apply to this repository")
    elif len(reason.strip()) > REASON_MAX_CHARS or not reason.isprintable():
        problems.append(f"{where}: the reason must be printable and at most {REASON_MAX_CHARS} characters")
    key = (str(tool), rule.strip() if isinstance(rule, str) else "",
           tuple(sorted(str(p).strip() for p in paths)) if isinstance(paths, list) else ())
    return problems, key


def normalize_policy(value: dict[str, Any]) -> dict[str, Any]:
    """The canonical document for a policy policy_problems accepted: trimmed strings, sorted paths,
    known keys only, scope order kept (it is the report's order)."""
    return {
        "version": POLICY_VERSION,
        "scopes": [
            {
                "tool": s["tool"],
                "rule_id": s["rule_id"].strip(),
                "paths": sorted(p.strip().rstrip("/") for p in (s.get("paths") or [])),
                "reason": s["reason"].strip(),
            }
            for s in value["scopes"]
        ],
    }
