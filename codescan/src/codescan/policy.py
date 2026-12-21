"""The scan-policy document (the agent's per-repository scan policy) for `codescan scan --policy`.
`policy_problems`, `_scope_problems`, `_path_problem` and `normalize_policy` are COPIED from ai-dev-workflow
agent/src/repo_scan_policy.py at da263604 (with the helpers they now call); new here: `_known_tools` (codescan's tools plus the agent-only
ones, so a policy written for the agent validates and its agent-only scopes simply match nothing), the
scope cap read from the same env var (settings.py, as `config`), and `load_policy`. Applying a policy is the copied
repo_scan.apply_scan_policy (a secret or critical finding is never removed)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import settings as config  # the copied blocks read config.AIDW_SCAN_POLICY_MAX_SCOPES

# The agent's tools codescan does not run (ai-dev-workflow repo_scan.TOOLS at 2186fbb).
_AGENT_ONLY_TOOLS = frozenset({"semgrep-platform", "nosem", "git-churn", "dotnet-docs", "outdated", "wcag-contrast",
                               "design-colors", "responsive-widths", "unhandled-subscribe"})


def _known_tools() -> tuple[frozenset[str], frozenset[str]]:
    """(every tool name a scope may name, and the secret scanners a scope may never name): settings'
    KNOWN_SCAN_TOOLS / SECRET_SCAN_TOOLS (ratifyr binds its own tool table), else codescan's tools plus the
    agent-only ones, so a policy written for ratifyr validates here and its agent-only scopes match nothing."""
    known = config.KNOWN_SCAN_TOOLS
    if known is None:
        from .tools import TOOLS_BY_NAME
        known = frozenset(TOOLS_BY_NAME) | _AGENT_ONLY_TOOLS
    return frozenset(known), frozenset(config.SECRET_SCAN_TOOLS)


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
    """Why a scope path is invalid (empty, too long, unprintable, absolute, backslashed or with ./.. segments),
    or None when it is a clean repo-relative path."""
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
    cap = config.AIDW_SCAN_POLICY_MAX_SCOPES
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
    tool, rule, reason = scope.get("tool"), scope.get("rule_id"), scope.get("reason")
    paths = scope.get("paths", [])
    if paths is None:
        paths = []
    problems = (_tool_problems(where, tool, known, secret_tools) + _rule_problems(where, rule)
                + _paths_problems(where, paths) + _reason_problems(where, reason))
    key = (str(tool), rule.strip() if isinstance(rule, str) else "",
           tuple(sorted(str(p).strip() for p in paths)) if isinstance(paths, list) else ())
    return problems, key


def _tool_problems(where: str, tool: Any, known: Any, secret_tools: Any) -> list[str]:
    """A scope's `tool` problem: unknown, or a secrets tool a policy may never scope."""
    if not isinstance(tool, str) or tool not in known:
        return [f"{where}: unknown tool {tool!r}; known tools: {', '.join(sorted(known))}"]
    if tool in secret_tools:
        return [f"{where}: a scan policy never hides secrets ({tool}); fix or rotate them instead"]
    return []


def _rule_problems(where: str, rule: Any) -> list[str]:
    """A scope's `rule_id` problem: missing, or not an exact id / prefix ending in `*` within the cap."""
    if not isinstance(rule, str) or not rule.strip():
        return [f"{where}: 'rule_id' must be a non-empty string (exact id, or a prefix ending in *)"]
    if len(rule) > RULE_ID_MAX_CHARS or not rule.isprintable() or "*" in rule.rstrip("*"):
        return [f"{where}: 'rule_id' may use '*' only at its end and must be printable, at most {RULE_ID_MAX_CHARS} characters"]
    return []


def _paths_problems(where: str, paths: Any) -> list[str]:
    """A scope's `paths` problems: not a list, over the cap, or one line per bad path."""
    if not isinstance(paths, list):
        return [f"{where}: 'paths' must be a list of repo-relative prefixes"]
    if len(paths) > PATHS_MAX:
        return [f"{where}: at most {PATHS_MAX} paths"]
    return [f"{where}: {p}" for p in (_path_problem(x) for x in paths) if p]


def _reason_problems(where: str, reason: Any) -> list[str]:
    """A scope's `reason` problem: missing, unprintable or over the cap."""
    if not isinstance(reason, str) or not reason.strip():
        return [f"{where}: needs a reason -- why this rule class does not apply to this repository"]
    if len(reason.strip()) > REASON_MAX_CHARS or not reason.isprintable():
        return [f"{where}: the reason must be printable and at most {REASON_MAX_CHARS} characters"]
    return []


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


def _demo() -> None:
    """Self-check of policy validation and normalisation (moved from ratifyr's repo_scan_policy._demo, whose
    storage half stays in ratifyr), and load_policy."""
    import tempfile
    from unittest.mock import patch

    ok: dict[str, Any] = {"version": 1, "scopes": [
        {"tool": "bandit", "rule_id": "B603", "paths": ["agent/", "scripts"], "reason": "the agent execs tools by design"},
        {"tool": "eslint-security", "rule_id": "security/detect-non-literal-*", "reason": "tooling scripts read files by name"},
    ]}
    assert policy_problems(ok) == [], policy_problems(ok)
    norm = normalize_policy(ok)
    assert norm["scopes"][0]["paths"] == ["agent", "scripts"] and norm["scopes"][1]["paths"] == [], norm
    assert "added" not in json.dumps(norm), "known keys only"

    def one(scope: dict[str, Any]) -> list[str]:
        """The problems policy_problems finds in a policy holding just `scope`."""
        return policy_problems({"version": 1, "scopes": [scope]})

    base = ok["scopes"][0]
    for bad, needle in (
        ({**base, "tool": "gitleaks"}, "never hides secrets"),
        ({**base, "tool": "nope"}, "unknown tool"),
        ({**base, "tool": "Bandit"}, "unknown tool"),  # exact, as the scan reports it
        ({**base, "rule_id": ""}, "non-empty"),
        ({**base, "rule_id": "B6*3"}, "only at its end"),
        ({**base, "paths": ["/abs"]}, "repo-relative"),
        ({**base, "paths": ["a/../b"]}, "repo-relative"),
        ({**base, "paths": "agent"}, "list of repo-relative"),
        ({**base, "reason": "  "}, "needs a reason"),
        ({**base, "reason": "x" * 241}, "at most 240"),
        ({"tool": "bandit", "rule_id": "B603"}, "needs a reason"),
    ):
        problems = one(bad)
        assert problems and needle in problems[0], (bad, problems)
    assert "repeats" in policy_problems({"version": 1, "scopes": [base, dict(base)]})[0]
    assert policy_problems({"version": 2, "scopes": []})[0].startswith("policy version")
    assert policy_problems([])[0].startswith("send the policy")
    assert len(policy_problems({"version": 1, "scopes": [{}]})) == 3, "tool, rule_id, reason -- none a crash"
    with patch.object(config, "AIDW_SCAN_POLICY_MAX_SCOPES", 1):
        assert "at most 1 scopes" in policy_problems(ok)[0], "the cap is read live"
    assert policy_problems({"version": 1, "scopes": [{**base, "tool": "nosem"}]}) == [], "ratifyr-only tools validate"
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "scan-policy.json"
        path.write_text(json.dumps(ok), encoding="utf-8")
        assert load_policy(path) == norm["scopes"]
        path.write_text(json.dumps({"version": 1, "scopes": [{**base, "tool": "gitleaks"}]}), encoding="utf-8")
        try:
            load_policy(path)
            raise AssertionError("an invalid policy was loaded")
        except SystemExit as exc:
            assert "never hides secrets" in str(exc)
    print("policy self-check: ok")


if __name__ == "__main__":
    _demo()
