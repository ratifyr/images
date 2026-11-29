"""codescan CLI.
  codescan scan <path> [--format json|sarif|md] [--out FILE] [--tools a,b] [--policy scan-policy.json]
                       [--severity-floor medium] [--health-floor N] [--exceptions osv-scanner.toml ...]
                       [--semgrep-rule-timeout 30]
                       [--badge FILE] [--badges DIR] [--sarif FILE] [--md FILE]
  codescan tools | version | selftest | smoke [dir] [--record]
  codescan badge <result.json> [--out FILE] [--dir DIR]
Exit: 0 no gating finding (and the Code Health score at or above --health-floor when given), 1 gating
findings or a score below the floor, 2 a tool failed or was missing (the result is incomplete).
--badges DIR writes shields.io endpoint JSON for codescan, Code Health and each measured leg
(codescan.json, health.json, security.json, maintainability.json, complexity.json, duplication.json).
--exceptions FILE (repeatable, osv-scanner.toml format): vulnerability findings an unexpired [[IgnoredVulns]]
entry names leave the gate and the score and are listed under `exceptions` with their reasons.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

MANIFEST = Path("/opt/ratifyr/codescan/manifest.json")


def _badge(result: dict) -> dict:
    s = result["summary"]
    if s["degraded"]:
        message, color = f"incomplete ({', '.join(s['degraded'])})", "lightgrey"
    elif s["gating"]:
        message, color = f"{s['gating']} gating · self-reported", "red"
    else:
        message, color = "passed · self-reported", "brightgreen"
    return {"schemaVersion": 1, "label": "codescan", "message": message, "color": color}


def _score_color(score: float) -> str:
    for floor, color in ((90, "brightgreen"), (80, "green"), (70, "yellowgreen"), (60, "yellow"), (40, "orange")):
        if score >= floor:
            return color
    return "red"


def _health_badges(result: dict) -> dict[str, dict]:
    """health.json and one badge per leg; an unmeasured score is a grey 'unmeasured'."""
    health = result.get("health") or {}
    out = {}
    for name, label, value in [("health", "code health", health.get("score"))] + [
            (leg, leg, (health.get("subscores") or {}).get(leg))
            for leg in ("security", "maintainability", "complexity", "duplication")]:
        if value is None:
            message, color = "unmeasured · self-reported", "lightgrey"
        else:
            message, color = f"{round(value)}/100 · self-reported", _score_color(value)
        out[name] = {"schemaVersion": 1, "label": label, "message": message, "color": color}
    return out


def _write_badges(result: dict, directory: str) -> None:
    d = Path(directory)
    d.mkdir(parents=True, exist_ok=True)
    for name, badge in {"codescan": _badge(result), **_health_badges(result)}.items():
        (d / f"{name}.json").write_text(json.dumps(badge) + "\n", encoding="utf-8")


def _health_floor_failed(result: dict, floor: int | None) -> bool:
    score = (result.get("health") or {}).get("score")
    return floor is not None and (score is None or score < floor)


def _markdown(result: dict) -> str:
    s = result["summary"]
    lines = [f"# codescan: {result['target']}", "",
             f"{s['findings']} findings, {s['gating']} gating at the `{result['severity_floor']}` floor"
             + (f"; incomplete: {', '.join(s['degraded'])}" if s["degraded"] else "") + ".", "",
             "| Tool | Status | Version | Findings |", "|---|---|---|---|"]
    lines += [f"| {r['name']} | {r['status']} | {r['version'] or ''} | {r['findings']} |" for r in result["tools"]]
    health = result.get("health") or {}
    if health:
        score = health.get("score")
        lines += ["", f"## Code Health: {score if score is not None else 'unmeasured'}", "",
                  "| Leg | Score | Weight used | Basis |", "|---|---|---|---|"]
        lines += [f"| {leg} | {sub} | {health.get('weights_used', {}).get(leg, '')} | {health.get('basis', {}).get(leg, '')} |"
                  for leg, sub in (health.get("subscores") or {}).items() if sub is not None]
    if result["scoped"]:
        lines += ["", "## Scan policy", "", "| Tool | Rule | Removed | Reason |", "|---|---|---|---|"]
        lines += [f"| {r['tool']} | `{r['rule_id']}` | {r['count']} | {r['reason']} |" for r in result["scoped"]]
    exc = result.get("exceptions") or {}
    if exc.get("excepted"):
        lines += ["", f"## Documented exceptions (left out of the gate and the score): {len(exc['excepted'])}", "",
                  "| Advisory | Finding | Package | Severity | Until | Reason |", "|---|---|---|---|---|---|"]
        lines += [f"| {e['id']} | {e['tool']} `{e['rule_id']}` | {e['package']} | {e['severity']} | {e['until']} | {e['reason']} |"
                  for e in exc["excepted"]]
    if exc.get("expired"):
        lines += ["", "Expired exceptions (counted again): " + ", ".join(exc["expired"]) + "."]
    lines += ["", "## Gating findings", ""]
    lines += [f"- [{f['severity']}] {f['tool']} `{f['rule_id']}` {f['file']}:{f['line'] or ''} {f['title']}"
              for f in result["gating_findings"]] or ["none"]
    return "\n".join(lines) + "\n"


def sarif(result: dict) -> dict:
    """SARIF 2.1.0 for a scan result, through the copied agent writer."""
    from .sarif import findings_to_sarif
    doc = findings_to_sarif([{"rule_id": f["rule_id"], "severity": f["severity"], "title": f["title"], "path": f["file"],
                              "line": f["line"], "finding_key": f["finding_key"], "tool": f["tool"],
                              "category": f["category"]} for f in result["findings"]])
    for run in doc["runs"]:  # the copied writer names the agent; this image reports as itself
        run["tool"]["driver"].update(name="codescan", informationUri="https://github.com/ratifyr/images")
    return doc


def _write(text: str, out: str | None) -> None:
    if out:
        Path(out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="codescan")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan")
    sc.add_argument("path")
    sc.add_argument("--format", choices=("json", "sarif", "md"), default="json")
    sc.add_argument("--out")
    sc.add_argument("--tools")
    sc.add_argument("--policy")
    sc.add_argument("--severity-floor")
    sc.add_argument("--semgrep-rule-timeout", type=int,
                    help="semgrep's per-rule limit in seconds (default 30, or AIDW_SEMGREP_RULE_TIMEOUT_SECONDS)")
    sc.add_argument("--health-floor", type=int, help="exit 1 when the Code Health score is below this (or unmeasured)")
    sc.add_argument("--exceptions", action="append", default=[], help="osv-scanner.toml with documented exceptions (repeatable)")
    sc.add_argument("--badge", help="also write the shields.io endpoint JSON here")
    sc.add_argument("--badges", help="also write every badge (codescan, Code Health, its legs) into this directory")
    sc.add_argument("--sarif", help="also write SARIF here")
    sc.add_argument("--md", help="also write the Markdown summary here")
    bd = sub.add_parser("badge")
    bd.add_argument("result")
    bd.add_argument("--out")
    bd.add_argument("--dir", help="write every badge into this directory instead")
    for name in ("tools", "version", "selftest"):
        sub.add_parser(name)
    sm = sub.add_parser("smoke")
    sm.add_argument("dir", nargs="?", default="/opt/ratifyr/codescan/smoke")
    sm.add_argument("--record", action="store_true", help="print expectations from this real run instead of checking")
    args = ap.parse_args(argv)

    if args.cmd == "version":
        sys.stdout.write(MANIFEST.read_text(encoding="utf-8"))
        return 0
    if args.cmd == "tools":
        for name, version in json.loads(MANIFEST.read_text(encoding="utf-8"))["tools"].items():
            print(name, version)
        return 0
    if args.cmd == "selftest":
        os.execv("/bin/sh", ["sh", "/opt/ratifyr/codescan/bin/selftest.sh"])
    if args.cmd == "smoke":
        from .smoke import main as smoke
        return smoke(args.dir, record=args.record)
    if args.cmd == "badge":
        result = json.loads(Path(args.result).read_text(encoding="utf-8"))
        if args.dir:
            _write_badges(result, args.dir)
        else:
            _write(json.dumps(_badge(result)) + "\n", args.out)
        return 0

    # The tool table builds its commands at import, so the override goes in before it is imported.
    if args.semgrep_rule_timeout is not None:
        os.environ["AIDW_SEMGREP_RULE_TIMEOUT_SECONDS"] = str(args.semgrep_rule_timeout)
    from .scan import scan
    from .tools import TOOLS_BY_NAME

    tools = [t.strip() for t in args.tools.split(",")] if args.tools else None
    unknown = [t for t in tools or [] if t not in TOOLS_BY_NAME]
    if unknown:
        ap.error(f"unknown tool(s): {unknown}; known: {sorted(TOOLS_BY_NAME)}")
    policy = []
    if args.policy:
        from .policy import load_policy
        policy = load_policy(Path(args.policy))
    from .exceptions import load_all
    result = scan(Path(args.path), tools=tools, policy=policy, severity_floor=args.severity_floor,
                  exceptions=load_all(Path(p) for p in args.exceptions))
    render = {
        "json": lambda: json.dumps(result, indent=1, default=str) + "\n",
        "sarif": lambda: json.dumps(sarif(result), indent=1) + "\n",
        "md": lambda: _markdown(result),
    }
    _write(render[args.format](), args.out)
    for fmt, path in (("sarif", args.sarif), ("md", args.md)):
        if path:
            Path(path).write_text(render[fmt](), encoding="utf-8")
    if args.badge:
        Path(args.badge).write_text(json.dumps(_badge(result)) + "\n", encoding="utf-8")
    if args.badges:
        _write_badges(result, args.badges)
    if result["summary"]["degraded"]:
        return 2
    return 1 if result["summary"]["gating"] or _health_floor_failed(result, args.health_floor) else 0


if __name__ == "__main__":
    sys.exit(main())
