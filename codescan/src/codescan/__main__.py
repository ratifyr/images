"""codescan CLI.
  codescan scan <path> [--format json|sarif|md] [--out FILE] [--tools a,b] [--policy scan-policy.json]
                       [--severity-floor medium] [--semgrep-rule-timeout 30] [--badge FILE] [--sarif FILE] [--md FILE]
  codescan tools | version | selftest | smoke [dir] [--record]
  codescan badge <result.json> [--out FILE]
Exit: 0 no gating finding, 1 gating findings, 2 a tool failed or was missing (the result is incomplete).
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


def _markdown(result: dict) -> str:
    s = result["summary"]
    lines = [f"# codescan: {result['target']}", "",
             f"{s['findings']} findings, {s['gating']} gating at the `{result['severity_floor']}` floor"
             + (f"; incomplete: {', '.join(s['degraded'])}" if s["degraded"] else "") + ".", "",
             "| Tool | Status | Version | Findings |", "|---|---|---|---|"]
    lines += [f"| {r['name']} | {r['status']} | {r['version'] or ''} | {r['findings']} |" for r in result["tools"]]
    if result["scoped"]:
        lines += ["", "## Scan policy", "", "| Tool | Rule | Removed | Reason |", "|---|---|---|---|"]
        lines += [f"| {r['tool']} | `{r['rule_id']}` | {r['count']} | {r['reason']} |" for r in result["scoped"]]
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
    sc.add_argument("--badge", help="also write the shields.io endpoint JSON here")
    sc.add_argument("--sarif", help="also write SARIF here")
    sc.add_argument("--md", help="also write the Markdown summary here")
    bd = sub.add_parser("badge")
    bd.add_argument("result")
    bd.add_argument("--out")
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
        _write(json.dumps(_badge(json.loads(Path(args.result).read_text(encoding="utf-8")))) + "\n", args.out)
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
    result = scan(Path(args.path), tools=tools, policy=policy, severity_floor=args.severity_floor)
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
    if result["summary"]["degraded"]:
        return 2
    return 1 if result["summary"]["gating"] else 0


if __name__ == "__main__":
    sys.exit(main())
