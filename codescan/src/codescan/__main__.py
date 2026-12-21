"""codescan CLI.
  codescan scan [path] [--format json|sarif|md|html] [--out FILE] [--tools a,b] [--policy scan-policy.json]
                       [--severity-floor medium] [--health-floor N] [--exceptions osv-scanner.toml ...]
                       [--semgrep-rule-timeout 30]
                       [--badge FILE] [--badges DIR] [--sarif FILE] [--md FILE]
  codescan mcp           the MCP server over stdio (the folder to scan is mounted at /src)
  codescan tools | version | selftest | smoke [dir] [--record]
  codescan badge <result.json> [--out FILE] [--dir DIR]
Exit: 0 no gating finding (and the Code Health score at or above --health-floor when given), 1 gating
findings or a score below the floor, 2 a tool failed or was missing (the result is incomplete).
--badges DIR writes shields.io endpoint JSON for codescan, Code Health and each measured leg
(codescan.json, health.json, security.json, maintainability.json, complexity.json, duplication.json).
--format html: the Code Health report page (pure ASCII, so a shell redirect writes it intact).
--exceptions FILE (repeatable, osv-scanner.toml format): vulnerability findings an unexpired [[IgnoredVulns]]
entry names leave the gate and the score and are listed under `exceptions` with their reasons.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .report_text import round_half_up

MANIFEST = Path("/opt/ratifyr/codescan/manifest.json")


def _badge(result: dict) -> dict:
    """The codescan badge: passed, N gating, or incomplete (self-reported)."""
    s = result["summary"]
    if s["degraded"]:
        message, color = f"incomplete ({', '.join(s['degraded'])})", "lightgrey"
    elif s["gating"]:
        message, color = f"{s['gating']} gating · self-reported", "red"
    else:
        message, color = "passed · self-reported", "brightgreen"
    return {"schemaVersion": 1, "label": "codescan", "message": message, "color": color}


def _score_color(score: float) -> str:
    """shields.io colour for a 0-100 score."""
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
        else:  # rounded half-up, as the report's rows are
            message, color = f"{round_half_up(value)}/100 · self-reported", _score_color(round_half_up(value))
        out[name] = {"schemaVersion": 1, "label": label, "message": message, "color": color}
    return out


def _write_badges(result: dict, directory: str) -> None:
    """Write codescan.json, health.json and one JSON per leg into `directory`."""
    d = Path(directory)
    d.mkdir(parents=True, exist_ok=True)
    for name, badge in {"codescan": _badge(result), **_health_badges(result)}.items():
        (d / f"{name}.json").write_text(json.dumps(badge) + "\n", encoding="utf-8")


def _health_floor_failed(result: dict, floor: int | None) -> bool:
    """True when a floor is set and the score is below it or unmeasured."""
    score = (result.get("health") or {}).get("score")
    return floor is not None and (score is None or score < floor)


def _md_header(result: dict) -> list[str]:
    """Title, the one-line summary and the tool table."""
    s = result["summary"]
    lines = [f"# codescan: {result['target']}", "",
             f"{s['findings']} findings, {s['gating']} gating at the `{result['severity_floor']}` floor"
             + (f"; incomplete: {', '.join(s['degraded'])}" if s["degraded"] else "") + ".", "",
             "| Tool | Status | Version | Findings |", "|---|---|---|---|"]
    return lines + [f"| {r['name']} | {r['status']} | {r['version'] or ''} | {r['findings']} |" for r in result["tools"]]


def _md_health(health: dict) -> list[str]:
    """The Code Health score with one row per measured leg."""
    if not health:
        return []
    score = health.get("score")
    lines = ["", f"## Code Health: {score if score is not None else 'unmeasured'}", "",
             "| Leg | Score | Weight used | Basis |", "|---|---|---|---|"]
    return lines + [f"| {leg} | {sub} | {health.get('weights_used', {}).get(leg, '')} | {health.get('basis', {}).get(leg, '')} |"
                    for leg, sub in (health.get("subscores") or {}).items() if sub is not None]


def _md_policy(scoped: list) -> list[str]:
    """Every scan-policy scope with the count it removed."""
    if not scoped:
        return []
    return (["", "## Scan policy", "", "| Tool | Rule | Removed | Reason |", "|---|---|---|---|"]
            + [f"| {r['tool']} | `{r['rule_id']}` | {r['count']} | {r['reason']} |" for r in scoped])


def _md_exceptions(exc: dict) -> list[str]:
    """Every excepted advisory with its reason, and the expired entries that count again."""
    lines: list[str] = []
    if exc.get("excepted"):
        lines += ["", f"## Documented exceptions (left out of the gate and the score): {len(exc['excepted'])}", "",
                  "| Advisory | Finding | Package | Severity | Until | Reason |", "|---|---|---|---|---|---|"]
        lines += [f"| {e['id']} | {e['tool']} `{e['rule_id']}` | {e['package']} | {e['severity']} | {e['until']} | {e['reason']} |"
                  for e in exc["excepted"]]
    if exc.get("expired"):
        lines += ["", "Expired exceptions (counted again): " + ", ".join(exc["expired"]) + "."]
    return lines


def _markdown(result: dict) -> str:
    """The Markdown summary: tools, Code Health, scan policy, documented exceptions, gating findings."""
    lines = (_md_header(result) + _md_health(result.get("health") or {}) + _md_policy(result["scoped"])
             + _md_exceptions(result.get("exceptions") or {}) + ["", "## Gating findings", ""])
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
    """Write to `out`, or to stdout without one."""
    if out:
        Path(out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _parser() -> argparse.ArgumentParser:
    """The command line: scan, badge, smoke and the three info commands."""
    ap = argparse.ArgumentParser(prog="codescan")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan")
    sc.add_argument("path", nargs="?", default="/src", help="the folder to scan (default /src, the mount)")
    sc.add_argument("--format", choices=("json", "sarif", "md", "html"), default="json")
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
    sub.add_parser("mcp").add_argument("--root", default="/src", help="the shared project folder (default /src)")
    sm = sub.add_parser("smoke")
    sm.add_argument("dir", nargs="?", default="/opt/ratifyr/codescan/smoke")
    sm.add_argument("--record", action="store_true", help="print expectations from this real run instead of checking")
    return ap


def _cmd_info(args: argparse.Namespace) -> int:
    """version / tools / selftest: what this image holds."""
    if args.cmd == "selftest":
        os.execv("/bin/sh", ["sh", "/opt/ratifyr/codescan/bin/selftest.sh"])
    manifest = MANIFEST.read_text(encoding="utf-8")
    if args.cmd == "version":
        sys.stdout.write(manifest)
    else:
        for name, version in json.loads(manifest)["tools"].items():
            print(name, version)
    return 0


def _cmd_badge(args: argparse.Namespace) -> int:
    """badge: the codescan badge from a saved result, or every badge into --dir."""
    result = json.loads(Path(args.result).read_text(encoding="utf-8"))
    if args.dir:
        _write_badges(result, args.dir)
    else:
        _write(json.dumps(_badge(result)) + "\n", args.out)
    return 0


def _scan_inputs(args: argparse.Namespace, ap: argparse.ArgumentParser) -> tuple[list[str] | None, list, tuple]:
    """(tools, policy, exceptions) from the scan arguments; an unknown tool is a usage error."""
    from .exceptions import load_all
    from .tools import TOOLS_BY_NAME

    tools = [t.strip() for t in args.tools.split(",")] if args.tools else None
    unknown = [t for t in tools or [] if t not in TOOLS_BY_NAME]
    if unknown:
        ap.error(f"unknown tool(s): {unknown}; known: {sorted(TOOLS_BY_NAME)}")
    policy = []
    if args.policy:
        from .policy import load_policy
        policy = load_policy(Path(args.policy))
    return tools, policy, load_all(Path(p) for p in args.exceptions)


def _html(result: dict, path: str) -> str:
    """The Code Health report page for this scan, headed with the project folder's name."""
    from .report import project_name, report_html

    return report_html(result, project=project_name(Path(path).resolve()))


def _emit(result: dict, args: argparse.Namespace) -> None:
    """The result in --format to --out, plus every side output asked for (SARIF, Markdown, badges)."""
    render = {
        "json": lambda: json.dumps(result, indent=1, default=str) + "\n",
        "sarif": lambda: json.dumps(sarif(result), indent=1) + "\n",
        "md": lambda: _markdown(result),
        "html": lambda: _html(result, args.path),
    }
    _write(render[args.format](), args.out)
    for fmt, path in (("sarif", args.sarif), ("md", args.md)):
        if path:
            Path(path).write_text(render[fmt](), encoding="utf-8")
    if args.badge:
        Path(args.badge).write_text(json.dumps(_badge(result)) + "\n", encoding="utf-8")
    if args.badges:
        _write_badges(result, args.badges)


def _cmd_scan(args: argparse.Namespace, ap: argparse.ArgumentParser) -> int:
    """scan: run the tools, write the outputs, exit 0 / 1 (gating or below the floor) / 2 (incomplete)."""
    # The tool table builds its commands at import, so the override goes in before it is imported.
    if args.semgrep_rule_timeout is not None:
        os.environ["AIDW_SEMGREP_RULE_TIMEOUT_SECONDS"] = str(args.semgrep_rule_timeout)
    from .scan import NoFilesError, scan

    tools, policy, exceptions = _scan_inputs(args, ap)
    try:
        result = scan(Path(args.path), tools=tools, policy=policy, severity_floor=args.severity_floor, exceptions=exceptions)
    except NoFilesError as exc:
        print(f"codescan: {exc}", file=sys.stderr)
        return 2
    _emit(result, args)
    if result["summary"]["degraded"]:
        return 2
    return 1 if result["summary"]["gating"] or _health_floor_failed(result, args.health_floor) else 0


def main(argv: list[str] | None = None) -> int:
    """codescan's entry point (see the module docstring)."""
    ap = _parser()
    args = ap.parse_args(argv)
    if args.cmd in ("version", "tools", "selftest"):
        return _cmd_info(args)
    if args.cmd == "smoke":
        from .smoke import main as smoke
        return smoke(args.dir, record=args.record)
    if args.cmd == "badge":
        return _cmd_badge(args)
    if args.cmd == "mcp":
        from .mcp_server import main as serve
        return serve(Path(args.root))
    return _cmd_scan(args, ap)


if __name__ == "__main__":
    sys.exit(main())
