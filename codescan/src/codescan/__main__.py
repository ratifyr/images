"""codescan CLI.
  codescan scan [path] [--format json|sarif|md|html] [--out FILE] [--profile default|ratifyr] [--tools a,b]
                       [--policy scan-policy.json] [--severity-floor medium] [--health-floor N]
                       [--exceptions osv-scanner.toml ...] [--semgrep-rule-timeout 30] [--progress]
                       [--badge FILE] [--badges DIR] [--sarif FILE] [--md FILE] [--sbom FILE]
                       [--gitleaks-stopword X ...] [--gitleaks-allow-path REGEX ...] [--platform-tree DIR]
                       [--resolved-tree]
  codescan mcp          the MCP server over stdio (the folder to scan is mounted at /src)
  codescan tools [--profile P] | version | selftest | smoke [dir] [--record]
  codescan badge <result.json> [--out FILE] [--dir DIR]
Exit: 0 no gating finding (and the Code Health score at or above --health-floor when given), 1 gating
findings or a score below the floor, 2 a tool failed or was missing (the result is incomplete), or a usage
error (a --tools name outside the profile, --platform-tree outside --profile ratifyr).
--profile ratifyr adds the checks ratifyr runs on the apps it builds (tools.RATIFYR_TOOLS); --tools picks
from the profile's tools. `tools --profile P` lists them (without --profile: every binary and its version).
--progress: one JSON line per finished tool on stderr, {"event": "tool", "tool", "status", "findings",
"duration_ms"} (status: ok, failed, not_applicable or missing), then {"event": "done", "gating", "health"}.
--badges DIR writes shields.io endpoint JSON for codescan, Code Health and each measured leg
(codescan.json, health.json, security.json, maintainability.json, complexity.json, duplication.json).
--format html: the Code Health report page (pure ASCII, so a shell redirect writes it intact).
--exceptions FILE (repeatable, osv-scanner.toml format): vulnerability findings an unexpired [[IgnoredVulns]]
entry names leave the gate and the score and are listed under `exceptions` with their reasons.
Box mode (ratifyr runs the CLI in its scan box and keeps its own baseline, gate and policy): the JSON also
holds `raw_findings` (every finding after dedupe and --exceptions, before the Code Health filter and
--policy; the `findings` entries' fields), `direct_dependencies` (sorted package names, or null) and
`complexity_by_path` (lizard's highest CCN per file, or null);
--sbom writes syft's SBOM, --gitleaks-stopword/--gitleaks-allow-path extend gitleaks' allowlist (no quote
or line break), --platform-tree DIR has semgrep-platform scan DIR (--profile ratifyr only),
--resolved-tree takes the folder as the exact file set (every file, a .gitignored one included; no git), and
AIDW_TRIVY_DB_DIR moves trivy's database as AIDW_OSV_DB_DIR moves osv-scanner's (settings.RATIFYR_TUNED).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from ratifyr_report.badges import score_badge, status_badge, write_badges
from ratifyr_report.cli import progress_line, write_out, write_outputs

from .report import MANIFEST

if TYPE_CHECKING:  # scan imports the tool table; the CLI imports it only for a scan
    from .scan import BoxMode


def _badge(result: dict) -> dict:
    """The codescan badge: passed, N gating, or incomplete (self-reported)."""
    s = result["summary"]
    return status_badge("codescan", s["gating"], s["degraded"])


def _health_badges(result: dict) -> dict[str, dict]:
    """health.json and one badge per leg; an unmeasured score is a grey 'unmeasured'."""
    health = result.get("health") or {}
    legs = ("security", "maintainability", "complexity", "duplication")
    return {"health": score_badge("code health", health.get("score")),
            **{leg: score_badge(leg, (health.get("subscores") or {}).get(leg)) for leg in legs}}


def _write_badges(result: dict, directory: str) -> None:
    """Write codescan.json, health.json and one JSON per leg into `directory`."""
    write_badges(directory, {"codescan": _badge(result), **_health_badges(result)})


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
    from ratifyr_report.sarif import findings_to_sarif
    doc = findings_to_sarif([{"rule_id": f["rule_id"], "severity": f["severity"], "title": f["title"], "path": f["file"],
                              "line": f["line"], "finding_key": f["finding_key"], "tool": f["tool"],
                              "category": f["category"]} for f in result["findings"]])
    for run in doc["runs"]:  # the copied writer names the agent; this image reports as itself
        run["tool"]["driver"].update(name="codescan", informationUri="https://github.com/ratifyr/images")
    return doc


def _parser() -> argparse.ArgumentParser:
    """The command line: scan, badge, smoke and the three info commands."""
    ap = argparse.ArgumentParser(prog="codescan")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan")
    sc.add_argument("path", nargs="?", default="/src", help="the folder to scan (default /src, the mount)")
    sc.add_argument("--format", choices=("json", "sarif", "md", "html"), default="json")
    sc.add_argument("--out")
    sc.add_argument("--profile", choices=("default", "ratifyr"), default="default",
                    help="default, or ratifyr: plus the checks ratifyr runs on the apps it builds")
    sc.add_argument("--tools", help="comma-separated tool names from the profile (default: all of them)")
    sc.add_argument("--progress", action="store_true", help="one JSON line per finished tool on stderr")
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
    sc.add_argument("--sbom", help="also write syft's SBOM (CycloneDX JSON) here, when syft ran clean")
    sc.add_argument("--gitleaks-stopword", action="append", default=[],
                    help="a literal text gitleaks never reports a secret containing (repeatable)")
    sc.add_argument("--gitleaks-allow-path", action="append", default=[],
                    help="a path regex gitleaks skips (repeatable)")
    sc.add_argument("--platform-tree", help="--profile ratifyr: semgrep-platform scans this folder instead of the "
                                            "scanned one (ratifyr's unfiltered copy of the commit)")
    sc.add_argument("--resolved-tree", action="store_true",
                    help="the folder already is the exact file set (a commit's files, or git ls-files output, no "
                         ".git): scan every file, one committed past a .gitignore too, without asking git")
    bd = sub.add_parser("badge")
    bd.add_argument("result")
    bd.add_argument("--out")
    bd.add_argument("--dir", help="write every badge into this directory instead")
    for name in ("version", "selftest"):
        sub.add_parser(name)
    sub.add_parser("tools").add_argument("--profile", choices=("default", "ratifyr"),
                                         help="list this profile's scan tools instead of the binaries")
    sub.add_parser("mcp").add_argument("--root", default="/src", help="the shared project folder (default /src)")
    sm = sub.add_parser("smoke")
    sm.add_argument("dir", nargs="?", default="/opt/ratifyr/codescan/smoke")
    sm.add_argument("--record", action="store_true", help="print expectations from this real run instead of checking")
    return ap


def _cmd_info(args: argparse.Namespace) -> int:
    """version / tools / selftest: what this image holds."""
    if args.cmd == "selftest":
        os.execv("/bin/sh", ["sh", "/opt/ratifyr/codescan/bin/selftest.sh"])
    if args.cmd == "tools" and args.profile:
        from .tools import PROFILES
        for tool in PROFILES[args.profile]:
            print(tool.name, tool.license)
        return 0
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
        write_out(json.dumps(_badge(result)) + "\n", args.out)
    return 0


def _check_box_mode(args: argparse.Namespace, ap: argparse.ArgumentParser) -> None:
    """Usage errors: --platform-tree with a profile that has no semgrep-platform or naming no folder, and a
    gitleaks allowlist entry holding a quote or a line break (each becomes a TOML literal string in gitleaks'
    config, which either would end early)."""
    from .tools import PROFILES

    if args.platform_tree and not any(t.name == "semgrep-platform" for t in PROFILES[args.profile]):
        ap.error(f"--platform-tree needs a profile with semgrep-platform (--profile ratifyr), not {args.profile}")
    if args.platform_tree and not Path(args.platform_tree).is_dir():
        ap.error(f"--platform-tree {args.platform_tree} is not a folder")
    if bad := [x for x in args.gitleaks_stopword + args.gitleaks_allow_path if "'" in x or "\n" in x or "\r" in x]:
        ap.error(f"a gitleaks allowlist entry may not hold a single quote or a line break: {bad[0]!r}")


def _box_mode(args: argparse.Namespace) -> BoxMode:
    """The scan's BoxMode from the box-mode flags."""
    from .scan import BoxMode

    return BoxMode(gitleaks_stopwords=args.gitleaks_stopword, gitleaks_allow_paths=args.gitleaks_allow_path,
                   platform_tree=Path(args.platform_tree).resolve() if args.platform_tree else None,
                   sbom=Path(args.sbom) if args.sbom else None, resolved_tree=args.resolved_tree)


def _scan_inputs(args: argparse.Namespace, ap: argparse.ArgumentParser) -> tuple[list[str] | None, list, tuple]:
    """(tools, policy, exceptions) from the scan arguments; a tool outside the profile is a usage error, as are
    the box-mode flags _check_box_mode refuses."""
    from .exceptions import load_all
    from .tools import profile_tools

    tools = [t.strip() for t in args.tools.split(",")] if args.tools else None
    try:
        profile_tools(args.profile, tools)
    except ValueError as exc:
        ap.error(str(exc))
    _check_box_mode(args, ap)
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
    write_outputs(render, args.format, args.out, {"sarif": args.sarif, "md": args.md})
    if args.badge:
        Path(args.badge).write_text(json.dumps(_badge(result)) + "\n", encoding="utf-8")
    if args.badges:
        _write_badges(result, args.badges)


def _progress(run: dict, _done: int, _total: int, _findings: list) -> None:
    """scan()'s per-tool callback under --progress: the finished tool's name, status, findings and time."""
    progress_line({"event": "tool", "tool": run["name"], "status": run["status"], "findings": run["findings"],
                    "duration_ms": run["duration_ms"]})


def _cmd_scan(args: argparse.Namespace, ap: argparse.ArgumentParser) -> int:
    """scan: run the tools, write the outputs, exit 0 / 1 (gating or below the floor) / 2 (incomplete)."""
    # The tool table builds its commands at import, so the override goes in before it is imported.
    if args.semgrep_rule_timeout is not None:
        os.environ["AIDW_SEMGREP_RULE_TIMEOUT_SECONDS"] = str(args.semgrep_rule_timeout)
    from .scan import NoFilesError, scan

    tools, policy, exceptions = _scan_inputs(args, ap)
    try:
        result = scan(Path(args.path), tools=tools, policy=policy, severity_floor=args.severity_floor, exceptions=exceptions,
                      profile=args.profile, on_tool_done=_progress if args.progress else None, box=_box_mode(args))
    except NoFilesError as exc:
        print(f"codescan: {exc}", file=sys.stderr)
        return 2
    if args.progress:
        progress_line({"event": "done", "gating": result["summary"]["gating"], "health": result["health"]["score"]})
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
