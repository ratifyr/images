"""appscan's command line.

    appscan scan (--target URL … | --targets FILE | --input FILE|-) [--checks …] [--active] [--allow-remote]
                 [--header 'Name: value'] [--storage-state F] [--routes F]
                 [--format json|sarif|md|html] [--out F] [--sarif F] [--md F] [--badges DIR] [--score-floor N]
                 [--progress]
    appscan launch APPFILE [--profile dev|prod] [--port-base N] [--out DIR]
    appscan schema input|app   appscan check-app APPFILE   appscan badge RESULT --dir DIR
    appscan tools | version | selftest | smoke   appscan mcp [--allow-host H]…

scan exits 0 clean, 1 on a gating finding (or a score under --score-floor), 2 when a check failed or timed out or
the input was refused. `python -m appscan` runs it; `_demo()` below is its self-check (scan's checks stubbed).
"""

from __future__ import annotations

import argparse
import json
import sys
import traceback
from pathlib import Path
from typing import Any

from ratifyr_report.cli import progress_line, write_outputs

from . import launch, report, scan
from .app import AppError
from .app import read as read_app
from .input import CHECKS, InputError, schema

IMAGE_ONLY = ("selftest", "smoke")


def _json(path: str) -> Any:
    """The JSON in file `path` ("-": stdin). Raises InputError naming the file when it is not JSON."""
    try:
        return json.loads(sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise InputError(f"{path}: not JSON ({exc.msg}, line {exc.lineno})") from exc


def _parser() -> argparse.ArgumentParser:
    """The command line (see the module docstring)."""
    ap = argparse.ArgumentParser(prog="appscan")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan", help="scan a running app")
    where = sc.add_mutually_exclusive_group(required=True)
    where.add_argument("--target", action="append", help="a URL to scan (repeatable; the first is the UI, the rest APIs)")
    where.add_argument("--targets", help="a targets file, such as the targets.json `appscan launch` writes")
    where.add_argument("--input", help="the whole input document (schema: `appscan schema input`); - for stdin")
    sc.add_argument("--checks", help=f"comma-separated, from {', '.join(CHECKS)} (default: all)")
    sc.add_argument("--active", action="store_true", help="attack a remote target too (needs --allow-remote)")
    sc.add_argument("--allow-remote", action="store_true", help="allow ZAP at a target that is not this machine (passive)")
    sc.add_argument("--header", action="append", default=[],
                    help="'Authorization: Bearer …' or 'Cookie: …': the signed-in credential (repeatable)")
    sc.add_argument("--storage-state", help="a Playwright storage state file: the browser's signed-in session")
    sc.add_argument("--routes", help="routes as a JSON list, or an object with routes, anonymous and exclude (appscan.json)")
    sc.add_argument("--format", choices=("json", "sarif", "md", "html"), default="json")
    sc.add_argument("--out")
    sc.add_argument("--sarif", help="also write SARIF here")
    sc.add_argument("--md", help="also write the Markdown summary here")
    sc.add_argument("--badges", help="also write every badge (JSON and SVG) into this directory")
    sc.add_argument("--score-floor", type=int, help="exit 1 when the App Scan score is below this (or unmeasured)")
    sc.add_argument("--progress", action="store_true", help="one JSON line per finished check on stderr")
    la = sub.add_parser("launch", help="print the POSIX script that builds and starts the app from its start file")
    la.add_argument("appfile")
    la.add_argument("--profile", choices=("dev", "prod"), default="prod")
    la.add_argument("--port-base", type=int, default=launch.DEFAULT_PORT_BASE)
    la.add_argument("--out", default=".appscan/out", help="the build output folder (default .appscan/out)")
    sub.add_parser("schema", help="print a published schema").add_argument("name", choices=("input", "app"))
    sub.add_parser("check-app", help="check a start file").add_argument("appfile")
    bd = sub.add_parser("badge", help="write every badge from a saved result")
    bd.add_argument("result")
    bd.add_argument("--dir", required=True)
    for name in ("tools", "version", "selftest"):
        sub.add_parser(name)
    sm = sub.add_parser("smoke", help="scan the vulnerable and clean smoke apps and check the recorded expectations")
    sm.add_argument("dir", nargs="?", default="/opt/ratifyr/appscan/smoke")
    sm.add_argument("--record", action="store_true", help="print expectations from this real run instead of checking")
    sub.add_parser("mcp", help="the MCP server over stdio").add_argument(
        "--allow-host", action="append", default=[],
        help="a host the tools may scan besides localhost, 127.0.0.1, ::1 and host.docker.internal (repeatable)")
    return ap


# ---- scan ----

def _targets(args: argparse.Namespace) -> list[Any]:
    """The targets from --target (the first is the UI, the rest APIs) or --targets (a list, or an object with one)."""
    if args.target:
        return [{"url": url, "tier": "api" if i else "ui"} for i, url in enumerate(args.target)]
    found = _json(args.targets)
    return list(found.get("targets") or []) if isinstance(found, dict) else found


def _header(text: str) -> tuple[str, str]:
    """A --header as (credential kind, value). Raises InputError for any other header; the value is never named."""
    name, _, value = text.partition(":")
    name, value = name.strip().lower(), value.strip()
    if name == "authorization" and value[:7].lower() == "bearer ":
        return "bearer", value[7:].strip()
    if name == "cookie" and value:
        return "cookie", value
    raise InputError(f"--header {name or '?'}: appscan signs in with 'Authorization: Bearer …' or 'Cookie: …' only")


def _credentials(args: argparse.Namespace, targets: list[Any]) -> list[dict[str, Any]]:
    """The credentials --header and --storage-state give: the headers for every tier scanned, the storage state
    for the UI."""
    given = dict(_header(h) for h in args.header)
    state = _json(args.storage_state) if args.storage_state else None
    tiers = sorted({t.get("tier", "ui") for t in targets if isinstance(t, dict)})
    found = []
    for tier in tiers:
        credential = {"tier": tier, **given, **({"storage_state": state} if state is not None and tier == "ui" else {})}
        if len(credential) > 1:
            found.append(credential)
    return found


def _route_key(route: Any) -> Any:
    """What makes two routes the same route: path and method."""
    return (route.get("path"), str(route.get("method") or "GET").upper()) if isinstance(route, dict) else route


def _add_routes(doc: dict[str, Any], extra: Any) -> None:
    """--routes on top of the document: its anonymous and exclude paths added to the document's, its routes
    after the document's; each once, the document's own entry (with its credential and touched) kept."""
    extra = {"routes": extra} if isinstance(extra, list) else extra
    if not isinstance(extra, dict):
        raise InputError("--routes: must be a JSON list of routes, or an object with routes, anonymous and exclude")
    for key in ("routes", "anonymous", "exclude"):
        if key not in extra:
            continue
        if not isinstance(extra[key], list):
            raise InputError(f"--routes: {key} must be a list")
        given = list(doc.get(key) or [])
        seen = {json.dumps(_route_key(x), sort_keys=True) for x in given}
        doc[key] = given + [x for x in extra[key] if json.dumps(_route_key(x), sort_keys=True) not in seen]


def _doc(args: argparse.Namespace) -> dict[str, Any]:
    """The input document from the scan arguments: --input as given, or one built from the targets; --routes,
    --checks and the credential flags go on top."""
    if args.input:
        doc = _json(args.input)
        if not isinstance(doc, dict):
            raise InputError(f"{args.input}: the input document must be a JSON object")
    else:
        doc = {"schema_version": 1, "targets": _targets(args)}
    if args.routes:
        _add_routes(doc, _json(args.routes))
    if args.checks:
        doc["checks"] = [c.strip() for c in args.checks.split(",") if c.strip()]
    if args.header or args.storage_state:
        doc["credentials"] = _credentials(args, doc.get("targets") or [])
    return doc


def _emit(result: dict[str, Any], args: argparse.Namespace) -> None:
    """The result in --format to --out, plus every side output asked for (SARIF, Markdown, badges)."""
    from ratifyr_report.badges import write_badges

    location = "appscan.json" if Path("appscan.json").is_file() else None
    targets = result.get("targets") or [{}]
    render = {
        "json": lambda: json.dumps(result, indent=1, default=str) + "\n",
        "sarif": lambda: json.dumps(report.sarif(result, location), indent=1) + "\n",
        "md": lambda: report.markdown(result),
        "html": lambda: report.report_html(result, project=str(targets[0].get("name") or "app")),
    }
    write_outputs(render, args.format, args.out, {"sarif": args.sarif, "md": args.md})
    if args.badges:
        write_badges(args.badges, report.badges(result))


def _cmd_scan(args: argparse.Namespace) -> int:
    """scan: run the checks, write the outputs, exit 0 / 1 / 2."""
    result = scan.run(_doc(args), progress=progress_line if args.progress else None, active=args.active,
                      allow_remote=args.allow_remote)
    _emit(result, args)
    return scan.exit_code(result, args.score_floor)


# ---- the other commands ----

def _cmd_launch(args: argparse.Namespace) -> int:
    """launch: the start script on stdout."""
    app = read_app(args.appfile)
    steps = launch.plan(app, args.profile, out=launch.OUT_VAR, port_base=args.port_base)
    sys.stdout.write(launch.render_sh(steps, app.get("config") or (), out=args.out, profile=args.profile))
    return 0


def _cmd_check_app(args: argparse.Namespace) -> int:
    """check-app: 0 and `ok`, or 1 and every problem."""
    try:
        read_app(args.appfile)
    except AppError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"{args.appfile}: ok")
    return 0


def _cmd_info(args: argparse.Namespace) -> int:
    """version / tools: what this appscan holds (the image's manifest; the version alone elsewhere)."""
    try:
        manifest = json.loads(report.MANIFEST.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        manifest = None
    if args.cmd == "version":
        print(json.dumps(manifest, indent=1) if manifest else f"appscan {report.VERSION}")
        return 0
    if not manifest:
        print("appscan tools: the tool list is in the image (ghcr.io/ratifyr/appscan)", file=sys.stderr)
        return 2
    for name, version in manifest.get("tools", {}).items():
        print(name, version)
    return 0


def _cmd_mcp(args: argparse.Namespace) -> int:
    """mcp: serve the tools over stdio (mcp_server), every --allow-host checked first."""
    try:
        from .mcp_server import allow_hosts, main as serve
    except ImportError as exc:  # the `mcp` extra is not installed (the image has it)
        print(f"appscan mcp: {exc}: install ratifyr-appscan[mcp], or run the image (ghcr.io/ratifyr/appscan)",
              file=sys.stderr)
        return 2
    allow_hosts(args.allow_host)  # ValueError for a bad one, before the server starts
    return serve(args.allow_host)


def _cmd_badge(args: argparse.Namespace) -> int:
    """badge: every badge from a saved result into --dir."""
    from ratifyr_report.badges import write_badges

    write_badges(args.dir, report.badges(_json(args.result)))
    return 0


def main(argv: list[str] | None = None) -> int:
    """appscan's entry point (see the module docstring)."""
    args = _parser().parse_args(argv)
    if args.cmd in IMAGE_ONLY and not (args.cmd == "smoke" and report.MANIFEST.is_file()):
        # In the image, bin/appscan runs `selftest` (bin/selftest.sh) before Python starts.
        print(f"appscan {args.cmd}: available in the image (ghcr.io/ratifyr/appscan)", file=sys.stderr)
        return 2
    if args.cmd == "smoke":
        from .smoke import main as smoke
        return smoke(args.dir, record=args.record)
    commands = {"scan": _cmd_scan, "launch": _cmd_launch, "check-app": _cmd_check_app, "badge": _cmd_badge,
                "tools": _cmd_info, "version": _cmd_info, "mcp": _cmd_mcp}
    try:
        if args.cmd == "schema":
            print(json.dumps(schema(args.name), indent=1))
            return 0
        return commands[args.cmd](args)
    except ValueError as exc:  # InputError, AppError, zap_mode's refusal: none names a credential value
        print(f"appscan: {exc}", file=sys.stderr)
    except OSError as exc:
        print(f"appscan: {exc.filename or ''}: {exc.strerror or exc}", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001 -- a fault is an incomplete scan (2), never "blocking findings" (1)
        where = traceback.extract_tb(exc.__traceback__)[-1]  # its text could hold a value: only where it broke
        print(f"appscan: internal error {type(exc).__name__} at {Path(where.filename).name}:{where.lineno}",
              file=sys.stderr)
    return 2


# ---- self-check ----

def _call(argv: list[str], stdin: str = "") -> tuple[int, str, str]:
    """main(argv) with its stdout and stderr captured (and `stdin` as its input)."""
    import contextlib
    import io

    out, err = io.StringIO(), io.StringIO()
    old_stdin, sys.stdin = sys.stdin, io.StringIO(stdin)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv)
    finally:
        sys.stdin = old_stdin
    return code, out.getvalue(), err.getvalue()


def _demo_scan(work: Path) -> None:
    """scan: every output written with no planted value; progress lines; exit codes; refusals."""
    doc = work / "input.json"
    doc.write_text(json.dumps(scan._demo_doc()), encoding="utf-8")
    files = {name: work / name for name in ("r.json", "r.sarif", "r.md")}
    code, _, err = _call(["scan", "--input", str(doc), "--out", str(files["r.json"]), "--sarif", str(files["r.sarif"]),
                          "--md", str(files["r.md"]), "--badges", str(work / "b"), "--progress"])
    assert code == 0, (code, err)
    events = [json.loads(line) for line in err.splitlines()]
    assert [e.get("check") for e in events] == [*CHECKS, None] and events[-1]["event"] == "done", events
    written = "".join(p.read_text(encoding="utf-8") for p in [*files.values(), *(work / "b").iterdir()]) + err
    assert not [v for v in scan._PLANTED if v in written], "a planted value leaked"
    assert sorted(p.name for p in (work / "b").iterdir())[:2] == ["accessibility.json", "accessibility.svg"]
    for fmt, want in (("html", "<!doctype html>"), ("md", "# "), ("sarif", '"appscan"')):
        code, out, err = _call(["scan", "--input", "-", "--format", fmt], json.dumps(scan._demo_doc()))
        assert code == 0 and want in out and not [v for v in scan._PLANTED if v in out], (fmt, code, err)
    code, out, _ = _call(["scan", "--input", str(doc), "--score-floor", "100"])
    assert code == 1 and json.loads(out)["summary"]["score"] < 100, "under the floor"


def _demo_flags(work: Path) -> None:
    """scan built from --target and --header; --checks; every refusal exits 2 without naming a value."""
    code, out, _ = _call(["scan", "--target", "http://127.0.0.1:3100", "--target", "http://127.0.0.1:3101",
                          "--header", f"Authorization: Bearer {scan._BEARER_VALUE}", "--checks", "zap,routes"])
    result = json.loads(out)
    assert code == 0 and [t["tier"] for t in result["targets"]] == ["ui", "api"], (code, result["targets"])
    assert [c for c, e in result["checks"].items() if e["status"] != "skipped"] == ["routes", "zap"], result["checks"]
    (work / "notes.md").write_text("# not JSON\n", encoding="utf-8")
    refusals = [
        (["--target", "https://example.com"], "is not this machine"),
        (["--target", "http://127.0.0.1:1", "--header", "X-Key: planted-header-aaaa"], "--header x-key: appscan signs in"),
        (["--targets", str(work / "missing.json")], "missing.json"),
        (["--input", str(work / "notes.md")], "notes.md: not JSON"),
        (["--input", "-"], "-: not JSON"),
    ]
    for args, want in refusals:
        code, out, err = _call(["scan", *args])
        assert code == 2 and want in err and "planted-header" not in err, (args, code, err)
    _demo_routes(work)


def _demo_routes(work: Path) -> None:
    """--routes adds to the input document: its own excludes, anonymous paths and route options kept."""
    given, extra = work / "given.json", work / "extra.json"
    given.write_text(json.dumps({"schema_version": 1, "targets": [{"url": "http://127.0.0.1:3100"}],
                                 "routes": [{"path": "/admin/reset", "credential": None}], "anonymous": ["/"],
                                 "exclude": ["/admin/**", "/signout"]}), encoding="utf-8")
    extra.write_text(json.dumps({"routes": [{"path": "/admin/reset", "method": "get"}, {"path": "/x"}],
                                 "anonymous": ["/about", "/"], "exclude": ["/signout"]}), encoding="utf-8")
    doc = _doc(_parser().parse_args(["scan", "--input", str(given), "--routes", str(extra)]))
    assert doc["exclude"] == ["/admin/**", "/signout"] and doc["anonymous"] == ["/", "/about"], doc
    assert doc["routes"] == [{"path": "/admin/reset", "credential": None}, {"path": "/x"}], doc["routes"]
    extra.write_text(json.dumps({"exclude": "/admin"}), encoding="utf-8")
    code, _, err = _call(["scan", "--input", str(given), "--routes", str(extra)])
    assert code == 2 and "--routes: exclude must be a list" in err, err


def _demo_other(work: Path) -> None:
    """launch, check-app, schema, badge, version and the image-only commands."""
    from .app import _example

    good, bad = work / "appscan.json", work / "bad.json"
    good.write_text(json.dumps(_example()), encoding="utf-8")
    cyclic = _example()
    cyclic["processes"]["api"]["depends_on"] = ["web"]
    bad.write_text(json.dumps(cyclic), encoding="utf-8")
    code, out, _ = _call(["launch", str(good), "--port-base", "4000"])
    assert code == 0 and out.startswith("#!/bin/sh") and "starting web on port 4001" in out, out[:200]
    assert _call(["launch", str(bad)])[0] == 2 and _call(["check-app", str(good)])[:2] == (0, f"{good}: ok\n")
    code, _, err = _call(["check-app", str(bad)])
    assert code == 1 and "cycle" in err, err
    assert json.loads(_call(["schema", "app"])[1])["required"] == ["processes"]
    result = work / "result.json"
    result.write_text(json.dumps(report._demo_result()), encoding="utf-8")
    assert _call(["badge", str(result), "--dir", str(work / "badges")])[0] == 0
    assert len(list((work / "badges").iterdir())) == 12, "six badges, JSON and SVG"
    result.write_text("[1]", encoding="utf-8")
    code, _, err = _call(["badge", str(result), "--dir", str(work / "badges")])
    assert code == 2 and "appscan: internal error" in err, ("a fault exits 2, never 1", code, err)
    in_image = report.MANIFEST.is_file()
    assert report.VERSION in _call(["version"])[1] or in_image
    assert _call(["tools"])[0] == (0 if in_image else 2)
    for cmd in (["selftest"], *([] if in_image else [["smoke"]])):  # in the image, smoke scans for real
        code, _, err = _call(cmd)
        assert code == 2 and "available in the image" in err, (cmd, err)
    code, _, err = _call(["mcp", "--allow-host", "*.example.com"])
    assert code == 2 and "--allow-host '*.example.com': give one host name" in err, err


def _demo() -> None:
    """Self-check over every command, with scan's executors stubbed (no app, no tools)."""
    import tempfile

    real = scan.EXECUTORS
    scan.EXECUTORS = scan._leaky()
    try:
        with tempfile.TemporaryDirectory() as work:
            _demo_scan(Path(work))
            _demo_flags(Path(work))
            _demo_other(Path(work))
    finally:
        scan.EXECUTORS = real
    print("cli self-check: ok")


if __name__ == "__main__":
    sys.exit(main())
