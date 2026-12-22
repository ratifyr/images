"""L1 smoke (design section U): the output contract, per scanner. `<dir>/vuln` holds a fixture with known
findings for every tool, `<dir>/clean` its clean twin; `<dir>/expectations.json` holds what a real run
reported. Deterministic tools must match exactly (count and rule ids); the database-driven ones (trivy,
osv-scanner) assert "at least N" plus named ids that must keep appearing, because their databases move
daily. A count change fails until a human re-records the file (`codescan smoke --record`) and commits it
with a reason. The fake secret gitleaks and trivy must find is generated here at run time and never
committed. Also renders the SARIF, Markdown and HTML writers once so a broken writer fails the smoke, and
runs the MCP server's checks (smoke_mcp) against the same scans. A second pass scans both twins with
`--profile ratifyr`'s own checks (RATIFYR_TOOLS, plus its general semgrep pass over every rule pack): the
expectations' ratifyr-vuln and ratifyr-clean."""
from __future__ import annotations

import json
import secrets
import shutil
import string
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Any

DB_TOOLS = frozenset({"trivy", "osv-scanner"})
TWINS = ("vuln", "clean")
RATIFYR_PREFIX = "ratifyr-"  # the --profile ratifyr pass's expectations: ratifyr-vuln, ratifyr-clean


def _fake_token() -> str:
    """A fresh GitHub-token-shaped string (generated, never committed). The 36 characters are drawn without
    repeats and never from "ghp", so the token's character entropy is always log2(40) = 5.32:
    sonarjs/no-hardcoded-secrets flags at 5.0, and independent draws (repeats) landed on both sides of it."""
    alphabet = [c for c in string.ascii_letters + string.digits if c not in "ghp"]
    return "ghp_" + "".join(secrets.SystemRandom().sample(alphabet, 36))


def _plant_secret(tree: Path) -> None:
    """Write a fake token into the fixture's app/settings.js."""
    (tree / "app" / "settings.js").write_text(f'module.exports = {{ githubToken: "{_fake_token()}" }};\n', encoding="utf-8")


def _observe(result: dict[str, Any]) -> dict[str, Any]:
    """Per tool: status, finding count and rule ids; plus the advisory ids and the gating count."""
    ids: dict[str, set[str]] = {}
    advisories: set[str] = set()
    for f in result["findings"]:
        for tool in f["sources"] or (f["tool"],):  # a deduped finding lists every tool that reported it
            ids.setdefault(tool, set()).add(f["rule_id"])
        if f["category"] == "vulnerability":
            advisories.add(f["rule_id"])
    return {
        "gating": result["summary"]["gating"],
        "degraded": result["summary"]["degraded"],
        "advisories": advisories,
        "tools": {r["name"]: {"status": r["status"], "count": r["findings"], "rule_ids": sorted(ids.get(r["name"], ()))}
                  for r in result["tools"]},
    }


def _run(fixture: Path, plant: bool, ratifyr: bool = False) -> tuple[dict[str, Any], dict[str, Any]]:
    """Scan a copy of one fixture twin (with a planted secret for the vulnerable one), with the default
    profile or `ratifyr`'s own checks: (what it observed, the result)."""
    from .__main__ import _markdown, sarif
    from .report import report_html, section_from_result
    from .scan import scan
    from .tools import RATIFYR_TOOLS

    with tempfile.TemporaryDirectory(prefix="codescan-smoke-") as tmp:
        tree = Path(tmp) / fixture.name
        shutil.copytree(fixture, tree)
        if plant:
            _plant_secret(tree)
        result = (scan(tree, profile="ratifyr", tools=["semgrep", *(t.name for t in RATIFYR_TOOLS)]) if ratifyr
                  else scan(tree))
    assert sarif(result).get("runs") is not None, "SARIF writer produced no runs"
    assert _markdown(result).startswith("# codescan:"), "Markdown writer broke"
    assert report_html(result).isascii(), "HTML writer broke"
    shown = section_from_result(result)["category"]["score"]  # what the report and the MCP server show
    assert result["health"]["score"] == shown, f"the CLI's Code Health {result['health']['score']} is not the report's {shown}"
    return _observe(result), result


def _record(observed: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Expectations from an observed run, loose where vulnerability databases churn daily."""
    out: dict[str, Any] = {"recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    for twin, obs in observed.items():
        tools = {}
        for name, t in obs["tools"].items():
            if name in DB_TOOLS and twin == "vuln":
                # advisories churn daily: keep every non-advisory id (misconfig, secret) plus the first CVE
                keep = [i for i in t["rule_ids"] if i not in obs["advisories"]]
                adv = [i for i in t["rule_ids"] if i in obs["advisories"] and i.startswith("CVE-")][:1]
                tools[name] = {"status": t["status"], "count_min": t["count"], "must_include": keep + adv}
            else:
                tools[name] = {"status": t["status"], "count": t["count"], "rule_ids": t["rule_ids"]}
        # the vulnerable twin must gate (exit 1); its exact count moves with the databases
        out[twin] = {"gating_min": 1, "tools": tools} if twin == "vuln" else {"gating": obs["gating"], "tools": tools}
    return out


def _gating_problems(twin: str, obs: dict[str, Any], exp: dict[str, Any]) -> list[str]:
    """A degraded scan, or a gating count off its exact or minimum expectation."""
    fails = []
    if obs["degraded"]:
        fails.append(f"{twin}: incomplete scan, degraded tools {obs['degraded']}")
    if "gating" in exp and obs["gating"] != exp["gating"]:
        fails.append(f"{twin}: {obs['gating']} gating findings (want {exp['gating']})")
    if "gating_min" in exp and obs["gating"] < exp["gating_min"]:
        fails.append(f"{twin}: {obs['gating']} gating findings (want >= {exp['gating_min']})")
    return fails


def _count_problems(got: dict[str, Any], want: dict[str, Any]) -> list[str]:
    """Status and finding count against the expectation (exact or minimum)."""
    problems = []
    if got["status"] != want["status"]:
        problems.append(f"status {got['status']} (want {want['status']})")
    if "count" in want and got["count"] != want["count"]:
        problems.append(f"{got['count']} findings (want {want['count']})")
    if "count_min" in want and got["count"] < want["count_min"]:
        problems.append(f"{got['count']} findings (want >= {want['count_min']})")
    return problems


def _rule_problems(got: dict[str, Any], want: dict[str, Any]) -> list[str]:
    """Rule ids against the expectation: the exact set, or the ones that must still be reported."""
    problems = []
    if "rule_ids" in want and got["rule_ids"] != want["rule_ids"]:
        missing, extra = sorted(set(want["rule_ids"]) - set(got["rule_ids"])), sorted(set(got["rule_ids"]) - set(want["rule_ids"]))
        problems.append(f"rule ids changed (missing {missing}, new {extra})")
    missing = sorted(set(want.get("must_include", ())) - set(got["rule_ids"]))
    if missing:
        problems.append(f"no longer reports {missing}")
    return problems


def _tool_problems(label: str, got: dict[str, Any] | None, want: dict[str, Any]) -> list[str]:
    """One tool's observation against its expectation; prints an ok line when it matches."""
    if got is None:
        return [f"{label}: tool did not run"]
    problems = _count_problems(got, want) + _rule_problems(got, want)
    if problems:
        return [f"{label}: " + "; ".join(problems)]
    print(f"ok   {label}: {got['status']}, {got['count']} findings")
    return []


def _check(twin: str, obs: dict[str, Any], exp: dict[str, Any]) -> list[str]:
    """Every difference between one twin's observed scan and its recorded expectations."""
    fails = _gating_problems(twin, obs, exp)
    for name, want in exp["tools"].items():
        fails += _tool_problems(f"{twin}/{name}", obs["tools"].get(name), want)
    extra_tools = sorted(set(obs["tools"]) - set(exp["tools"]))
    if extra_tools:
        fails.append(f"{twin}: tools without expectations {extra_tools}")
    return fails


def main(directory: str, record: bool = False) -> int:
    """`codescan smoke`: scan both twins and check them against expectations.json (or print new expectations
    with `record`); exit 0 only when every expectation holds."""
    d = Path(directory)
    runs = {twin: _run(d / twin, plant=twin == "vuln") for twin in TWINS}
    runs |= {RATIFYR_PREFIX + twin: _run(d / twin, plant=False, ratifyr=True) for twin in TWINS}
    observed = {twin: obs for twin, (obs, _) in runs.items()}
    if record:
        doc = _record(observed)
        sys.stdout.write(json.dumps(doc, indent=1) + "\n")
        return 0
    exp_path = d / "expectations.json"
    if not exp_path.is_file():
        print(f"no expectations at {exp_path} (run `codescan smoke --record` to write them)")
        return 1
    exp = json.loads(exp_path.read_text(encoding="utf-8"))
    fails = [msg for twin in observed for msg in
             (_check(twin, observed[twin], exp[twin]) if twin in exp else [f"{twin}: no expectations recorded"])]
    from .smoke_mcp import check as check_mcp
    fails += check_mcp(d, runs["vuln"][1], runs["clean"][1])
    for msg in fails:
        print(f"FAIL {msg}")
    print("smoke OK" if not fails else f"smoke FAILED ({len(fails)})")
    counts = Counter(t["status"] for t in observed["vuln"]["tools"].values())
    print(f"vuln tool statuses: {dict(counts)}")
    return 0 if not fails else 1
