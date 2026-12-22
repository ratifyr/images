"""One OWASP ZAP scan (moved from ratifyr's e2e_nodes: _run_zap_scan and its helpers, without ratifyr's lap,
found-but-fixed ledger and repository settings). The plan (zap_plan) goes into a fresh 0700 home -- it holds
every credential in plain text -- and `zap.sh -cmd -autorun` runs it within AIDW_ZAP_TIME_BUDGET_SECONDS. The
reports it wrote are parsed (zap_report), its site-tree export read for coverage, and the home is removed in a
`finally`. ZAP's own output is logged masked, never the plan.

The record (ratifyr's `zap`, without lap and run_id): {status complete|incomplete|failed, boot, passes, alerts,
filtered, elapsed (seconds), reason, targets[{origin, tier}], seed_count, mapped, unseen}.

`python -m appscan.zap`.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import tempfile
import time
from collections.abc import Sequence
from typing import Any

from ratifyr_report import redaction

from . import settings, zap_plan, zap_report
from .probe import Ran, Runner
from .routes import AUTH_PLUMBING_ROUTES, probe_url

logger = logging.getLogger(__name__)

REPORT_NAME = "zap"


def passes_and_seeds(targets: list[dict[str, Any]], seeds: list[dict[str, str]]) -> tuple[list[str], list[str]]:
    """The scan's passes (anonymous, then signed in when any target carries a credential) and its seed URLs:
    every seed on every target. Pure."""
    passes = ["anonymous"] + (["signed-in"] if any(t.get("credential") for t in targets) else [])
    return passes, [probe_url(t["base_url"], s["path"]) for t in targets for s in seeds]


def incomplete_reason(status: str, result: dict[str, Any], which: str, returncode: int, budget: int) -> str:
    """Why a parsed scan is incomplete, or "" when both the run and its report are complete. Pure."""
    if status == "complete" and result["status"] == "complete":
        return ""
    if which == "anonymous":
        why = f"its {budget}s budget ran out" if returncode == 124 else f"ZAP exited {returncode}"
        return f"the signed-in pass did not finish ({why}); the anonymous pass's alerts are kept"
    if status != "complete":
        return f"ZAP exited {returncode} after writing its report"
    return "the report was empty or cut off"


# ZAP opens two listening sockets even with -cmd: its proxy and API (127.0.0.1:8080 by default, which would take
# a port the app may need) and the OAST callback server (every interface by default). Both go to a free port on
# loopback only; the image's selftest checks that nothing else listens.
LOOPBACK_ONLY = ("-config", "network.localServers.mainProxy.address=127.0.0.1",
                 "-config", "network.localServers.mainProxy.port=0", "-config", "oast.callback.localaddr=127.0.0.1")


def command(home: str, plan_path: str) -> tuple[list[str], dict[str, str]]:
    """ZAP's argv and extra environment: the image's ZAP with its private JRE, in `home`, headless, listening on
    loopback only (LOOPBACK_ONLY), its JVM's temporary files inside `home` too. Pure."""
    argv = [f"{settings.ZAP_DIR}/zap.sh", "-cmd", "-dir", home, "-autorun", plan_path, "-silent", *LOOPBACK_ONLY,
            f"-Xmx{settings.AIDW_ZAP_JVM_HEAP_MB}m"]
    env = {"JAVA_HOME": f"{settings.ZAP_DIR}/jre",
           "JAVA_TOOL_OPTIONS": f"-XX:-UsePerfData -Djava.io.tmpdir={os.path.join(home, 'tmp')}"}
    return argv, env


def _written(home: str, name: str) -> str | None:
    """A ZAP output file's text, or None when ZAP did not write it (or wrote nothing)."""
    try:
        with open(os.path.join(home, name), encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError:
        return None
    return text if text.strip() else None


def _outputs(home: str) -> tuple[str | None, str | None, str | None]:
    """(final report, anonymous-pass report, site-tree export) as ZAP wrote them. The anonymous report is read
    only when there is no final one."""
    final = _written(home, f"{REPORT_NAME}.json")
    anonymous = None if final else _written(home, f"{REPORT_NAME}{zap_plan.ANONYMOUS_REPORT_SUFFIX}.json")
    return final, anonymous, _written(home, f"{REPORT_NAME}{zap_plan.SITES_SUFFIX}")


def _write_plan(home: str, plan: dict[str, Any]) -> str:
    """The plan as an owner-only file in `home` (YAML is a JSON superset; it holds the credential)."""
    path = os.path.join(home, "plan.yaml")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(plan, handle)
    return path


def _run(run: Runner, scan_id: str, home: str, plan: dict[str, Any]) -> Ran:
    """Writes the plan and runs ZAP on it within its budget; ZAP's output is logged masked."""
    os.makedirs(os.path.join(home, "tmp"), mode=0o700)
    argv, env = command(home, _write_plan(home, plan))
    ran = run(argv, timeout=settings.AIDW_ZAP_TIME_BUDGET_SECONDS, env=env)
    if ran.stdout or ran.stderr:
        logger.info("zap scan exit %s: %s", ran.returncode, zap_report.truncate_middle(
            redaction.mask_known(f"{ran.stdout}{ran.stderr}", redaction.secrets_for(scan_id)),
            settings.AIDW_ZAP_LOG_HEAD_CHARS, settings.AIDW_ZAP_LOG_TAIL_CHARS))
    return ran


def _judged(ran: Ran, scan_id: str, final: str | None, anonymous: str | None, *, passes: list[str],
            filters: list[dict[str, Any]], targets: list[dict[str, Any]]) -> dict[str, Any]:
    """The record's status, passes, alerts and reason from the exit code and the reports ZAP left: no report is
    a failed or unfinished scan; otherwise the final (or the anonymous pass's) report is parsed."""
    budget = settings.AIDW_ZAP_TIME_BUDGET_SECONDS
    status, which = zap_report.scan_status(ran.returncode, final=final is not None, anonymous=anonymous is not None)
    if which is None:
        return {"status": status, "passes": passes,
                "reason": (f"the scan did not finish within {budget}s" if status == "incomplete"
                           else f"ZAP wrote no report (exit {ran.returncode})")}
    result = zap_report.parse_report(final if which == "final" else anonymous, secrets=redaction.secrets_for(scan_id),
                                     boot="production", filters=filters, default_filters=zap_plan.default_filters(targets))
    reason = incomplete_reason(status, dict(result), which, ran.returncode, budget)
    return {"status": "complete" if not reason else "incomplete", "alerts": result["alerts"],
            "filtered": result["filtered"], "passes": passes if which == "final" else ["anonymous"], "reason": reason}


def run_zap(run: Runner, scan_id: str, *, targets: list[dict[str, Any]], seeds: list[dict[str, str]],
            filters: list[dict[str, Any]], safe_methods_only: bool, active: bool = True,
            exclude: Sequence[str] = ()) -> dict[str, Any]:
    """Scan `targets` ([{base_url, tier, credential, framework?}], each credential's values registered under
    `scan_id`) from `seeds` ([{path, source}]) and return the record. `active` False leaves the active scan out
    (a passive scan); `exclude` are the caller's paths neither pass requests (the auth plumbing stays out of the
    signed-in pass).
    A ZAP or file error is a failed scan with its masked reason, never a raise."""
    covered: dict[str, Any] = {"targets": [{"origin": t["base_url"], "tier": t["tier"]} for t in targets],
                               "seed_count": 0, "mapped": None, "unseen": None}
    started = time.monotonic()

    def record(status: str, **fields: Any) -> dict[str, Any]:
        """The record: status, the scan's fields, its coverage and how long it took."""
        return {"status": status, "boot": "production", "passes": [], "alerts": [], "filtered": [],
                "reason": "", **fields, "elapsed": round(time.monotonic() - started), **covered}

    if not targets:
        return record("failed", reason="no target to scan")
    home = tempfile.mkdtemp(prefix="appscan-zap-")  # 0700: the plan in it holds the credential
    try:
        passes, seed_urls = passes_and_seeds(targets, seeds)
        covered["seed_count"] = len(seed_urls)
        plan = zap_plan.build_plan(targets, seed_urls, filters, safe_methods_only, home, REPORT_NAME,  # type: ignore[arg-type]
                                   list(AUTH_PLUMBING_ROUTES), active=active, user_exclude=exclude)
        ran = _run(run, scan_id, home, plan)
        final, anonymous, sites = _outputs(home)
        coverage = zap_report.seed_coverage(sites, seed_urls, secrets=redaction.secrets_for(scan_id))
        if coverage is None:  # never silent: a later ZAP change must not quietly turn coverage off
            logger.warning("zap: the site-tree export is missing or unreadable -- coverage not recorded")
        else:
            covered.update(coverage)
        return record(**_judged(ran, scan_id, final, anonymous, passes=passes, filters=filters, targets=targets))
    except Exception as exc:  # noqa: BLE001 -- a scan error is a measurement gap, never a crash
        reason = "the ZAP scan errored: " + redaction.mask_known(str(exc), redaction.secrets_for(scan_id))
        logger.warning("%s -- recorded as a failed scan", reason)  # no traceback: its frames could hold a value
        return record("failed", reason=reason)
    finally:
        shutil.rmtree(home, ignore_errors=True)


# ---- self-check ----

_REPORT = {"site": [{"@name": "http://127.0.0.1:3100", "alerts": [
    {"pluginid": "10038", "alert": "Content Security Policy (CSP) Header Not Set", "riskcode": "2", "confidence": "3",
     "cweid": "693", "solution": "<p>Set the header.</p>",
     "instances": [{"method": "GET", "uri": "http://127.0.0.1:3100/notes?k=SECRET-ZAP-1", "param": "", "attack": "",
                    "evidence": "Bearer SECRET-ZAP-1"}]}]}]}
_SITES = ("- node: Sites\n  children:\n  - node: http://127.0.0.1:3100\n    url: http://127.0.0.1:3100/\n"
          "    method: GET\n    statusCode: 200\n")


class _Zap:
    """A Runner stand-in for zap.sh: reads the plan, then writes the reports named in `writes` (final,
    anonymous, sites) into the home the argv names, and exits `code`."""

    def __init__(self, code: int = 0, writes: tuple[str, ...] = ("final", "sites"), *, dead: bool = False) -> None:
        """Keeps the exit code and which files to write."""
        self.code, self.writes, self.dead = code, writes, dead
        self.calls: list[dict[str, Any]] = []
        self.plan: dict[str, Any] = {}

    def __call__(self, argv: Any, *, stdin: bytes | None = None, timeout: float | None = None,
                 env: Any = None) -> Ran:
        """Records the call, keeps the plan and writes the outputs."""
        if self.dead:
            raise FileNotFoundError("zap.sh near SECRET-ZAP-1")
        home = argv[argv.index("-dir") + 1]
        with open(argv[argv.index("-autorun") + 1], encoding="utf-8") as handle:
            self.plan = json.load(handle)
        self.calls.append({"argv": list(argv), "timeout": timeout, "env": env, "home": home,
                           "mode": os.stat(home).st_mode & 0o777, "tmp": os.path.isdir(os.path.join(home, "tmp"))})
        files = {"final": (f"{REPORT_NAME}.json", json.dumps(_REPORT)),
                 "anonymous": (f"{REPORT_NAME}-anonymous.json", json.dumps(_REPORT)),
                 "sites": (f"{REPORT_NAME}-sites.yaml", _SITES)}
        for which in self.writes:
            name, text = files[which]
            with open(os.path.join(home, name), "w", encoding="utf-8") as handle:
                handle.write(text)
        return Ran(self.code, "zap says SECRET-ZAP-1", "")


def _demo() -> None:
    """Self-check: the command and plan; a complete scan parsed, masked and covered; partial and failed scans;
    the home removed every time."""
    targets = [{"base_url": "http://127.0.0.1:3100", "tier": "ui", "framework": "next",
                "credential": {"kind": "bearer", "header_value": "Bearer SECRET-ZAP-1"}}]
    seeds = [{"path": "/", "source": "launch"}, {"path": "/gone", "source": "spec"}]
    redaction.register_secrets("s-zap", "SECRET-ZAP-1", "Bearer SECRET-ZAP-1")
    try:
        zap = _Zap()
        out = run_zap(zap, "s-zap", targets=targets, seeds=seeds, filters=[], safe_methods_only=False, exclude=["/admin/**"])
        call = zap.calls[0]
        assert call["argv"][:3] == ["/opt/ratifyr/appscan/zap/zap.sh", "-cmd", "-dir"] and call["argv"][-1] == "-Xmx1024m", call
        assert "oast.callback.localaddr=127.0.0.1" in call["argv"] and "network.localServers.mainProxy.port=0" in call["argv"]
        assert call["env"]["JAVA_HOME"] == "/opt/ratifyr/appscan/zap/jre" and call["tmp"] and call["timeout"] == 900, call
        assert os.name == "nt" or call["mode"] == 0o700, call
        assert not os.path.exists(call["home"]), "the home (plan, credential, reports) is removed"
        kinds = [j["type"] for j in zap.plan["jobs"]]
        assert kinds.count("activeScan") == 2 and "replacer" in kinds, kinds
        anonymous_ctx, signed_in_ctx = zap.plan["env"]["contexts"]
        assert len(signed_in_ctx["excludePaths"]) == len(AUTH_PLUMBING_ROUTES) + 1, signed_in_ctx
        assert anonymous_ctx["excludePaths"][-1] == signed_in_ctx["excludePaths"][-1], "the caller's paths: both passes"
        assert (out["status"], out["passes"], out["reason"], out["seed_count"]) == ("complete", ["anonymous", "signed-in"], "", 2), out
        assert out["mapped"] == {"http://127.0.0.1:3100": 1} and out["unseen"] == ["http://127.0.0.1:3100/gone"], out
        assert out["targets"] == [{"origin": "http://127.0.0.1:3100", "tier": "ui"}] and isinstance(out["elapsed"], int)
        assert [a["rule_id"] for a in out["alerts"]] == ["10038"] and "SECRET-ZAP" not in json.dumps(out), out
        passive = _Zap()
        run_zap(passive, "s-zap", targets=targets, seeds=seeds, filters=[], safe_methods_only=True, active=False)
        assert "activeScan" not in [j["type"] for j in passive.plan["jobs"]], "passive: no active scan"
        _demo_unfinished(targets, seeds)
    finally:
        redaction.forget_secrets("s-zap")
    assert incomplete_reason("complete", {"status": "incomplete"}, "final", 0, 900) == "the report was empty or cut off"
    print("zap self-check: ok")


def _demo_unfinished(targets: list[dict[str, Any]], seeds: list[dict[str, str]]) -> None:
    """Partial, late, broken, killed and dead scans, and no target at all (scan id s-zap registered)."""
    partial = run_zap(_Zap(124, ("anonymous",)), "s-zap", targets=targets, seeds=seeds, filters=[], safe_methods_only=False)
    assert partial["status"] == "incomplete" and partial["passes"] == ["anonymous"] and "900s budget" in partial["reason"], partial
    assert partial["mapped"] is None and partial["alerts"], "the anonymous pass's alerts are kept"
    late = run_zap(_Zap(124, ()), "s-zap", targets=targets, seeds=seeds, filters=[], safe_methods_only=False)
    assert late["status"] == "incomplete" and "did not finish within 900s" in late["reason"], late
    broken = run_zap(_Zap(3, ()), "s-zap", targets=targets, seeds=seeds, filters=[], safe_methods_only=False)
    assert broken["status"] == "failed" and "wrote no report (exit 3)" in broken["reason"], broken
    killed = run_zap(_Zap(137, ("final",)), "s-zap", targets=targets, seeds=seeds, filters=[], safe_methods_only=False)
    assert killed["status"] == "incomplete" and "ZAP exited 137" in killed["reason"], killed
    dead = run_zap(_Zap(dead=True), "s-zap", targets=targets, seeds=seeds, filters=[], safe_methods_only=False)
    assert dead["status"] == "failed" and "errored" in dead["reason"] and "SECRET" not in dead["reason"], dead
    assert run_zap(_Zap(), "s-zap", targets=[], seeds=seeds, filters=[], safe_methods_only=False)["status"] == "failed"


if __name__ == "__main__":
    _demo()
