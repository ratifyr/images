"""imagescan CLI.
  imagescan scan <image-ref|image.tar> --policy FILE [--sbom OUT] [--dockerfile FILE] [--format json|md] [--out FILE]
                 [--baseline IMAGE] [--badge FILE]
  imagescan notices <notices.py arguments...>      the shared THIRD-PARTY-NOTICES generator
  imagescan version | tools | selftest | selfcheck | smoke [dir]
Exit: 0 every check passed, 1 a gating check failed, 2 a check could not run (the result is incomplete).

<image.tar> is `docker save` output (docker-archive or OCI layout) and needs nothing else. An image
reference is read from the Docker daemon: mount /var/run/docker.sock and run with access to it
(`--user 0`, or `--group-add <the socket's gid>`).

Checks, each from the policy file (policies/*.json; schema in the README):
  size      the unpacked filesystem -- the sum of the image's uncompressed layers (`docker history`
            sizes for a reference) -- against max_size_mb; with --baseline, over it fails only on more than
            5% growth over the baseline
  trivy     vuln/secret/misconfig at the policy's severity floor, unfixed ignored, with the caller's
            per-image ignore file mounted where the policy names it (missing file = incomplete)
  dockle    at the policy's exit level, with its accepted file names and ignored checkpoints
  hadolint  only with --dockerfile
  sbom      only with --sbom: SPDX JSON written with the release syft settings (syft-image.yaml); not a
            gate -- the release's license gate (scripts/image-license-gate.sh) judges this file
"""
from __future__ import annotations

import argparse
import gzip
import http.client
import json
import os
import socket
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from unittest import mock
from urllib.parse import quote

HOME = Path(os.environ.get("IMAGESCAN_HOME", "/opt/ratifyr/imagescan"))
SYFT_CONFIG = HOME / "syft-image.yaml"
POLICY_KEYS = {"image", "max_size_mb", "trivy", "dockle", "hadolint"}
SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")


# --- policy ------------------------------------------------------------------------------------------

def _top_level_problems(p: dict) -> list[str]:
    """Unknown keys (typos), the image name and the size budget."""
    out = [f"unknown key {k!r}" for k in sorted(set(p) - POLICY_KEYS)]
    if not isinstance(p.get("image"), str) or not p.get("image"):
        out.append("image: a non-empty name is required")
    if not isinstance(p.get("max_size_mb"), int) or p.get("max_size_mb", 0) <= 0:
        out.append("max_size_mb: a positive integer is required")
    return out


def _severity_problems(trivy: dict) -> list[str]:
    """trivy.severity must be a comma list of known severities."""
    if not trivy.get("severity") or any(s not in SEVERITIES for s in str(trivy.get("severity")).split(",")):
        return [f"trivy.severity: a comma list of {','.join(SEVERITIES)} is required"]
    return []


def _section_problems(p: dict) -> list[str]:
    """Both scanner sections need a timeout; dockle's exit level must be one it knows."""
    out = [f"{section}.timeout is required" for section in ("trivy", "dockle") if not (p.get(section) or {}).get("timeout")]
    if (p.get("dockle") or {}).get("exit_level", "warn") not in ("info", "warn", "fatal"):
        out.append("dockle.exit_level: info, warn or fatal")
    return out


def _trivy_mode_problems(trivy: dict) -> list[str]:
    """trivy.java_db is skip or download; trivy.skip_files is a list of non-empty globs."""
    out = []
    if trivy.get("java_db", "skip") not in ("skip", "download"):
        out.append("trivy.java_db: skip or download")
    skip = trivy.get("skip_files", [])
    if not isinstance(skip, list) or not all(isinstance(s, str) and s.strip() for s in skip):
        out.append("trivy.skip_files: a list of path globs")
    return out


def policy_problems(p: dict) -> list[str]:
    """Every reason a policy document is unusable; [] when it is valid. Unknown keys are typos: refused."""
    trivy = p.get("trivy") or {}
    return _top_level_problems(p) + _severity_problems(trivy) + _section_problems(p) + _trivy_mode_problems(trivy)


def load_policy(path: str) -> dict:
    """A policy file, validated; an invalid one stops the run with every problem named."""
    p = json.loads(Path(path).read_text(encoding="utf-8"))
    problems = policy_problems(p)
    if problems:
        raise SystemExit(f"imagescan: invalid policy {path}:\n  " + "\n  ".join(problems))
    return p


# --- size --------------------------------------------------------------------------------------------

GZIP_MAGIC = bytes((0x1F, 0x8B))  # RFC 1952 member header: a gzip-compressed layer


def _unpacked(t: tarfile.TarFile, name: str) -> int:
    """A layer blob's uncompressed size: gzip is streamed and counted, a plain tar is its own size."""
    m = t.getmember(name)
    f = t.extractfile(m)
    head = f.read(4)
    f.seek(0)
    if head[:2] == GZIP_MAGIC:
        n = 0
        with gzip.GzipFile(fileobj=f) as g:
            while chunk := g.read(1 << 20):
                n += len(chunk)
        return n
    if head == b"\x28\xb5\x2f\xfd":
        raise ValueError(f"layer {name} is zstd-compressed, which this check cannot unpack")
    return m.size


def _oci_layers(t: tarfile.TarFile) -> list[str]:
    """The layer blob paths of an OCI-layout tar, following index.json to the image manifest."""
    blob = lambda d: "blobs/" + d.replace(":", "/", 1)  # noqa: E731
    doc = json.load(t.extractfile("index.json"))
    for _ in range(3):  # ponytail: follows the first manifest of an index; pick by platform if multi-arch tars appear
        desc = doc["manifests"][0]
        doc = json.load(t.extractfile(blob(desc["digest"])))
        if "layers" in doc:
            return [blob(layer["digest"]) for layer in doc["layers"]]
    raise ValueError("index.json leads to no image manifest")


def tar_bytes(path: str) -> int:
    """Unpacked size of a docker-save or OCI tar: the sum of its layers' unpacked bytes."""
    with tarfile.open(path) as t:
        names = set(t.getnames())
        layers = json.load(t.extractfile("manifest.json"))[0]["Layers"] if "manifest.json" in names else _oci_layers(t)
        return sum(_unpacked(t, name) for name in layers)


class _UnixHTTP(http.client.HTTPConnection):
    """An HTTP connection over the Docker daemon's unix socket."""
    def __init__(self, sock_path: str):
        """Remember the socket path; the host name is only for the HTTP request line."""
        super().__init__("localhost", timeout=60)
        self._sock_path = sock_path

    def connect(self) -> None:
        """Connect to the unix socket instead of TCP."""
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self._sock_path)


def daemon_bytes(ref: str) -> int:
    """The sum of `docker history` sizes, from the daemon's API over its socket."""
    host = os.environ.get("DOCKER_HOST", "unix:///var/run/docker.sock")
    if not host.startswith("unix://"):
        raise ValueError(f"DOCKER_HOST {host} is not a unix socket")
    conn = _UnixHTTP(host.removeprefix("unix://"))
    conn.request("GET", f"/images/{quote(ref, safe='/:@')}/history")
    r = conn.getresponse()
    body = r.read()
    if r.status != 200:
        raise ValueError(f"daemon answered {r.status} for {ref}: {body[:200]!r}")
    return sum(int(layer.get("Size") or 0) for layer in json.loads(body))


GROWTH_TOLERANCE = 0.05  # ponytail: one share for every image; a policy key if an image needs its own


def check_size(target: str, is_tar: bool, policy: dict, work: Path | None = None, baseline: str | None = None) -> dict:
    """The size check: unpacked megabytes against the policy's max_size_mb.

    With a baseline (the image this build replaces) an image over its budget fails only when it grew more
    than GROWTH_TOLERANCE over the baseline. Scanner databases and Ubuntu's updates grow an image a little
    every day; refusing that build keeps the baseline -- nearly as big, older data -- in place, while a
    build that bloats the image (a duplicated layer, a cache left behind) still fails. Such a pass carries
    `over_budget`, which release.yml raises as a warning: raise max_size_mb. Runs after check_trivy."""
    try:
        n = tar_bytes(target) if is_tar else daemon_bytes(target)
    except (OSError, ValueError, KeyError, tarfile.TarError) as exc:
        return {"name": "size", "status": "error", "detail": str(exc)}
    mb, cap = n // 1_000_000, policy["max_size_mb"]
    detail = f"{mb} MB unpacked (budget {cap} MB)"
    if mb <= cap or not baseline:
        return {"name": "size", "status": "pass" if mb <= cap else "fail", "detail": detail}
    return _size_growth(policy, work, baseline, detail)


def _layers_bytes(doc: dict | None) -> int:
    """trivy's measure of the image a report is about: the sum of its unpacked layers; 0 when unknown."""
    return int(((doc or {}).get("Metadata") or {}).get("Size") or 0)


def _size_growth(policy: dict, work: Path, baseline: str, detail: str) -> dict:
    """An over-budget image judged by its growth over the baseline. Both sides are trivy's measure (the
    build's report from check_trivy, the baseline's shared with it), so the two numbers compare."""
    built_path = work / "trivy.json"
    built = json.loads(built_path.read_text(encoding="utf-8")) if built_path.is_file() else None
    base, why = _baseline_report(policy["trivy"], work, baseline)
    new, old = _layers_bytes(built), _layers_bytes(base)
    if not (new and old):
        return {"name": "size", "status": "fail", "detail": f"{detail}; its growth over {baseline} cannot be "
                f"judged: {why or 'no trivy report gives the image size'}"}
    grew, pct = (new - old) // 1_000_000, round(GROWTH_TOLERANCE * 100)
    if new - old > old * GROWTH_TOLERANCE:
        return {"name": "size", "status": "fail",
                "detail": f"{detail}; {grew:+} MB over {baseline}, more than the {pct}% one rebuild may grow"}
    return {"name": "size", "status": "pass", "detail": f"{detail}; {grew:+} MB over {baseline} (within {pct}%)",
            "over_budget": f"{policy['image']}: {detail}, {grew:+} MB over {baseline}, within the {pct}% one "
                           f"rebuild may grow; raise max_size_mb in its policy"}


# --- tools -------------------------------------------------------------------------------------------

def _run(argv: list[str], env: dict | None = None) -> subprocess.CompletedProcess:
    """Run a tool and capture its output; never raises on a non-zero exit."""
    return subprocess.run(argv, capture_output=True, text=True, check=False, env=env)


def _trivy_cache(policy_trivy: dict, work: Path) -> tuple[list[str], dict | None]:
    """trivy's cache flags and env. The baked vulnerability DB is always the one used (scanbase's,
    refreshed daily). An image with Java archives also needs trivy's Java DB, which is not baked: with
    `java_db: download` a scratch cache links the baked DB and downloads the Java DB into itself (network
    needed); with the default `skip` trivy fails on the first jar it meets -- the result is incomplete."""
    if policy_trivy.get("java_db", "skip") != "download":
        return [], None
    cache = work / "trivy-cache"
    if not cache.is_dir():  # a second trivy run in the same scan (the baseline) shares it
        cache.mkdir()
        (cache / "db").symlink_to(Path(os.environ.get("TRIVY_CACHE_DIR", "/opt/ratifyr/data/trivy")) / "db")
    return ["--cache-dir", str(cache)], {**os.environ, "TRIVY_SKIP_JAVA_DB_UPDATE": "false"}


def trivy_counts(doc: dict) -> dict:
    """Findings per severity in a trivy JSON report (misconfigurations only when they FAIL)."""
    counts: dict[str, int] = {}
    for res in doc.get("Results") or []:
        for kind in ("Vulnerabilities", "Secrets", "Misconfigurations"):
            for f in res.get(kind) or []:
                if kind == "Misconfigurations" and f.get("Status") != "FAIL":
                    continue
                counts[f.get("Severity", "UNKNOWN")] = counts.get(f.get("Severity", "UNKNOWN"), 0) + 1
    return counts


def trivy_findings(doc: dict) -> dict[str, str]:
    """The gating findings in a trivy JSON report: identity (what it is, where) -> one readable line.
    The identity leaves out the installed version, so a finding the baseline already had is the same
    finding after a rebuild moved the package to another still-affected version."""
    found: dict[str, str] = {}
    for res in doc.get("Results") or []:
        target = res.get("Target", "")
        for v in res.get("Vulnerabilities") or []:
            found[f"{v.get('VulnerabilityID')} {v.get('PkgName')}"] = (
                f"{v.get('VulnerabilityID')} {v.get('PkgName')} {v.get('InstalledVersion')} -> "
                f"{v.get('FixedVersion') or 'no fix'} ({v.get('Severity')})")
        for s in res.get("Secrets") or []:
            found[f"secret {s.get('RuleID')} {target}"] = f"secret {s.get('RuleID')} in {target} ({s.get('Severity')})"
        for m in res.get("Misconfigurations") or []:
            if m.get("Status") == "FAIL":
                found[f"{m.get('ID')} {target}"] = f"{m.get('ID')} in {target} ({m.get('Severity')})"
    return found


def _listing(lines: list[str], cap: int = 30) -> str:
    """Findings for a report cell: sorted, at most `cap`, then how many more."""
    lines = sorted(lines)
    return "; ".join(lines[:cap]) + (f"; and {len(lines) - cap} more" if len(lines) > cap else "")


def _trivy_argv(t: dict, ignore: str | None, out: Path, cache_flags: list[str], target: str, is_tar: bool) -> list[str]:
    """trivy's command line for one image under the policy's trivy section."""
    argv = ["trivy", "image", "--scanners", t.get("scanners", "vuln,secret,misconfig"), "--severity", t["severity"],
            "--timeout", t["timeout"], "--exit-code", "1", "--format", "json", "--output", str(out), "--skip-check-update"]
    argv += ["--ignore-unfixed"] if t.get("ignore_unfixed", True) else []
    argv += ["--ignorefile", ignore] if ignore else []
    # Files that are not the image's software: a tool's own known-bad test fixtures, and the SBOM files an
    # image ships about binaries trivy already scans directly (otherwise every finding counts twice).
    argv += [a for f in t.get("skip_files", []) for a in ("--skip-files", f)]
    return argv + cache_flags + (["--input", target] if is_tar else [target])


def _baseline_report(t: dict, work: Path, baseline: str) -> tuple[dict | None, str]:
    """trivy over the baseline under the same policy, once per scan (the trivy and size checks both read
    it): its report, or None and why it could not be scanned."""
    out = work / "trivy-baseline.json"
    if not out.is_file():
        cache_flags, env = _trivy_cache(t, work)
        r = _run(_trivy_argv(t, t.get("ignorefile"), out, cache_flags, baseline, False), env)
        if r.returncode not in (0, 1) or not out.is_file():
            out.unlink(missing_ok=True)
            return None, (r.stderr or r.stdout).strip()[-300:]
    return json.loads(out.read_text(encoding="utf-8")), ""


def check_trivy(target: str, is_tar: bool, policy: dict, work: Path, baseline: str | None = None) -> dict:
    """The trivy check: vulnerabilities, secrets and misconfigurations at the policy's severities.

    With a baseline (the image this build replaces, scanned with the same data and policy) it fails only
    on findings the baseline does not have: a finding both share was not caused by this build, and
    refusing the build would keep the baseline -- the same finding and older data -- in place. Those
    shared findings are reported as `open` (release.yml raises them as a warning); they clear when the
    upstream fix reaches the lock. A baseline that cannot be scanned leaves the check failing."""
    t = policy["trivy"]
    ignore = t.get("ignorefile")
    if ignore and not Path(ignore).is_file():
        return {"name": "trivy", "status": "error", "detail": f"the policy names the ignore file {ignore}, which is not mounted"}
    cache_flags, env = _trivy_cache(t, work)
    out = work / "trivy.json"
    r = _run(_trivy_argv(t, ignore, out, cache_flags, target, is_tar), env)
    if r.returncode not in (0, 1) or not out.is_file():
        return {"name": "trivy", "status": "error", "detail": (r.stderr or r.stdout).strip()[-600:]}
    doc = json.loads(out.read_text(encoding="utf-8"))
    counts, found = trivy_counts(doc), trivy_findings(doc)
    if r.returncode == 0:
        return {"name": "trivy", "status": "pass", "detail": f"none at {t['severity']}"}
    head = f"{sum(counts.values())} findings at {t['severity']}: {counts}"
    if not baseline:
        return {"name": "trivy", "status": "fail", "detail": f"{head}: {_listing(list(found.values()))}"}
    base, why = _baseline_report(t, work, baseline)
    if base is None:
        return {"name": "trivy", "status": "fail", "detail": f"{head}: {_listing(list(found.values()))}; the baseline "
                f"{baseline} could not be scanned, so none can be judged pre-existing: {why}"}
    new = sorted(set(found) - set(trivy_findings(base)))
    if new:
        return {"name": "trivy", "status": "fail",
                "detail": f"{head}; {len(new)} not in {baseline}: {_listing([found[k] for k in new])}"}
    return {"name": "trivy", "status": "pass", "open": sorted(found.values()),
            "detail": f"{head}, every one already in {baseline} (open, not caused by this build): {_listing(list(found.values()))}"}


def check_dockle(target: str, is_tar: bool, policy: dict, work: Path) -> dict:
    """The dockle check: CIS image best practices at the policy's exit level."""
    d = policy["dockle"]
    out = work / "dockle.json"
    argv = ["dockle", "--exit-code", "1", "--exit-level", d.get("exit_level", "warn"), "--timeout", d["timeout"],
            "--format", "json", "--output", str(out)]
    for f in d.get("accept_files", []):
        argv += ["--accept-file", f]
    for c in d.get("ignore", []):
        argv += ["--ignore", c]
    argv += ["--input", target] if is_tar else [target]
    r = _run(argv)
    if r.returncode not in (0, 1) or not out.is_file():
        return {"name": "dockle", "status": "error", "detail": (r.stderr or r.stdout).strip()[-600:]}
    doc = json.loads(out.read_text(encoding="utf-8"))
    gating = [f"{x.get('code')} {x.get('level')}: {x.get('title')}" for x in doc.get("details") or []
              if x.get("level") in ("FATAL", "WARN")]
    return {"name": "dockle", "status": "pass" if r.returncode == 0 else "fail",
            "detail": {"summary": doc.get("summary", {}), "fatal_and_warn": gating}}


def check_hadolint(dockerfile: str, policy: dict) -> dict:
    """The hadolint check over the image's Dockerfile at the policy's failure threshold."""
    h = policy.get("hadolint") or {}
    argv = ["hadolint", "--failure-threshold", h.get("failure_threshold", "warning"), "-f", "json"]
    for c in h.get("ignore", []):
        argv += ["--ignore", c]
    r = _run([*argv, dockerfile])
    try:
        findings = json.loads(r.stdout or "[]")
    except json.JSONDecodeError:
        return {"name": "hadolint", "status": "error", "detail": (r.stderr or r.stdout).strip()[-600:]}
    return {"name": "hadolint", "status": "pass" if r.returncode == 0 else "fail",
            "detail": [f"{f['code']} line {f['line']}: {f['message']}" for f in findings][:20] or "no findings"}


def write_sbom(target: str, is_tar: bool, out: str) -> dict:
    """Write the image's SPDX SBOM with the release syft settings."""
    if is_tar:
        with tarfile.open(target) as t:
            src = ("docker-archive:" if "manifest.json" in t.getnames() else "oci-archive:") + target
    else:
        src = "docker:" + target
    r = _run(["syft", "scan", src, "-c", str(SYFT_CONFIG), "-q", "-o", f"spdx-json={out}"])
    ok = r.returncode == 0 and Path(out).is_file()
    return {"name": "sbom", "status": "pass" if ok else "error", "detail": out if ok else (r.stderr or r.stdout).strip()[-600:]}


# --- scan --------------------------------------------------------------------------------------------

def scan(target: str, policy: dict, sbom: str | None = None, dockerfile: str | None = None,
         baseline: str | None = None) -> dict:
    """Run every check on one image (reference or tar) under a policy; the result with a summary."""
    is_tar = Path(target).is_file()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        trivy = check_trivy(target, is_tar, policy, work, baseline)  # first: the size check reads its reports
        checks = [check_size(target, is_tar, policy, work, baseline), trivy, check_dockle(target, is_tar, policy, work)]
        checks += [check_hadolint(dockerfile, policy)] if dockerfile else []
        checks += [write_sbom(target, is_tar, sbom)] if sbom else []
    failed = [c["name"] for c in checks if c["status"] == "fail"]
    errors = [c["name"] for c in checks if c["status"] == "error"]
    status = "incomplete" if errors else ("fail" if failed else "pass")
    return {"image": target, "policy": policy["image"], "checks": checks,
            "summary": {"status": status, "failed": failed, "errors": errors}}


def exit_code(result: dict) -> int:
    """0 pass, 1 a check failed, 2 a check could not run."""
    return ("pass", "fail", "incomplete").index(result["summary"]["status"])


def badge(result: dict) -> dict:
    """The scan as a shields.io endpoint badge, labelled with the policy's image: passed, the checks that
    failed, or the checks that could not run. Self-reported, like codescan's: whoever ran the scan wrote it."""
    s = result["summary"]
    message, color = {"pass": ("passed", "brightgreen"), "fail": (f"failed: {', '.join(s['failed'])}", "red"),
                      "incomplete": (f"incomplete: {', '.join(s['errors'])}", "lightgrey")}[s["status"]]
    return {"schemaVersion": 1, "label": f"imagescan {result['policy']}", "message": f"{message} · self-reported",
            "color": color}


def markdown(result: dict) -> str:
    """The result as a Markdown table for a job summary."""
    s = result["summary"]
    lines = [f"# imagescan: {result['image']} (policy {result['policy']})", "", f"Result: **{s['status']}**.", "",
             "| Check | Status | Detail |", "|---|---|---|"]
    lines += [f"| {c['name']} | {c['status']} | {str(c['detail']).replace('|', '/')} |" for c in result["checks"]]
    opened = [f for c in result["checks"] for f in c.get("open", [])]
    if opened:
        lines += ["", f"Open findings: {len(opened)}, already in the image this build replaces (fixed upstream, "
                  "not yet in this image):", ""] + [f"- {f}" for f in opened]
    lines += [line for c in result["checks"] if c.get("over_budget") for line in ("", f"Over budget: {c['over_budget']}")]
    return "\n".join(lines) + "\n"


# --- self-check (offline, no tools): `imagescan selfcheck` --------------------------------------------

def selfcheck() -> None:
    """Policy validation, the size reader on a built tar, trivy counting and exit codes; no daemon, no scanners."""
    good = {"image": "x", "max_size_mb": 1, "trivy": {"severity": "HIGH,CRITICAL", "timeout": "1m"}, "dockle": {"timeout": "1m"}}
    assert policy_problems(good) == []
    assert any("unknown key" in p for p in policy_problems({**good, "max_size": 1}))
    assert any("severity" in p for p in policy_problems({**good, "trivy": {"severity": "HIGH,SEVERE", "timeout": "1m"}}))
    assert any("java_db" in p for p in policy_problems({**good, "trivy": {**good["trivy"], "java_db": "fetch"}}))
    assert any("skip_files" in p for p in policy_problems({**good, "trivy": {**good["trivy"], "skip_files": "x/**"}}))
    assert policy_problems({**good, "trivy": {**good["trivy"], "skip_files": ["opt/x/smoke/**"]}}) == []
    for f in sorted((HOME / "policies").glob("*.json")) if (HOME / "policies").is_dir() else []:
        assert policy_problems(json.loads(f.read_text(encoding="utf-8"))) == [], f
    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp, "bad.tar")
        build_smoke_tar(bad, "4.17.20", gzip_layer=True)
        assert 0 < tar_bytes(str(bad)) < 100_000, tar_bytes(str(bad))
        assert check_size(str(bad), True, {**good, "max_size_mb": 1})["status"] == "pass"
    counts = trivy_counts({"Results": [{"Vulnerabilities": [{"Severity": "HIGH"}], "Misconfigurations": [
        {"Severity": "HIGH", "Status": "PASS"}, {"Severity": "LOW", "Status": "FAIL"}]}]})
    assert counts == {"HIGH": 1, "LOW": 1}, counts
    assert exit_code({"summary": {"status": "incomplete"}}) == 2
    for status, message, color in (("pass", "passed", "brightgreen"), ("fail", "failed: size, trivy", "red"),
                                   ("incomplete", "incomplete: dockle", "lightgrey")):
        b = badge({"policy": "x", "summary": {"status": status, "failed": ["size", "trivy"], "errors": ["dockle"]}})
        assert b == {"schemaVersion": 1, "label": "imagescan x", "message": f"{message} · self-reported", "color": color}, b
    _selfcheck_baseline()
    _selfcheck_size()
    print("imagescan selfcheck: ok")


def _selfcheck_baseline() -> None:
    """check_trivy against a baseline, with trivy stubbed: shared findings pass as open, a new one fails,
    an unscannable baseline fails, and without a baseline every finding is named."""
    def vuln(cve: str, pkg: str, ver: str) -> dict:
        """One trivy vulnerability record."""
        return {"VulnerabilityID": cve, "PkgName": pkg, "InstalledVersion": ver, "FixedVersion": "9", "Severity": "HIGH"}
    reports = {"old": [vuln("CVE-1", "tar", "7.5.22")], "same": [vuln("CVE-1", "tar", "7.5.23")],
               "worse": [vuln("CVE-1", "tar", "7.5.22"), vuln("CVE-2", "libc6", "2.39")]}
    found = trivy_findings({"Results": [{"Target": "t", "Vulnerabilities": reports["old"], "Misconfigurations": [
        {"ID": "DS001", "Status": "PASS", "Severity": "HIGH"}]}]})
    assert list(found) == ["CVE-1 tar"] and "7.5.22 -> 9" in found["CVE-1 tar"], found

    def fake_run(argv: list[str], env: dict | None = None) -> subprocess.CompletedProcess:
        """trivy stand-in: writes the named image's report; `gone` cannot be scanned."""
        if argv[-1] == "gone":
            return subprocess.CompletedProcess(argv, 2, "", "MANIFEST_UNKNOWN")
        Path(argv[argv.index("--output") + 1]).write_text(
            json.dumps({"Results": [{"Target": argv[-1], "Vulnerabilities": reports[argv[-1]]}]}), encoding="utf-8")
        return subprocess.CompletedProcess(argv, 1, "", "")
    policy = {"image": "x", "trivy": {"severity": "HIGH,CRITICAL", "timeout": "1m"}}
    with mock.patch(f"{__name__}._run", fake_run), tempfile.TemporaryDirectory() as tmp:
        def run(target: str, base: str | None) -> dict:
            """check_trivy in a fresh work directory."""
            work = Path(tmp, f"{target}-{base}")
            work.mkdir()
            return check_trivy(target, False, policy, work, base)
        same = run("same", "old")
        assert same["status"] == "pass" and same["open"] == [found["CVE-1 tar"].replace("7.5.22", "7.5.23")], same
        worse = run("worse", "old")
        assert worse["status"] == "fail" and "1 not in old: CVE-2 libc6" in worse["detail"], worse
        gone = run("same", "gone")
        assert gone["status"] == "fail" and "could not be scanned" in gone["detail"], gone
        alone = run("worse", None)
        assert alone["status"] == "fail" and "CVE-2 libc6" in alone["detail"] and "open" not in alone, alone
    md = markdown({"image": "i", "policy": "x", "summary": {"status": "pass"}, "checks": [same]})
    assert "Open findings: 1" in md and "- CVE-1 tar 7.5.23" in md, md


def _selfcheck_size() -> None:
    """check_size over budget, with the daemon and trivy stubbed: within GROWTH_TOLERANCE of the baseline it
    passes with `over_budget`; more growth, an unscannable baseline or no baseline fails."""
    mb = {"build": 1040, "old": 1000, "lean": 900}  # what the daemon and trivy measure, in MB

    def trivy_stub(argv: list[str], env: dict | None = None) -> subprocess.CompletedProcess:
        """trivy stand-in: a findings-free report carrying the named image's size; `gone` cannot be scanned."""
        if argv[-1] == "gone":
            return subprocess.CompletedProcess(argv, 2, "", "MANIFEST_UNKNOWN")
        Path(argv[argv.index("--output") + 1]).write_text(json.dumps({"Metadata": {"Size": mb[argv[-1]] * 10**6}}), encoding="utf-8")
        return subprocess.CompletedProcess(argv, 0, "", "")
    policy = {"image": "x", "max_size_mb": 1000, "trivy": {"severity": "HIGH", "timeout": "1m"}}
    with mock.patch(f"{__name__}._run", trivy_stub), mock.patch(f"{__name__}.daemon_bytes", lambda ref: mb[ref] * 10**6), \
            tempfile.TemporaryDirectory() as tmp:
        def size(base: str | None, budget: int = 1000) -> dict:
            """check_size of `build` after check_trivy, in a fresh work directory."""
            work = Path(tmp, f"{base}-{budget}")
            work.mkdir()
            check_trivy("build", False, policy, work, base)
            return check_size("build", False, {**policy, "max_size_mb": budget}, work, base)
        grew = size("old")
        assert grew["status"] == "pass" and "+40 MB over old" in grew["over_budget"], grew
        assert "Over budget: x: 1040 MB" in markdown({"image": "i", "policy": "x", "summary": {"status": "pass"}, "checks": [grew]})
        bloated = size("lean")
        assert bloated["status"] == "fail" and "+140 MB over lean, more than the 5%" in bloated["detail"], bloated
        gone = size("gone")
        assert gone["status"] == "fail" and "MANIFEST_UNKNOWN" in gone["detail"], gone
        assert size(None)["status"] == "fail"
        roomy = size("old", 2000)
        assert roomy["status"] == "pass" and "over_budget" not in roomy, roomy


# --- smoke (L1): a known-bad image tar and its clean twin, built here ----------------------------------

def build_smoke_tar(path: Path, lodash: str, gzip_layer: bool = False) -> None:
    """A one-layer docker-archive whose only package is lodash at `lodash` (4.17.20: known HIGH)."""
    import hashlib
    import io
    import platform

    def add(t: tarfile.TarFile, name: str, data: bytes) -> None:
        """Add one in-memory file to the tar with fixed metadata (reproducible)."""
        info = tarfile.TarInfo(name)
        info.size, info.mtime, info.mode = len(data), 1767225600, 0o644
        t.addfile(info, io.BytesIO(data))

    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode="w") as t:
        add(t, "app/node_modules/lodash/package.json", json.dumps({"name": "lodash", "version": lodash, "license": "MIT"}).encode())
    raw = layer.getvalue()
    diff_id = hashlib.sha256(raw).hexdigest()
    blob = gzip.compress(raw, mtime=0) if gzip_layer else raw
    arch = {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine().lower(), "amd64")
    config = json.dumps({"architecture": arch, "os": "linux", "config": {"User": "10001", "Env": ["PATH=/usr/bin"]},
                         "rootfs": {"type": "layers", "diff_ids": [f"sha256:{diff_id}"]},
                         "history": [{"created": "2026-01-01T00:00:00Z", "created_by": "imagescan smoke"}]}).encode()
    cfg = hashlib.sha256(config).hexdigest() + ".json"
    manifest = json.dumps([{"Config": cfg, "RepoTags": [f"imagescan-smoke:{lodash}"], "Layers": [f"{diff_id}/layer.tar"]}]).encode()
    with tarfile.open(path, "w") as t:
        add(t, cfg, config)
        add(t, f"{diff_id}/layer.tar", blob)
        add(t, "manifest.json", manifest)


def smoke(fixtures: Path) -> int:
    """L1 smoke: a known-bad and a clean image tar, each against its recorded expectation."""
    policy = load_policy(str(fixtures / "policy.json"))
    expect = json.loads((fixtures / "expectations.json").read_text(encoding="utf-8"))
    fail = 0
    with tempfile.TemporaryDirectory() as tmp:
        for case, want in expect["cases"].items():
            tar = Path(tmp, f"{case}.tar")
            build_smoke_tar(tar, want["lodash"])
            result = scan(str(tar), policy)
            got = (exit_code(result), result["summary"]["failed"])
            ok = got == (want["exit"], want["failed"])
            fail |= not ok
            print(f"{'ok  ' if ok else 'FAIL'} {case}: exit {got[0]} failed {got[1]} (want {want['exit']} {want['failed']})")
            if not ok:
                print(markdown(result))
    print("imagescan smoke OK" if not fail else "imagescan smoke FAILED")
    return 1 if fail else 0


# --- main --------------------------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    """imagescan's entry point: scan, notices, version, tools, selftest, selfcheck, smoke."""
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["notices"]:  # pass everything through to the shared generator
        return subprocess.call([sys.executable, "-I", str(HOME / "lib" / "notices.py"), *argv[1:]])
    ap = argparse.ArgumentParser(prog="imagescan")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan")
    sc.add_argument("target", help="image reference (needs the daemon socket) or docker save tar")
    sc.add_argument("--policy", required=True)
    sc.add_argument("--sbom", help="also write the SPDX SBOM here (release syft settings)")
    sc.add_argument("--dockerfile", help="also lint this Dockerfile with hadolint")
    sc.add_argument("--format", choices=("json", "md"), default="json")
    sc.add_argument("--out")
    sc.add_argument("--baseline", help="the published image this build replaces: trivy fails only on findings it lacks, "
                    "an over-budget size only on more than 5%% growth over it")
    sc.add_argument("--badge", help="also write the result as a shields.io endpoint badge (JSON) here")
    sm = sub.add_parser("smoke")
    sm.add_argument("dir", nargs="?", default=str(HOME / "smoke"))
    for name in ("version", "tools", "selftest", "selfcheck"):
        sub.add_parser(name)
    args = ap.parse_args(argv)
    if args.cmd == "version":
        sys.stdout.write((HOME / "manifest.json").read_text(encoding="utf-8"))
        return 0
    if args.cmd == "tools":
        sys.stdout.write((HOME / "tools.txt").read_text(encoding="utf-8"))
        return 0
    if args.cmd == "selftest":
        return subprocess.call([str(HOME / "bin" / "selftest.sh")])
    if args.cmd == "selfcheck":
        selfcheck()
        return 0
    if args.cmd == "smoke":
        return smoke(Path(args.dir))
    result = scan(args.target, load_policy(args.policy), args.sbom, args.dockerfile, args.baseline)
    text = json.dumps(result, indent=2) + "\n" if args.format == "json" else markdown(result)
    if args.badge:
        Path(args.badge).write_text(json.dumps(badge(result)) + "\n", encoding="utf-8")
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return exit_code(result)


if __name__ == "__main__":
    sys.exit(main())
