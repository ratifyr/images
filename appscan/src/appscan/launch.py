"""The start file turned into steps: `plan()` gives each process's build and start commands, environment, port
and readiness check, in dependency order. appscan never runs the app (it has none of the app's toolchains):
ratifyr runs the steps with its own wrappers, and `render_sh()` prints them as a POSIX script for CI runners
(`appscan launch`), which builds, starts each process in the background with its log, waits until each answers,
and writes targets.json and stop.sh.

`python -m appscan.launch`.
"""

from __future__ import annotations

import json
import shlex
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any, TypedDict

from .app import PLACEHOLDER, in_production, load, order

OUT_VAR = "${APPSCAN_OUT}"  # the build output folder in a rendered script, chosen when the script runs
DEFAULT_PORT_BASE = 3100
# What a placeholder_ok config name gets when the environment has none. Shaped as a URL so a value the app parses
# as one (an identity provider's instance or authority) starts it, and still a plain string anywhere else;
# `.invalid` never resolves (RFC 2606), so nothing is ever sent there.
PLACEHOLDER_VALUE = "https://appscan-placeholder.invalid/"


class Step(TypedDict):
    """One process to build, start and wait for."""
    name: str
    cwd: str
    tier: str
    primary: bool
    build: str | None
    start: str | None  # None: no server of its own here; the process `via` serves it
    env: dict[str, str]
    port: int
    url: str
    ready: dict[str, Any]
    depends_on: list[str]
    framework: str | None
    via: str | None  # the prod profile's prod_via: the process that serves this one at its own port


def url(port: int) -> str:
    """A local process's base URL, for server-to-server calls ({url:x}) and the scan."""
    return f"http://127.0.0.1:{port}"


def origin(port: int) -> str:
    """A local process's browser-facing origin ({origin:x}): where a browser opens it, as a CORS origin or
    AUTH_URL must name it."""
    return f"http://localhost:{port}"


def plan(app: Mapping[str, Any], profile: str = "prod", ports: Mapping[str, int] | None = None,
         out: str = ".appscan/out", port_base: int = DEFAULT_PORT_BASE) -> list[Step]:
    """The steps for start file `app` (checked first: AppError when it breaks a rule), in dependency order.
    `profile` dev takes a process's dev commands where it has a dev start (prod otherwise); `ports` names a
    process's port (port_base + its place in the file otherwise); each process builds into `out`/<name>. In the
    prod profile a process with prod_via starts nothing: its step has no build or start, comes after the process
    that serves it, and takes that process's port (so {url:x} and {origin:x} name the server, and its target is
    scanned there)."""
    processes = load(app)["processes"]
    given = ports or {}
    port = {name: given.get(name, port_base + i) for i, name in enumerate(processes)}
    served = {} if profile == "dev" else {n: p["prod_via"] for n, p in processes.items() if p.get("prod_via")}
    port.update({name: port[via] for name, via in served.items()})
    if served:
        processes = in_production(processes)

    def filled(text: str, name: str) -> str:
        """`text` with {port}, {out}, {url:x} and {origin:x} replaced for process `name`."""
        def one(match: Any) -> str:
            """One placeholder's value."""
            key = match.group(1)
            if key == "port":
                return str(port[name])
            if key == "out":
                return f"{out}/{name}"
            kind, other = key.split(":", 1)
            return (origin if kind == "origin" else url)(port[other])
        return PLACEHOLDER.sub(one, text)

    return [_step(name, processes[name], profile, port[name], served.get(name), filled) for name in order(processes)]


def _step(name: str, process: Mapping[str, Any], profile: str, port: int, via: str | None,
          filled: Callable[[str, str], str]) -> Step:
    """One process's step: its `profile` commands with placeholders `filled`, its env (none when it starts
    nothing: prod_via), its port and readiness check."""
    block = "dev" if profile == "dev" and "dev" in process["start"] else "prod"
    build = (process.get("build") or {}).get(block)
    start = process["start"].get(block)
    env = {k: filled(v, name) for k, v in (process.get("env") or {}).items()} if start else {}
    if start and "port_env" in process:
        env[process["port_env"]] = filled(process.get("port_format", "{port}"), name)
    ready = process.get("ready") or {}
    return Step(
        name=name, cwd=process["cwd"], tier=process["tier"], primary=bool(process.get("primary")),
        build=filled(build, name) if build else None, start=filled(start, name) if start else None, env=env,
        port=port, url=url(port), ready={"url": url(port) + ready.get("path", "/"), "status": ready.get("status")},
        depends_on=list(process.get("depends_on") or []), framework=process.get("framework"), via=via)


def targets(steps: Sequence[Step]) -> dict[str, Any]:
    """The scan targets the steps start (`appscan scan --targets`), the primary process first. A ui process is
    scanned at its browser-facing origin ({origin:x}: the one its CORS lists, AUTH_URL and saved sessions name),
    an api process at its URL; a process's `framework` goes with its target."""
    ranked = sorted(steps, key=lambda s: not s["primary"])
    return {"targets": [{"name": s["name"], "url": origin(s["port"]) if s["tier"] == "ui" else s["url"],
                         "tier": s["tier"], **({"framework": s["framework"]} if s.get("framework") else {})}
                        for s in ranked]}


def _sh(text: str) -> str:
    """`text` quoted for sh, every OUT_VAR in it left for the script to expand."""
    return f'"{OUT_VAR}"'.join(shlex.quote(part) for part in text.split(OUT_VAR))


def _config_lines(config: Iterable[Mapping[str, Any]]) -> list[str]:
    """Each config name the app needs at startup: a placeholder when it allows one and the environment has
    none, a stop with its name otherwise. Values never appear here."""
    lines = []
    for item in config:
        name = item["name"]
        if item.get("required_at_startup") and item.get("placeholder_ok"):
            lines.append(f'{name}="${{{name}:-{PLACEHOLDER_VALUE}}}"; export {name}')
        elif item.get("required_at_startup"):
            lines.append(f': "${{{name}:?is needed at startup: set it in the environment}}"; export {name}')
    return lines


_HEAD = r"""#!/bin/sh
# Written by `appscan launch` from the start file: builds and starts the app ({profile} profile), waits until each
# process answers, then writes $APPSCAN_STATE/targets.json (for `appscan scan --targets`) and
# $APPSCAN_STATE/stop.sh. Logs go to $APPSCAN_STATE/logs. Run it from the repository root.
set -eu
root=$(pwd)
# setsid makes each process the leader of a process group of its own, so stop.sh stops all it started.
detach=
if command -v setsid > /dev/null 2>&1; then detach=setsid; fi
if [ -z "${{APPSCAN_STATE:-}}" ]; then APPSCAN_STATE=.appscan; fi
if [ -z "${{APPSCAN_OUT:-}}" ]; then APPSCAN_OUT={out}; fi
case $APPSCAN_STATE in /*) ;; *) APPSCAN_STATE="$root/$APPSCAN_STATE" ;; esac
case $APPSCAN_OUT in /*) ;; *) APPSCAN_OUT="$root/$APPSCAN_OUT" ;; esac
export APPSCAN_OUT
state=$APPSCAN_STATE
mkdir -p "$state/logs" "$APPSCAN_OUT"
: > "$state/pids"
cat > "$state/stop.sh" <<'STOP'
#!/bin/sh
# Stops what `appscan launch` started: each process's whole process group (the process alone without setsid).
state=$(cd "$(dirname "$0")" && pwd)
[ -f "$state/pids" ] || exit 0
while read -r pid; do
  kill -s TERM -- "-$pid" 2>/dev/null || kill -s TERM "$pid" 2>/dev/null || true
done < "$state/pids"
rm -f "$state/pids"
STOP

fail() {{  # fail MESSAGE LOG: say why, show the end of the log, stop what started, exit 1
  echo "appscan: $1; the end of $2:" >&2
  tail -n 50 "$2" >&2 || true
  sh "$state/stop.sh"
  exit 1
}}

ready() {{  # ready NAME PID URL STATUS: wait until URL answers (with STATUS; any HTTP answer when it is empty)
  waited=0
  while :; do
    code=$(curl -s -o /dev/null -w '%{{http_code}}' --max-time 5 "$3" 2>/dev/null || true)
    if [ -n "$4" ]; then
      [ "$code" = "$4" ] && return 0
    elif [ -n "$code" ] && [ "$code" != 000 ]; then
      return 0
    fi
    kill -0 "$2" 2>/dev/null || fail "$1 exited before it answered at $3" "$state/logs/$1.log"
    [ "$waited" -lt "${{APPSCAN_READY_SECONDS:-180}}" ] || fail "$1 did not answer at $3 in time" "$state/logs/$1.log"
    sleep 2
    waited=$((waited + 2))
  done
}}
"""


def _build(step: Step) -> list[str]:
    """The lines that build one process (none when it has no build)."""
    if not step["build"]:
        return []
    name, log = step["name"], f'"$state/logs/{step["name"]}.build.log"'
    return [f"echo {shlex.quote(f'appscan: building {name}')} >&2",
            f"(cd {_sh(step['cwd'])} && sh -c {_sh(step['build'])}) > {log} 2>&1 < /dev/null"
            f" || fail {shlex.quote(f'the {name} build failed')} {log}"]


def _start(step: Step) -> list[str]:
    """The lines that start one process in the background, record its pid and wait until it answers (none
    for a process another one serves)."""
    if step["start"] is None:
        return []
    name, port = step["name"], step["port"]
    env = "".join(f" {_sh(f'{k}={v}')}" for k, v in step["env"].items())
    status = step["ready"]["status"]
    return [f"echo {shlex.quote(f'appscan: starting {name} on port {port}')} >&2",
            f"(cd {_sh(step['cwd'])} && exec $detach env --{env} sh -c {_sh(step['start'])})"
            f' > "$state/logs/{name}.log" 2>&1 < /dev/null &',
            "pid=$!",
            'echo "$pid" >> "$state/pids"',
            f"ready {shlex.quote(name)} \"$pid\" {shlex.quote(step['ready']['url'])} {shlex.quote(str(status or ''))}"]


def render_sh(steps: Sequence[Step], config: Iterable[Mapping[str, Any]] = (), out: str = ".appscan/out",
              profile: str = "prod") -> str:
    """The POSIX script that runs `steps` (plan() with out=OUT_VAR): config checks, every build, then each
    process started and waited for in order; then targets.json. `out` is the default build folder (relative to
    the repository root; APPSCAN_OUT overrides it)."""
    lines = [_HEAD.format(profile=profile, out=shlex.quote(out))]
    lines += _config_lines(config)
    for step in steps:
        lines += _build(step)
    for step in steps:
        lines += _start(step)
    lines += ["cat > \"$state/targets.json\" <<'TARGETS'", json.dumps(targets(steps)), "TARGETS",
              'echo "appscan: ready: $state/targets.json; stop with: sh $state/stop.sh" >&2', ""]
    return "\n".join(lines)


# ---- self-check ----

def _demo() -> None:
    """Self-check: the example's steps in dependency order with every placeholder filled; dev and given ports;
    a cycle refused; the rendered script quotes what it must and passes `sh -n` where sh exists."""
    import os
    import shutil
    import tempfile

    from .app import AppError, _example
    from .runner import local

    api, web = plan(_example(), out="/o")
    assert (api["name"], web["name"]) == ("api", "web"), "web depends on api"
    assert api["build"] == "dotnet publish -c Release -o /o/api" and api["start"] == "cd /o/api && dotnet Api.dll"
    assert api["env"] == {"WEB_ORIGIN": "http://localhost:3101", "ASPNETCORE_URLS": "http://127.0.0.1:3100"}, "{origin:}: the browser's"
    assert web["env"] == {"API_BASE_URL": "http://127.0.0.1:3100", "AUTH_URL": "http://localhost:3101", "HOME_DIR": "${HOME}/x",
                          "PORT": "3101"}, "{url:} server to server; a process may name its own origin"
    assert web["start"] == "npx next start -p 3101" and web["build"] == "npm run build"
    assert web["ready"] == {"url": "http://127.0.0.1:3101/", "status": None} and web["primary"]
    assert web["depends_on"] == ["api"]
    dev_api, dev_web = plan(_example(), profile="dev", ports={"web": 8080}, port_base=4000)
    assert dev_api["start"] == "dotnet run" and dev_api["build"] is None and dev_api["port"] == 4000
    assert dev_web["url"] == "http://127.0.0.1:8080" and dev_api["env"]["WEB_ORIGIN"] == "http://localhost:8080"
    assert [t["name"] for t in targets([api, web])["targets"]] == ["web", "api"], "primary first"
    assert api["framework"] is None and "framework" not in targets([api])["targets"][0], "none declared, none passed"
    nxt = _example()
    nxt["processes"]["web"]["framework"] = "next"
    assert [t.get("framework") for t in targets(plan(nxt))["targets"]] == ["next", None], "the web's own framework only"

    # prod_via: the API serves the built web app. prod starts only the API and scans the web at its port.
    via = _example()
    via["processes"]["web"].update(prod_via="api", framework="angular")
    via["processes"]["web"].pop("build")
    via["processes"]["web"]["start"].pop("prod")
    v_api, v_web = plan(via)
    assert (v_web["start"], v_web["build"], v_web["via"], v_web["port"], v_web["env"]) == (None, None, "api", 3100, {})
    assert v_api["env"]["WEB_ORIGIN"] == "http://localhost:3100" and v_api["via"] is None, "the server's own origin"
    assert targets([v_api, v_web])["targets"] == [
        {"name": "web", "url": "http://localhost:3100", "tier": "ui", "framework": "angular"},
        {"name": "api", "url": "http://127.0.0.1:3100", "tier": "api"}], "one server, both tiers"
    v_script = render_sh(plan(via, out=OUT_VAR))
    assert "starting api" in v_script and "building web" not in v_script and "starting web" not in v_script
    assert "ready web" not in v_script and v_script.count('echo "$pid" >>') == 1, "nothing started for web"
    d_api, d_web = plan(via, profile="dev")
    assert d_web["start"] == "npm run dev" and d_web["port"] == 3101 and d_web["via"] is None, "dev runs it itself"

    cyclic = _example()
    cyclic["processes"]["api"]["depends_on"] = ["web"]
    try:
        plan(cyclic)
        raise AssertionError("a cycle must be refused")
    except AppError as exc:
        assert "cycle" in str(exc), exc

    assert _sh("cd ${APPSCAN_OUT}/api && x 'y'") == "'cd '\"${APPSCAN_OUT}\"'/api && x '\"'\"'y'\"'\"''"
    app = _example()
    app["processes"]["api"]["ready"] = {"path": "/health", "status": 200}
    script = render_sh(plan(app, out=OUT_VAR), config=app["config"] + [{"name": "Db", "required_at_startup": True}])
    for want in ("""sh -c 'cd '"${APPSCAN_OUT}"'/api && dotnet Api.dll'""",
                 "AzureAd__ClientId=\"${AzureAd__ClientId:-https://appscan-placeholder.invalid/}\"; export AzureAd__ClientId",
                 ': "${Db:?is needed at startup: set it in the environment}"; export Db',
                 "ready api \"$pid\" http://127.0.0.1:3100/health 200", "ready web \"$pid\" http://127.0.0.1:3101/ ''",
                 "'HOME_DIR=${HOME}/x'", "APPSCAN_OUT=.appscan/out; fi"):
        assert want in script, want
    assert script.index("building api") < script.index("building web") < script.index("starting api")
    body = script.split("<<'TARGETS'\n")[1].split("\nTARGETS")[0]
    want_targets = [{"name": "web", "url": "http://localhost:3101", "tier": "ui"},
                    {"name": "api", "url": "http://127.0.0.1:3100", "tier": "api"}]
    assert json.loads(body)["targets"] == want_targets, "ui at its origin"
    assert "exec $detach env -- API_BASE_URL=" in script and "set -m" not in script, "own group; no option"
    sh = shutil.which("sh")
    if sh is None:
        print("launch self-check: no sh here, `sh -n` skipped")
    else:
        with tempfile.TemporaryDirectory() as work:
            path = os.path.join(work, "start.sh")
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(script)
            ran = local([sh, "-n", path], timeout=30)
            assert ran.returncode == 0, ran.stderr
    print("launch self-check: ok")


if __name__ == "__main__":
    _demo()
