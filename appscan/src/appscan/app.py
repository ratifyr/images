"""The start file (appscan.json, schema/app-1.json): loaded and checked against the published schema, then for
what a schema cannot say -- a depends_on naming no process or going round in a cycle, a {url:x} or {origin:x}
naming no process, an env name that is not a variable name, more than one primary process. `appscan check-app`
prints every problem.

{url:x} is process x's server-to-server URL (http://127.0.0.1:<port>), {origin:x} its browser-facing origin
(http://localhost:<port>: the browser opens the app there, so a CORS origin or AUTH_URL must say localhost).
Neither orders the processes (every port is chosen before any starts), so a process may name itself or one that
depends on it.

`python -m appscan.app`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from .input import problems, schema

# The placeholders a command, an env value or port_format may hold. Any other brace (a shell's ${VAR}) is
# left alone.
PLACEHOLDER = re.compile(r"\{(port|out|(?:url|origin):[^}]*)\}")
# Matched with fullmatch: `$` would also match before a final newline ("web\n").
_NAME = re.compile(r"[A-Za-z0-9_-]+")
_VARIABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")  # an environment variable's name (as port_env's schema)


class AppError(ValueError):
    """A start file that breaks its schema or its rules; the message lists every problem, one per line."""


def order(processes: Mapping[str, Any]) -> list[str]:
    """The process names in dependency order (each after everything it depends on), file order otherwise.
    Raises AppError naming the processes caught in a depends_on cycle."""
    done: list[str] = []
    pending = list(processes)
    while pending:
        ready = next((n for n in pending if set(processes[n].get("depends_on") or ()) <= set(done)), None)
        if ready is None:
            raise AppError(f"depends_on goes round in a cycle among: {', '.join(pending)}")
        done.append(ready)
        pending.remove(ready)
    return done


def _texts(process: Mapping[str, Any]) -> Iterator[str]:
    """Every string of a process that may hold a placeholder."""
    for block in ("build", "start"):
        yield from (process.get(block) or {}).values()
    yield from (process.get("env") or {}).values()
    if "port_format" in process:
        yield process["port_format"]


def _process_rules(name: str, process: Mapping[str, Any], processes: Mapping[str, Any]) -> list[str]:
    """One process's rules past the schema: its dependencies and placeholders name processes, and its env names
    are variable names (a launch script passes them to `env`, which would read '-x=1' as an option)."""
    found = [f"processes.{name}.depends_on: no process named {d!r}" for d in process.get("depends_on") or []
             if d not in processes]
    found += [f"processes.{name}.env: {k!r} is not a variable name (letters, digits and '_', not a digit first)"
              for k in process.get("env") or {} if not _VARIABLE.fullmatch(k)]
    for text in _texts(process):
        found += [f"processes.{name}: {{{m}}} names no process" for m in PLACEHOLDER.findall(text)
                  if ":" in m and m.split(":", 1)[1] not in processes]
    return found


def _rules(app: Mapping[str, Any]) -> list[str]:
    """The start file's rules past its schema."""
    processes = app["processes"]
    found = [f"processes.{n}: a process name is letters, digits, '-' and '_'" for n in processes if not _NAME.fullmatch(n)]
    for name, process in processes.items():
        found += _process_rules(name, process, processes)
    primary = [n for n, p in processes.items() if p.get("primary")]
    if len(primary) > 1:
        found.append(f"processes: more than one primary process ({', '.join(primary)}): mark one")
    if not found:
        try:
            order(processes)
        except AppError as exc:
            found.append(f"processes: {exc}")
    return found


def load(app: Any) -> dict[str, Any]:
    """The start file checked (schema, then rules). Raises AppError naming every problem."""
    root = schema("app")
    found = problems(app, root, root) or _rules(app)
    if found:
        raise AppError("\n".join(found))
    return dict(app)


def read(path: str | Path) -> dict[str, Any]:
    """The start file at `path`, loaded and checked. Raises AppError for one that is unreadable or not JSON."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise AppError(f"{path}: cannot be read ({exc.strerror})") from exc
    try:
        return load(json.loads(text))
    except json.JSONDecodeError as exc:
        raise AppError(f"{path}: not JSON ({exc.msg}, line {exc.lineno})") from exc


# ---- self-check ----

def _example() -> dict[str, Any]:
    """The design's example start file."""
    return {
        "$schema": "https://raw.githubusercontent.com/ratifyr/images/main/appscan/src/appscan/schema/app-1.json",
        "processes": {
            "api": {"cwd": "apps/api", "tier": "api", "build": {"prod": "dotnet publish -c Release -o {out}"},
                    "start": {"dev": "dotnet run", "prod": "cd {out} && dotnet Api.dll"},
                    "port_env": "ASPNETCORE_URLS", "port_format": "http://127.0.0.1:{port}",
                    "env": {"WEB_ORIGIN": "{origin:web}"}},
            "web": {"cwd": "apps/web", "tier": "ui", "primary": True, "build": {"prod": "npm run build"},
                    "start": {"dev": "npm run dev", "prod": "npx next start -p {port}"}, "port_env": "PORT",
                    "env": {"API_BASE_URL": "{url:api}", "AUTH_URL": "{origin:web}", "HOME_DIR": "${HOME}/x"},
                    "depends_on": ["api"]},
        },
        "config": [{"name": "AzureAd__ClientId", "required_at_startup": True, "placeholder_ok": True}],
        "routes": [{"path": "/orders/[id]", "access": "signed_in"}],
        "anonymous": ["/"],
    }


def _refused(app: Any) -> str:
    """The AppError message load() raises for `app` (AssertionError when it loads)."""
    try:
        load(app)
    except AppError as exc:
        return str(exc)
    raise AssertionError(f"accepted: {app!r}")


def _demo() -> None:
    """Self-check: the example loads in dependency order; every rule refuses with its reason; read()."""
    import copy
    import tempfile

    app = load(_example())
    assert order(app["processes"]) == ["api", "web"], "web depends on api"

    def changed(edit: Any) -> dict[str, Any]:
        """The example with one edit applied."""
        doc = copy.deepcopy(_example())
        edit(doc["processes"])
        return doc

    cases = [
        (lambda p: p["api"].update(depends_on=["web"]), "depends_on goes round in a cycle among: api, web"),
        (lambda p: p["web"]["env"].update(X="{url:worker}"), "processes.web: {url:worker} names no process"),
        (lambda p: p["api"].update(port_format="{origin:db}"), "processes.api: {origin:db} names no process"),
        (lambda p: p["web"]["start"].update(prod="next start {origin:}"), "processes.web: {origin:} names no process"),
        (lambda p: p["web"].update(depends_on=["db"]), "processes.web.depends_on: no process named 'db'"),
        (lambda p: p["api"]["start"].pop("prod"), "processes.api.start: missing required key 'prod'"),
        (lambda p: p["api"].update(primary=True), "more than one primary process (api, web)"),
        (lambda p: p.update({"bad name": p["api"]}), "processes.bad name: a process name is"),
        (lambda p: p["api"].update(port_env="1X"), "processes.api.port_env: must match"),
        (lambda p: p["web"]["env"].update({"-Secho X #": "1"}), "processes.web.env: '-Secho X #' is not a variable"),
        (lambda p: p["api"].update(colour="red"), "processes.api: unknown key 'colour'"),
        # A final newline passes neither a name rule nor a schema pattern.
        (lambda p: p.update({"web\n": p.pop("web")}), "a process name is letters"),
        (lambda p: p["web"]["env"].update({"A\n": "1"}), "processes.web.env: 'A\\n' is not a variable"),
        (lambda p: p["api"].update(port_env="PORT\n"), "processes.api.port_env: must match"),
        (lambda p: p["web"].update(framework="next\n"), "processes.web.framework: must match"),
    ]
    for edit, want in cases:
        assert want in _refused(changed(edit)), (want, _refused(changed(edit)))
    assert "processes: needs at least 1 entry" in _refused({"processes": {}})
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "appscan.json"
        path.write_text(json.dumps(_example()), encoding="utf-8")
        assert read(path)["processes"]["web"]["primary"] is True
        path.write_text("{", encoding="utf-8")
        for target in (path, Path(work) / "missing.json"):
            try:
                read(target)
                raise AssertionError("must refuse")
            except AppError as exc:
                assert str(target) in str(exc), exc
    print("app self-check: ok")


if __name__ == "__main__":
    _demo()
