"""One appscan scan: the input document's checks against the running app, in order, inside one deadline.

The checks, in order: routes_signed_out (the signed-out probe, probe.check_auth), routes (the production route
check, probe.check_prod_routes), lighthouse (lighthouse.run_lighthouse), ui (the responsive and brand probe,
ui_probe.measure_ui_probe, each signed-in page first followed to where it lands) and zap (zap.run_zap), last so
its active scan never writes to the app before the browser checks measure it. The route check and ZAP sign in
with each tier's default credential; Lighthouse and the UI probe open each page with its route's own saved
session (input.py).

Each check runs in a thread joined with what is left of the deadline: a check still running when it passes is
`timed_out`, the checks before it keep their results, and every process any check starts is killed at the
deadline (runner.bounded). A check's status: ok, failed (it could not measure), skipped (not asked for),
not_applicable (nothing to check) or timed_out.

Safety: active ZAP only against this machine (a loopback address, localhost, or host.docker.internal, the
Docker host). Any other host needs `allow_remote`, and is then scanned passively unless `active` is also set.

Credentials: every value is registered for masking before anything runs and the whole result is masked again
before it is returned. The CA file and the probes' header files live in 0700 temporary directories, removed in a
`finally`.

`python -m appscan.scan`.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from ratifyr_report import redaction
from ratifyr_report.sarif import make_finding_key
from ratifyr_report.scores import MEASURED

from ratifyr_report.severity import SEVERITY_ORDER

from . import input as scan_input
from . import evidence, lighthouse, probe, rows, settings, ui_probe, zap, zap_report
from . import runner as runners
from .probe import Runner
from .report import VERSION
from .routes import concrete_paths, matches_patterns, route_as_written, split_method
from .zap_plan import _exclude_regex, is_local_host, is_this_machine

CHECKS = scan_input.CHECKS
GRACE_SECONDS = 10.0  # after the deadline, what a timed-out check gets to kill its process and clean up
_SEVERITY = zap_report._SEVERITY


@dataclass
class Scan:
    """What every check reads: the loaded document, the runner, the scan id its secrets are registered under,
    and what the document says about the app, worked out once."""

    doc: dict[str, Any]
    run: Runner
    scan_id: str
    ca_bundle: str | None
    zap_active: bool
    targets: list[dict[str, Any]]  # [{name, base_url, tier, credential, framework?}]
    base: str  # the first ui target (else the first target): where pages are probed
    services: list[str]  # every other target's URL: API routes are probed there too
    pages: list[str]  # concrete GET page paths, touched ones first
    apis: list[str]  # "METHOD /path" for API and non-GET routes
    anonymous: list[str]
    seeds: list[dict[str, str]]
    touched: set[str]
    storage_state: dict[str, Any] | None  # the ui tier's default saved session
    states: dict[str, dict[str, Any]]  # each page's saved session; a page opened signed out has none
    idp_origin: str
    idp_port: int | None
    local_tls: bool  # every target and the IdP are this machine: the browsers may skip certificate checks


Executor = Callable[[Scan], "tuple[str, Any, str]"]


# ---- safety ----

def zap_mode(urls: list[str], *, active: bool, allow_remote: bool) -> str:
    """"active" or "passive" for a ZAP scan of `urls`. Raises ValueError, before any request is sent, for a
    host other than this machine without `allow_remote`."""
    remote = sorted({(urlsplit(u).hostname or "") for u in urls} - {""})
    remote = [h for h in remote if not is_this_machine(h)]
    if not remote:
        return "active"
    if not allow_remote:
        raise ValueError(f"ZAP attacks what it scans, and {', '.join(remote)} is not this machine: pass --allow-remote "
                         "for a passive scan (with --active to attack it too), or leave zap out of the checks")
    return "active" if active else "passive"


# ---- the document, worked out ----

_NOT_SECRET = {"true", "false", "null", "undefined"}
LEAF_MIN_CHARS = 8  # a string inside a stored JSON value is masked alone from this length (a token, not "dark")


JSON_DEPTH = 4  # how many levels of JSON written inside a JSON string are unwrapped


def _plain_url(text: str) -> bool:
    """Whether `text` is a bare http(s) origin (no user, path, query or fragment), so nothing in it is a
    credential: an `apiBase` of http://127.0.0.1:3101 would otherwise blank the target URL across the result.
    A URL with a path may carry a token (/reset/<token>); one that cannot be parsed counts as a secret."""
    try:
        parts = urlsplit(text)
    except ValueError:
        return False
    return (parts.scheme in ("http", "https") and bool(parts.netloc) and "@" not in parts.netloc
            and parts.path in ("", "/") and not parts.query and not parts.fragment and not any(c.isspace() for c in text))


def _decoded(text: str) -> Any:
    """`text` parsed, when it is JSON (an object, array or string); None otherwise."""
    if not text.lstrip().startswith(("{", "[", '"')):
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _json_leaves(text: str) -> list[str]:
    """Every string of LEAF_MIN_CHARS or more in `text` read as JSON, bare origins left out: a token stored as
    {"accessToken": "…"} also appears alone in output. A string that is itself JSON is unwrapped too, up to
    JSON_DEPTH levels."""
    out = []
    stack: list[tuple[Any, int]] = [(text, 0)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, (dict, list)):
            stack += [(v, depth) for v in (item.values() if isinstance(item, dict) else item)]
            continue
        if not isinstance(item, str):
            continue
        if len(item) >= LEAF_MIN_CHARS and not _plain_url(item):
            out.append(item)
        inner = _decoded(item) if depth < JSON_DEPTH else None
        if inner is not None and inner != item:
            stack.append((inner, depth + 1))
    return out


def _storage_secrets(value: str) -> list[str]:
    """One localStorage value's secrets: the value itself unless it is plainly not one (a boolean, null or a
    bare origin), and the token-like strings inside a JSON value. Fails closed: anything else is masked."""
    text = value.strip()
    if text.lower() in _NOT_SECRET or _plain_url(text):
        return []
    return list(dict.fromkeys([text, *_json_leaves(text)]))


def _state_values(state: Mapping[str, Any]) -> list[str]:
    """A storage state's secrets: every cookie value, and each localStorage value's (_storage_secrets)."""
    out = [str(c.get("value")) for c in state.get("cookies") or [] if isinstance(c, dict)]
    return out + [s for o in state.get("origins") or [] if isinstance(o, dict)
                  for i in o.get("localStorage") or [] if isinstance(i, dict) for s in _storage_secrets(str(i.get("value")))]


def _bearer_values(given: str) -> list[str]:
    """A bearer credential's values: the token alone (a 'Bearer ' written in front of it removed), the header
    value, and the text as given."""
    token = re.sub(r"(?i)^bearer\s+", "", given.strip())
    return [token, f"Bearer {token}", given]


def secret_values(doc: Mapping[str, Any]) -> list[str]:
    """Every credential value in the document: bearer tokens (bare and as the header), cookie headers and each
    cookie's value, and the storage states' secrets (_state_values). redaction skips the very short ones."""
    out: list[str] = []
    for credential in doc["credentials"]:
        if "bearer" in credential:
            out += _bearer_values(credential["bearer"])
        if "cookie" in credential:
            out += [credential["cookie"], *(p.split("=", 1)[1] for p in credential["cookie"].split(";") if "=" in p)]
        out += _state_values(credential.get("storage_state") or {})
    return list(dict.fromkeys(v.strip() for v in out if v and v.strip()))


def _credential(doc: Mapping[str, Any], tier: str) -> dict[str, str] | None:
    """The tier's default credential (its first) as a header ({kind, header_value}); a storage state alone gives
    its local cookies."""
    found = next((c for c in doc["credentials"] if c["tier"] == tier), None)
    if not found:
        return None
    if "bearer" in found:
        value = found["bearer"]
        return {"kind": "bearer", "header_value": value if value.lower().startswith("bearer ") else f"Bearer {value}"}
    cookie = found.get("cookie") or probe.cookie_header_for_app(json.dumps(found.get("storage_state") or {}))
    return {"kind": "cookie", "header_value": cookie} if cookie else None


def _excluded(path: str, exclude: list[str]) -> bool:
    """Whether `path`, as written or with its dot segments resolved, is an excluded path or under one. The one
    rule for them is ZAP's (zap_plan._exclude_regex), the one input.load validates: the seeds and the scan
    never disagree."""
    regexes = [re.compile(_exclude_regex(p)) for p in exclude]
    return any(rx.fullmatch(f"http://h{form}") for rx in regexes for form in {path, route_as_written(path)})


def _file_seed(lists: dict[str, list[Any]], route: Mapping[str, Any], page: bool) -> None:
    """Adds `route` to the seed list its source names (a page's default is launch, an API route's api)."""
    source = route["source"] or ("launch" if page else "api")
    if source in ("rule", "rule_write"):
        lists["rule"].append({"route": route["path"], "method": route["method"]})
    elif source == "api":
        lists["api"].append(f"{route['method']} {route['path']}")
    else:
        lists["spec" if source == "spec" else "launch"].append(route["path"])


def _routes(doc: Mapping[str, Any], has_ui: bool) -> tuple[list[str], list[str], list[dict[str, str]], set[str]]:
    """(page paths, API routes, seed rows, touched paths) from the document's routes, every excluded path left
    out. No page route at all, or the home page declared public with no route of its own: `/` (on a ui target)
    is a page too. No route marked touched: every route is."""
    exclude = doc["exclude"]
    pages: list[str] = []
    apis: list[str] = []
    lists: dict[str, list[Any]] = {"launch": [], "api": [], "rule": [], "spec": []}
    touched: set[str] = set()
    for route in doc["routes"]:
        paths = [p for p in concrete_paths(route["path"]) if not _excluded(p, exclude)]
        page = _is_page(route)
        pages += paths if page else []
        apis += [] if page else [f"{route['method']} {p}" for p in paths]
        touched.update(paths if route.get("touched") else [])
        _file_seed(lists, route, page)
    pages = list(dict.fromkeys(pages))
    if has_ui and "/" not in pages and (not pages or _public_home(doc)):
        pages.append("/")
    if not any("touched" in r for r in doc["routes"]):
        touched = set(pages) | {split_method(a)[1] for a in apis}
    pages.sort(key=lambda p: p not in touched)
    return pages, apis, _seeds(lists, exclude), touched


def _public_home(doc: Mapping[str, Any]) -> bool:
    """Whether `anonymous` makes the home page `/` public while no route names it (the start file's usual shape:
    signed-in routes, `anonymous: ["/"]`). The home page of a ui target is a page, so it is opened like a route's;
    any other anonymous path only says which routes are public, since a bare path may be an API endpoint."""
    return matches_patterns("/", doc["anonymous"]) and not any("/" in concrete_paths(r["path"]) for r in doc["routes"])


def _seeds(lists: dict[str, list[Any]], exclude: list[str]) -> list[dict[str, str]]:
    """The seed rows from the lists _file_seed filled, every excluded path left out; `/` when none is left."""
    seeds = [s for s in probe.seed_rows(launch_routes=lists["launch"], api_routes=lists["api"], spec_routes=lists["spec"],
                                        rules=lists["rule"]) if not _excluded(s["path"], exclude)]
    return seeds or [{"path": "/", "source": "launch"}]


def _is_page(route: Mapping[str, Any]) -> bool:
    """Whether a route is a page: a ui-tier GET. Only pages are opened in the browser, so only they pick a session."""
    return bool(route["tier"] == "ui" and route["method"] == "GET")


def _page_states(doc: Mapping[str, Any], pages: list[str]) -> tuple[dict[str, Any] | None, dict[str, dict[str, Any]]]:
    """(the ui tier's default saved session, each page's own): a page route's credential by name, none for null,
    the default when it names none. Only pages choose (an API route or a form POST on the same path never does);
    a page written by two page routes takes the first one's."""
    ui = {c.get("name"): c.get("storage_state") or None for c in doc["credentials"] if c["tier"] == "ui"}
    default = next(iter(ui.values()), None)
    chosen: dict[str, Any] = {}
    for route in filter(_is_page, doc["routes"]):
        state = default
        if "credential" in route:
            state = None if route["credential"] is None else ui.get(route["credential"])
        for path in concrete_paths(route["path"]):
            chosen.setdefault(path, state)
    return default, {p: s for p in pages if (s := chosen.get(p, default))}


def _scan(doc: dict[str, Any], run: Runner, scan_id: str, ca_bundle: str | None, zap_active: bool) -> Scan:
    """The Scan every check reads."""
    targets = [{"name": t["name"], "base_url": t["url"], "tier": t["tier"], "credential": _credential(doc, t["tier"]),
                **({"framework": t["framework"]} if "framework" in t else {})} for t in doc["targets"]]
    ui = [t for t in targets if t["tier"] == "ui"]
    base = (ui or targets)[0]["base_url"]
    pages, apis, seeds, touched = _routes(doc, bool(ui))
    anonymous = list(doc["anonymous"]) + [p for r in doc["routes"] if r["access"] == "anonymous" for p in concrete_paths(r["path"])]
    idp_origin = doc["identity"]["idp_origin"]
    idp = urlsplit(idp_origin)
    ui_state, states = _page_states(doc, pages)
    return Scan(doc=doc, run=run, scan_id=scan_id, ca_bundle=ca_bundle, zap_active=zap_active, targets=targets, base=base,
                services=[t["base_url"] for t in targets if t["base_url"] != base], pages=pages, apis=apis,
                anonymous=anonymous, seeds=seeds, touched=touched, storage_state=ui_state, states=states, idp_origin=idp_origin,
                idp_port=idp.port if idp.hostname and is_local_host(idp.hostname) else None,
                local_tls=all(map(is_this_machine, _tls_hosts(doc, targets))))


def _tls_hosts(doc: Mapping[str, Any], targets: list[dict[str, Any]]) -> list[str]:
    """Every host a browser check could send a saved session to: the targets, the IdP, and each host the saved
    sessions hold cookies or storage for (a cookie's leading dot dropped). An unreadable one is "", never local."""
    hosts = [urlsplit(t["base_url"]).hostname or "" for t in targets]
    hosts += [urlsplit(doc["identity"]["idp_origin"]).hostname or ""] if doc["identity"]["idp_origin"] else []
    for credential in doc["credentials"]:
        hosts += _state_hosts(credential.get("storage_state") or {})
    return hosts


def _state_hosts(state: Mapping[str, Any]) -> list[str]:
    """The hosts a storage state holds cookies (a leading dot dropped) or storage for; an unreadable one is ""."""
    hosts = [str(c.get("domain") or "").lstrip(".") if isinstance(c, dict) else "" for c in state.get("cookies") or []]
    return hosts + [(urlsplit(str(o.get("origin") or "")).hostname or "") if isinstance(o, dict) else ""
                    for o in state.get("origins") or []]


def _write_ca(work: str, doc: Mapping[str, Any]) -> str | None:
    """identity.ca_pem as a file in the 0700 `work` directory, for curl's --cacert; None without one."""
    pem = doc["identity"]["ca_pem"]
    if not pem:
        return None
    path = os.path.join(work, "ca.pem")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(pem)
    return path


# ---- the checks ----

def _check_routes_signed_out(s: Scan) -> tuple[str, Any, str]:
    """The signed-out probe of every page and API route."""
    record = probe.check_auth(s.run, s.scan_id, base=s.base, routes=s.pages, api_routes=s.apis, service_urls=s.services,
                              anonymous_routes=s.anonymous, idp_port=s.idp_port, ca_bundle=s.ca_bundle)
    return ("failed", record, record["feedback"]) if record.get("probe_error") else ("ok", record, "")


def _check_routes(s: Scan) -> tuple[str, Any, str]:
    """The route check: every seed on every target, signed in where the target's tier has a credential."""
    record = probe.check_prod_routes(s.run, s.scan_id, targets=s.targets, target_error="", seeds=s.seeds,
                                     ca_bundle=s.ca_bundle, unchecked=[])
    return ("ok" if record["status"] == "complete" else "failed"), record, record["reason"]


def _check_zap(s: Scan) -> tuple[str, Any, str]:
    """The ZAP scan, active or passive (zap_mode)."""
    block = s.doc["settings"].get("zap") or {}
    record = zap.run_zap(s.run, s.scan_id, targets=s.targets, seeds=s.seeds, filters=list(block.get("filters") or []),
                         safe_methods_only=bool(block.get("safe_methods_only")) or not s.zap_active,
                         active=s.zap_active, exclude=s.doc["exclude"])
    mode = "" if s.zap_active else "passive scan: the target is not this machine and --active was not given"
    reason = "; ".join(r for r in (record["reason"], mode) if r)
    return ("ok" if record["status"] == "complete" else "failed"), record, reason


def _browser_routes(s: Scan) -> tuple[list[str], dict[str, dict[str, Any]]]:
    """The pages a browser check opens (lighthouse_routes' rule: every page with a default saved session, else
    the anonymous ones when there is an IdP, else every page not declared signed in) and each one's own saved
    session (none: signed out)."""
    signed_in = {p for r in s.doc["routes"] if _is_page(r) and r.get("access") in ("signed_in", "roles")
                 for p in concrete_paths(r["path"])}
    routes = lighthouse.lighthouse_routes(s.pages, s.anonymous, "saved" if s.storage_state else None, s.idp_origin,
                                          signed_in)
    return routes, {r: s.states[r] for r in routes if r in s.states}


def _check_lighthouse(s: Scan) -> tuple[str, Any, str]:
    """Lighthouse over the pages; no readable report anywhere is a check that could not measure."""
    routes, states = _browser_routes(s)
    record = lighthouse.run_lighthouse(s.run, base=s.base, routes=routes, storage_states=states,
                                       idp_origin=s.idp_origin, scan_id=s.scan_id, ignore_tls_errors=s.local_tls)
    if record is None:
        return "failed", None, "no route produced a readable Lighthouse report"
    record["boot"] = "production"
    return "ok", record, ""


def _check_ui(s: Scan) -> tuple[str, Any, str]:
    """The responsive and brand probe over the pages, each signed-in one under the path it lands on (its own path
    when it lands on an excluded one, which the probe then never opens)."""
    routes, states = _browser_routes(s)
    landed = ui_probe.landed_routes(s.run, s.scan_id, base=s.base, routes=routes, storage_states=states, public=s.anonymous,
                                    ignore_tls_errors=s.local_tls)
    landed = {route: path for route, path in landed.items() if not _excluded(path, s.doc["exclude"])}
    record = ui_probe.measure_ui_probe(s.run, s.scan_id, base=s.base, routes=routes, storage_states=states, landed=landed,
                                       touched=s.touched, design=s.doc["design"], ignore_tls_errors=s.local_tls)
    return ("failed" if record["status"] == "not_measured" else "ok"), record, record["reason"]


EXECUTORS: dict[str, Executor] = {"routes_signed_out": _check_routes_signed_out, "routes": _check_routes,
                                  "zap": _check_zap, "lighthouse": _check_lighthouse, "ui": _check_ui}


def _not_applicable(check: str, s: Scan) -> str:
    """Why `check` has nothing to check here, or ""."""
    if check in ("lighthouse", "ui") and not any(t["tier"] == "ui" for t in s.targets):
        return "no ui target"
    if check in ("lighthouse", "ui") and not _browser_routes(s)[0]:
        return "no page to open: the sign-in pages have no saved session and no page is anonymous"
    guarded = [p for p in [*s.pages, *(split_method(a)[1] for a in s.apis)] if not matches_patterns(p, s.anonymous)]
    if check == "routes_signed_out" and (not s.doc["routes"] or not guarded):
        return "no route that needs sign-in was given (routes, anonymous)"
    return ""


def _one(check: str, s: Scan, executors: Mapping[str, Executor], end: float,
         hung: list[threading.Thread]) -> tuple[dict[str, Any], Any]:
    """One check's entry {status, reason, duration_ms} and record (None unless it ran). A check still running at
    `end` is timed_out and its thread joins `hung`."""
    started = time.monotonic()

    def entry(status: str, reason: str = "", record: Any = None) -> tuple[dict[str, Any], Any]:
        """The check's entry and record."""
        return {"status": status, "reason": reason, "duration_ms": round((time.monotonic() - started) * 1000)}, record

    if check not in s.doc["checks"]:
        return entry("skipped", "not asked for")
    if why := _not_applicable(check, s):
        return entry("not_applicable", why)
    if end <= started:
        return entry("timed_out", "the scan deadline passed before it started")
    box: dict[str, Any] = {}

    def work() -> None:
        """Runs the check, keeping its outcome or its error."""
        try:
            box["out"] = executors[check](s)
        except Exception as exc:  # noqa: BLE001 -- a check's fault is a measurement gap, never a crash
            box["error"] = exc

    thread = threading.Thread(target=work, name=f"appscan-{check}", daemon=True)
    thread.start()
    thread.join(end - started)
    if thread.is_alive():
        hung.append(thread)
        return entry("timed_out", "still running at the scan deadline")
    if "error" in box:
        return entry("failed", f"the check errored: {box['error']}")
    status, record, reason = box["out"]
    return entry(status, reason, record)


# ---- the result ----

def _finding(tool: str, rule_id: str, severity: str, title: str, *, method: str = "", url: str = "",
             gating: bool = True, fix: str = "") -> dict[str, Any]:
    """One finding of the result: what, where (method and URL), whether it gates, and what to do."""
    where = f"{method} {urlsplit(url).path or url}".strip()
    return {"tool": tool, "rule_id": rule_id, "severity": severity, "title": title, "method": method, "url": url,
            "gating": gating, "fix": fix, "finding_key": make_finding_key(tool, rule_id, where)}


def _zap_findings(record: dict[str, Any] | None) -> list[dict[str, Any]]:
    """One finding per ZAP alert per (method, path); Medium and High gate when the scan completed."""
    if not record:
        return []
    gating = {id(a) for a in zap_report.blocking(record)}  # type: ignore[arg-type]
    return [_finding("zap", alert["rule_id"], _SEVERITY[alert["risk"]], alert["name"], method=method,
                     url=instances[0]["url"] if instances else path, gating=id(alert) in gating, fix=alert["solution"])
            for alert in record.get("alerts") or [] for (method, path), instances in zap_report.by_path(alert)]


_SIGN_IN_FIX = ("Enforce sign-in centrally (a fallback policy, a proxy or a route guard): a route answers 401/403 or "
                "redirects to the identity provider before its handler runs, and a public route never errors.")
_ROUTE_FIX = "Make the route work in the built app: no 5xx, no hang, no redirect loop, and no 404 for a route that must exist."


def _route_findings(auth: dict[str, Any] | None, prod: dict[str, Any] | None) -> list[dict[str, Any]]:
    """The signed-out probe's violations and errors (or that it proved nothing protected) and the route check's
    blocking rows."""
    return _signed_out_findings(auth) + _route_check_findings(prod)


def _signed_out_findings(auth: dict[str, Any] | None) -> list[dict[str, Any]]:
    """The signed-out probe's violations and errors, or that it proved nothing protected; none when it failed."""
    if not auth or auth.get("probe_error"):
        return []
    bad = [v for v in auth.get("verdicts") or [] if v["verdict"] in ("violation", "error")]
    out = [_finding("routes_signed_out", f"{v['verdict']}-signed-out", "high", probe._violation_line(v),
                    method=v["method"], url=v["url"], fix=_SIGN_IN_FIX) for v in bad]
    if not bad and not auth.get("passed"):
        out.append(_finding("routes_signed_out", "nothing-proven-protected", "medium",
                            "No route was proven protected signed out", fix=_SIGN_IN_FIX))
    return out


def _route_check_findings(prod: dict[str, Any] | None) -> list[dict[str, Any]]:
    """The route check's blocking rows, each saying how the route failed."""
    out = []
    for r in (prod or {}).get("rows") or []:
        if r["verdict"] in probe.BLOCKING:
            how = ("answered 404 on every tier" if r["verdict"] == "missing"
                   else probe.route_failure(int(r.get("status") or 0), str(r.get("final") or "")))
            how += " (requested signed out)" if probe.signed_out(r) else ""
            out.append(_finding("routes", f"route-{r['verdict']}", "high", f"{r['path']} {how}", method="GET",
                                url=f"{r['origin']}{r['path']}", fix=_ROUTE_FIX))
    return out


def _browser_findings(s: Scan, light: dict[str, Any] | None, ui: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Lighthouse's blocking audits and score floors (lighthouse_below, which also records the advisory audits)
    and the UI probe's blocking findings."""
    out = []
    if light:
        below = lighthouse.lighthouse_below(light, s.touched)
        out += [_finding("lighthouse", f"lighthouse/{a['id']}", "medium", f"{a.get('title') or a['id']}",
                         url=f"{s.base}{a.get('route', '/')}", fix="Fix the audit Lighthouse names on this page.")
                for a in lighthouse.blocking_audits(light.get("failing_audits") or [], s.touched)]
        out += [_finding("lighthouse", "lighthouse/score-floor", "medium", f"Lighthouse {line}", url=s.base,
                         fix="Raise the score above its floor.") for line in below if not line.startswith("blocking audit")]
    for f in (ui or {}).get("blocking") or []:
        out.append(_finding("ui", f"ui/{f.get('check')}", "medium", f"{f.get('message')} ({f.get('viewport')})",
                            url=f"{s.base}{f.get('route') or '/'}", fix=str(f.get("fix") or "")))
    return out


def _result(s: Scan, checks: dict[str, Any], records: dict[str, Any], now: datetime) -> dict[str, Any]:
    """The result document: the five records in ratifyr's shapes, the findings, and the summary."""
    result: dict[str, Any] = {
        "schema_version": 1, "appscan_version": VERSION, "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "targets": [{"name": t["name"], "url": t["url"], "tier": t["tier"]} for t in s.doc["targets"]], "checks": checks,
        "auth_check": records["routes_signed_out"], "prod_routes": records["routes"], "zap": records["zap"],
        "lighthouse": records["lighthouse"], "ui_probe": records["ui"],
    }
    result["findings"] = (_route_findings(records["routes_signed_out"], records["routes"]) + _zap_findings(records["zap"])
                          + _browser_findings(s, records["lighthouse"], records["ui"]))
    result["summary"] = _summary(result, rows.app_scan_weights())
    return result


def _summary(result: Mapping[str, Any], weights: Mapping[str, float]) -> dict[str, Any]:
    """The result's summary: gating findings, degraded checks, and the App Scan score and legs under `weights`."""
    category = rows.app_scan_category(result, weights)
    return {
        "gating": sum(1 for f in result["findings"] if f["gating"]),
        "degraded": _degraded(result["checks"]),
        "score": category["score"],
        "legs": {r["key"]: r["score"] if r["status"] == MEASURED else None for r in category["rows"]},
        "weights": weights,
    }


def _degraded(checks: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """The checks that failed or timed out: the result is incomplete."""
    return [c for c, e in checks.items() if e["status"] in ("failed", "timed_out")]


# The fields appscan fills from its own closed vocabularies, its settings or the input's route list: no request
# or response value lands in one, so masking them protects nothing and only breaks the gates that read them (a
# session cookie "High" turned every High ZAP alert's risk into <redacted>, and it stopped blocking).
_CLOSED_KEYS = frozenset({"risk", "confidence", "severity", "verdict", "status", "boot", "tier", "method", "tool", "passes",
                          "source", "rule_id", "finding_key", "id", "check", "route", "viewport", "degraded",
                          "unchecked_tiers", "appscan_version", "generated_at"})
# The values each field a gate reads may hold. Any other value fails its check closed (mask_result).
_VOCABULARY: dict[str, frozenset[str]] = {
    "risk": frozenset(zap_report._RISK_RANK),
    "verdict": frozenset(evidence.PROBE_VERDICTS) | frozenset(evidence.ROUTE_VERDICTS),
    "status": frozenset({"ok", "failed", "timed_out", "skipped", "not_applicable", "complete", "incomplete",
                         *evidence.UI_PROBE_VERDICTS}),
    "severity": frozenset({*SEVERITY_ORDER, "blocking", "advisory"}),
}
_RECORD_CHECKS = {"auth_check": "routes_signed_out", "prod_routes": "routes", "zap": "zap", "lighthouse": "lighthouse",
                  "ui_probe": "ui"}
_CHECK_RECORDS = {c: k for k, c in _RECORD_CHECKS.items()}


def mask_result(result: Mapping[str, Any], values: Iterable[str]) -> dict[str, Any]:
    """`result` with every one of `values` (the credentials, secret_values) masked in its free text, and its
    closed fields (_CLOSED_KEYS) as they are. A field a gate reads (_VOCABULARY) holding any other value fails
    its check closed, as a check that errored: status failed with the reason, no record and no findings, so
    nothing reads its record as measured; the summary is worked out again. The one masking of a result:
    scan.run's, and ratifyr's of the result it receives."""
    values = list(values)
    unknown: dict[str, str] = {}  # check -> the first field that held a value outside its vocabulary

    def walk(value: Any, key: str | None, check: str | None) -> Any:
        """`value` masked; a field's key is its dict key, a list's items keep their list's key."""
        if isinstance(value, dict):
            return {k: walk(v, k, check) for k, v in value.items()}
        if isinstance(value, list):
            return [walk(v, key, check) for v in value]
        if not isinstance(value, str):
            return value
        known = key not in _VOCABULARY or value in _VOCABULARY[key]
        if not known and check:
            unknown.setdefault(check, key or "")
        return value if key in _CLOSED_KEYS and known else redaction.mask_known(value, values)

    out: dict[str, Any] = {}
    for key, value in result.items():
        if key == "findings":
            out[key] = [walk(f, None, f.get("tool")) for f in value]
        elif key == "checks":
            out[key] = {c: walk(e, None, c) for c, e in value.items()}
        else:
            out[key] = walk(value, key, _RECORD_CHECKS.get(key))
    for check, key in unknown.items():
        out["checks"][check] = {**out["checks"].get(check, {}), "status": "failed",
                                "reason": f"the {check} result holds a {key} value outside its vocabulary, so no gate may read it"}
        if check in _CHECK_RECORDS:
            out[_CHECK_RECORDS[check]] = None
    if unknown:
        out["findings"] = [f for f in out["findings"] if f.get("tool") not in unknown]
        out["summary"] = _summary(out, out["summary"].get("weights") or rows.app_scan_weights())
    return out


def run(doc: Any, *, progress: Callable[[dict[str, Any]], None] | None = None, runner: Runner | None = None,
        executors: Mapping[str, Executor] | None = None, active: bool = False, allow_remote: bool = False,
        deadline_seconds: float | None = None, now: datetime | None = None) -> dict[str, Any]:
    """Scan with the input document `doc` and return the result. `progress` gets one event per check, then the
    done event. Raises input.InputError for a document that does not load and ValueError for a ZAP scan this
    machine may not run (zap_mode), both before any request is sent."""
    loaded = scan_input.load(doc)
    zap_active = "zap" not in loaded["checks"] or zap_mode(
        [t["url"] for t in loaded["targets"]], active=active, allow_remote=allow_remote) == "active"
    scan_id = uuid.uuid4().hex
    redaction.register_secrets(scan_id, *secret_values(loaded))
    settings.bind(scan_input.settings_view(loaded))
    end = time.monotonic() + (deadline_seconds if deadline_seconds is not None else scan_input.deadline_seconds(loaded))
    work = tempfile.mkdtemp(prefix="appscan-scan-")  # 0700: the CA file
    hung: list[threading.Thread] = []
    try:
        s = _scan(loaded, runners.bounded(runner or runners.local, end), scan_id, _write_ca(work, loaded), zap_active)
        checks: dict[str, Any] = {}
        records: dict[str, Any] = {}
        for check in CHECKS:
            checks[check], records[check] = _one(check, s, executors or EXECUTORS, end, hung)
            if progress:
                progress({"event": "check", "check": check, "status": checks[check]["status"],
                          "duration_ms": checks[check]["duration_ms"]})
        result = mask_result(_result(s, checks, records, now or datetime.now(timezone.utc)), redaction.secrets_for(scan_id))
        if progress:
            progress({"event": "done", "gating": result["summary"]["gating"], "score": result["summary"]["score"]})
        return dict(result)
    finally:
        for thread in hung:
            thread.join(GRACE_SECONDS)
        settings.bind(None)
        redaction.forget_secrets(scan_id)
        shutil.rmtree(work, ignore_errors=True)


def exit_code(result: Mapping[str, Any], score_floor: int | None = None) -> int:
    """2 when a check failed or timed out (the result is incomplete); 1 for a gating finding, or a score below
    `score_floor` (or unmeasured, with a floor); else 0."""
    summary = result["summary"]
    if summary["degraded"]:
        return 2
    below = score_floor is not None and (summary["score"] is None or summary["score"] < score_floor)
    return 1 if summary["gating"] or below else 0


# ---- self-check ----

_BEARER_VALUE = "planted-bearer-aaaa"
_COOKIE_VALUE = "planted-cookie-aaaa"
_STATE_VALUE = "planted-state-aaaa"
_PLANTED = (_BEARER_VALUE, _COOKIE_VALUE, _STATE_VALUE)
_DEMO_NOW = datetime(2026, 12, 21, 9, 30, tzinfo=timezone.utc)


def _demo_doc(**over: Any) -> dict[str, Any]:
    """A two-tier app with a signed-in page, a public page, a write API, and a credential per tier."""
    state = {"cookies": [{"name": "session", "value": _COOKIE_VALUE, "domain": "127.0.0.1"}],
             "origins": [{"origin": "http://127.0.0.1:3100", "localStorage": [{"name": "t", "value": _STATE_VALUE}]}]}
    return {"schema_version": 1,
            "targets": [{"name": "web", "url": "http://127.0.0.1:3100", "tier": "ui", "framework": "next"},
                        {"name": "api", "url": "http://127.0.0.1:3101", "tier": "api"}],
            "routes": [{"path": "/notes/[id]", "access": "signed_in"}, {"path": "/about", "access": "anonymous"},
                       {"path": "/api/notes", "tier": "api", "method": "POST", "source": "rule"}],
            "identity": {"ca_pem": "demo certificate"},
            "credentials": [{"tier": "ui", "cookie": f"session={_COOKIE_VALUE}", "storage_state": state},
                            {"tier": "api", "bearer": _BEARER_VALUE}],
            **over}


def _leaky(violation: bool = False) -> dict[str, Executor]:
    """Stand-in executors whose records carry every planted value; with `violation`, the signed-out probe finds
    a route answering signed out (a gating finding)."""
    leak = " ".join(_PLANTED)

    def auth(s: Scan) -> tuple[str, Any, str]:
        """A signed-out probe record."""
        verdict = {"route": "/notes/1", "url": f"{s.base}/notes/1?k={_BEARER_VALUE}", "method": "GET", "status": 200 if violation else 401,
                   "final_url": f"{s.base}/notes/1", "allowlisted": False, "verdict": "violation" if violation else "protected", "origin": "ui"}
        return "ok", {"spa_shell": False, "probed": 1, "dropped_over_cap": 0, "anonymous_routes": [], "verdicts": [verdict],
                      "passed": not violation, "feedback": f"probed {leak}"}, ""

    def routes(s: Scan) -> tuple[str, Any, str]:
        """A clean route check record."""
        return "ok", {"status": "complete", "boot": "production", "probed": 1, "over_cap": 0, "passed": True, "unchecked_tiers": [],
                      "reason": "", "rows": [{"origin": s.base, "tier": "ui", "path": "/", "source": "launch", "status": 200,
                                              "final": f"{s.base}/{_COOKIE_VALUE}", "verdict": "ok"}]}, ""

    def scan_zap(s: Scan) -> tuple[str, Any, str]:
        """A complete ZAP record with one Low alert naming every planted value."""
        alert = {"rule_id": "10010", "name": f"Cookie without HttpOnly {leak}", "risk": "Low", "confidence": "Medium", "cwe": None,
                 "solution": leak, "instances": [{"method": "GET", "url": f"{s.base}/?c={_COOKIE_VALUE}", "path": "/", "param": "session",
                                                  "attack": "", "evidence": f"Set-Cookie: session={_COOKIE_VALUE}"}]}
        return "ok", {"status": "complete", "boot": "production", "passes": ["anonymous", "signed-in"], "alerts": [alert],
                      "filtered": [], "elapsed": 1, "reason": "", "targets": [], "seed_count": 1, "mapped": None, "unseen": None}, ""

    def light(s: Scan) -> tuple[str, Any, str]:
        """A Lighthouse record."""
        return "ok", {"performance": 90, "accessibility": 96, "per_route": {}, "failing_audits": [],
                      "not_measured": [{"route": "/x", "reason": leak}]}, ""

    def ui(s: Scan) -> tuple[str, Any, str]:
        """A passing UI probe record."""
        return "ok", {"status": "passed", "reason": "", "blocking": [], "advisory": [], "viewports": [], "screenshots": [],
                      "errors": [leak], "routes_checked": 1, "over_cap": 0, "notices": []}, ""

    return {"routes_signed_out": auth, "routes": routes, "zap": scan_zap, "lighthouse": light, "ui": ui}


def _outputs(result: dict[str, Any], lines: list[str]) -> str:
    """Everything a scan writes: the result JSON, Markdown, SARIF, the page and the progress lines."""
    from . import report

    return "\n".join([json.dumps(result), report.markdown(result), json.dumps(report.sarif(result)),
                      report.report_html(result, project="demo", now=_DEMO_NOW), *lines])


def _demo_runs() -> None:
    """Progress lines, one per check then done; exit 0 clean; exit 1 on a gating verdict; no planted value in any
    output."""
    lines: list[str] = []
    clean = run(_demo_doc(), executors=_leaky(), progress=lambda e: lines.append(json.dumps(e)), now=_DEMO_NOW)
    events = [json.loads(line) for line in lines]
    assert [e.get("check") for e in events] == [*CHECKS, None] and events[-1]["event"] == "done", events
    assert all(e["status"] == "ok" and isinstance(e["duration_ms"], int) for e in events[:-1]), events
    assert events[-1] == {"event": "done", "gating": 0, "score": clean["summary"]["score"]}, events
    assert exit_code(clean) == 0 and clean["summary"]["degraded"] == [] and clean["generated_at"] == "2026-12-21T09:30:00Z"
    assert clean["schema_version"] == 1 and clean["appscan_version"] == VERSION and len(clean["findings"]) == 1, clean["findings"]
    assert clean["summary"]["legs"] == {"route_security": 100, "accessibility": 96, "dast": 100, "performance": 90}, clean["summary"]
    assert exit_code(clean, score_floor=99) == 1 and exit_code(clean, score_floor=90) == 0
    _demo_blocked(clean, lines)


def _demo_blocked(clean: dict[str, Any], lines: list[str]) -> None:
    """Exit 1 on a gating verdict; no planted value in any output of the clean or the blocked run."""
    lines.clear()
    blocked = run(_demo_doc(), executors=_leaky(violation=True), progress=lambda e: lines.append(json.dumps(e)), now=_DEMO_NOW)
    assert exit_code(blocked) == 1 and blocked["summary"]["gating"] == 1, blocked["summary"]
    assert blocked["findings"][0]["rule_id"] == "violation-signed-out" and blocked["findings"][0]["gating"], blocked["findings"]
    for result in (clean, blocked):
        everything = _outputs(result, lines)
        assert "<redacted>" in everything and not any(v in everything for v in _PLANTED), [v for v in _PLANTED if v in everything]


def _demo_broken() -> None:
    """A check that raises is failed with its (masked) reason, and the scan exits 2."""
    def boom(s: Scan) -> tuple[str, Any, str]:
        """An executor that raises, naming a credential."""
        raise RuntimeError(f"broken near {_BEARER_VALUE}")

    broken = run(_demo_doc(), executors={**_leaky(), "zap": boom}, now=_DEMO_NOW)
    assert broken["checks"]["zap"]["status"] == "failed" and broken["checks"]["zap"]["reason"] == "the check errored: broken near <redacted>"
    assert exit_code(broken) == 2 and broken["summary"]["degraded"] == ["zap"] and broken["zap"] is None, broken["summary"]


def _demo_deadline() -> None:
    """The third check hangs: the first two keep their results, the third is timed_out, the rest never start,
    exit 2."""
    from unittest import mock

    release = threading.Event()

    def hang(s: Scan) -> tuple[str, Any, str]:
        """A check that outlives the deadline."""
        release.wait(30)
        return "ok", None, ""

    started = time.monotonic()
    with mock.patch(f"{__name__}.GRACE_SECONDS", 0.1):
        late = run(_demo_doc(), executors={**_leaky(), "lighthouse": hang}, deadline_seconds=1.5, now=_DEMO_NOW)
    release.set()
    assert time.monotonic() - started < 10, "the deadline held"
    statuses = {c: e["status"] for c, e in late["checks"].items()}
    assert statuses == {"routes_signed_out": "ok", "routes": "ok", "lighthouse": "timed_out", "ui": "timed_out", "zap": "timed_out"}, statuses
    assert late["auth_check"] is not None and late["prod_routes"] is not None and late["lighthouse"] is None and late["zap"] is None
    assert "before it started" in late["checks"]["zap"]["reason"] and exit_code(late) == 2


def _demo_overrides() -> None:
    """settings.overrides hold for their own scan only: a check reads them, the next scan and the CLI do not."""
    seen: list[int] = []

    def reads(s: Scan) -> tuple[str, Any, str]:
        """Records the route cap this scan reads."""
        seen.append(settings.E2E_ROUTES_MAX)
        return "ok", None, ""

    run(_demo_doc(checks=["ui"], settings={"overrides": {"E2E_ROUTES_MAX": "3"}}), executors={"ui": reads})
    run(_demo_doc(checks=["ui"]), executors={"ui": reads})
    assert seen == [3, settings.defaults()["E2E_ROUTES_MAX"]] and settings._TABLE._bound is None, seen


def _demo_safety() -> None:
    """Active ZAP only on this machine; a remote host refused without allow_remote (before any check runs),
    passive with it unless active."""
    for url in ("http://localhost:3000", "http://127.0.0.2:3000", "http://[::1]:3000", "http://host.docker.internal:3000",
                "http://0.0.0.0:3000"):
        assert zap_mode([url], active=False, allow_remote=False) == "active", url
    ran: list[str] = []

    def spy(s: Scan) -> tuple[str, Any, str]:
        """Records that it ran, and in which mode."""
        ran.append("active" if s.zap_active else "passive")
        return "ok", None, ""

    remote = _demo_doc(targets=[{"url": "https://staging.example.com"}], credentials=[], checks=["zap"])
    try:
        run(remote, executors={"zap": spy})
        raise AssertionError("a remote active scan must be refused")
    except ValueError as exc:
        assert "staging.example.com is not this machine" in str(exc) and "--allow-remote" in str(exc), exc
    assert ran == [], "refused before anything ran"
    run(remote, executors={"zap": spy}, allow_remote=True)
    run(remote, executors={"zap": spy}, allow_remote=True, active=True)
    assert ran == ["passive", "active"], ran
    run({**remote, "checks": ["routes"]}, executors={"routes": spy})  # no ZAP: no refusal
    assert zap_mode(["http://10.0.0.5", "http://127.0.0.1"], active=False, allow_remote=True) == "passive"


def _demo_routes() -> None:
    """The document worked out: concrete paths, API and write routes, seeds, excludes, touched, the defaults."""
    doc = scan_input.load(_demo_doc(exclude=["/admin/**"], routes=[
        {"path": "/notes/[id]", "touched": True}, {"path": "/about", "access": "anonymous"}, {"path": "/admin/users"},
        {"path": "/api/notes", "tier": "api", "method": "POST", "source": "rule"}, {"path": "/api/items/{id}", "tier": "api"},
        {"path": "/x", "source": "spec"}]))
    s = _scan(doc, runners.local, "s", None, True)
    assert s.pages == ["/notes/1", "/about", "/x"] and s.touched == {"/notes/1"}, (s.pages, s.touched)
    assert s.apis == ["POST /api/notes", "GET /api/items/1"] and s.anonymous == ["/about"], (s.apis, s.anonymous)
    assert {x["path"]: x["source"] for x in s.seeds} == {"/about": "launch", "/api/items/1": "param", "/notes/1": "param",
                                                         "/x": "spec", "/api/notes": "rule_write"}, s.seeds
    assert s.base == "http://127.0.0.1:3100" and s.services == ["http://127.0.0.1:3101"], (s.base, s.services)
    assert s.targets[1]["credential"] == {"kind": "bearer", "header_value": f"Bearer {_BEARER_VALUE}"}, s.targets
    assert s.storage_state is not None and s.idp_port is None and set(s.states) == {"/notes/1", "/about", "/x"}
    bare = _scan(scan_input.load({"schema_version": 1, "targets": [{"url": "http://127.0.0.1:3000"}],
                                  "identity": {"idp_origin": "https://localhost:9400"},
                                  "credentials": [{"storage_state": {"cookies": [{"name": "a", "value": "bbbb", "domain": "localhost"}]}}]}),
                 runners.local, "s", None, True)
    assert bare.pages == ["/"] and bare.seeds == [{"path": "/", "source": "launch"}] and bare.touched == {"/"}, bare
    assert bare.targets[0]["credential"] == {"kind": "cookie", "header_value": "a=bbbb"} and bare.idp_port == 9400
    assert _not_applicable("routes_signed_out", bare) and not _not_applicable("routes_signed_out", s)
    assert not _not_applicable("lighthouse", bare), "a saved session: its pages open"
    assert s.local_tls and bare.local_tls, "loopback targets and IdP: the browsers may skip certificate checks"


def _demo_gaps() -> None:
    """Nothing to check: no ui target, or an IdP with no saved session and no anonymous page."""
    locked = _scan(scan_input.load({"schema_version": 1, "targets": [{"url": "http://127.0.0.1:3000"}],
                                    "identity": {"idp_origin": "https://localhost:9400"}}), runners.local, "s", None, True)
    assert _not_applicable("ui", locked).startswith("no page to open"), "never a failed check"
    # No IdP and no saved session, every page declared signed in: signed out, nothing to open (the app's sign-in
    # redirect may leave the site), so not applicable rather than a failed or incomplete check.
    gated = _scan(scan_input.load({"schema_version": 1, "targets": [{"url": "http://127.0.0.1:3000"}], "anonymous": [],
                                   "routes": [{"path": "/", "method": "GET", "tier": "ui", "access": "signed_in"}]}),
                  runners.local, "s", None, True)
    assert _not_applicable("lighthouse", gated).startswith("no page to open"), _browser_routes(gated)
    assert _not_applicable("ui", gated).startswith("no page to open")
    opened = _scan(scan_input.load({"schema_version": 1, "targets": [{"url": "http://127.0.0.1:3000"}], "anonymous": ["/"],
                                    "routes": [{"path": "/", "method": "GET", "tier": "ui", "access": "signed_in"},
                                               {"path": "/about", "method": "GET", "tier": "ui"}]}),
                   runners.local, "s", None, True)
    assert _browser_routes(opened)[0] == ["/", "/about"], "anonymous, or no access given: opened"
    _demo_public_home()
    api_only =_scan(scan_input.load({"schema_version": 1, "targets": [{"url": "http://127.0.0.1:3000", "tier": "api"}]}),
                     runners.local, "s", None, True)
    assert _not_applicable("lighthouse", api_only) == "no ui target" and api_only.pages == []


def _demo_public_home() -> None:
    """The start file's shape (signed-in routes, `anonymous: ["/"]`) signed out behind an IdP: the home page is
    opened and probed; a route of its own on `/` or an anonymous path other than `/` adds nothing."""
    def scan(anonymous: list[str], extra: list[dict[str, Any]] | None = None) -> Scan:
        return _scan(scan_input.load({"schema_version": 1, "targets": [{"url": "http://127.0.0.1:3000"}],
                                      "identity": {"idp_origin": "https://localhost:9400"}, "anonymous": anonymous,
                                      "routes": [{"path": "/orders/[id]", "access": "signed_in"}, *(extra or [])]}),
                     runners.local, "s", None, True)
    home = scan(["/"])
    assert home.pages == ["/orders/1", "/"] and _browser_routes(home)[0] == ["/"], home.pages
    assert not _not_applicable("lighthouse", home) and not _not_applicable("ui", home), "the home page opens"
    for quiet in (scan(["/api/health"]), scan(["/health", "/Share/*"])):
        assert quiet.pages == ["/orders/1"] and _not_applicable("lighthouse", quiet).startswith("no page to open"), quiet.pages
    api_home = scan(["/"], extra=[{"path": "/", "tier": "api"}])
    assert api_home.pages == ["/orders/1"] and api_home.apis == ["GET /"], "a route of its own says what `/` is"


def _demo_tls() -> None:
    """The browsers keep certificate checks on unless every host (targets, IdP, a session's cookies) is here."""
    for targets, identity in (([{"url": "https://staging.example.com"}], {}),
                              ([{"url": "http://127.0.0.1:3000"}], {"idp_origin": "https://login.example.com"})):
        far = _scan(scan_input.load({"schema_version": 1, "targets": targets, "identity": identity}),
                    runners.local, "s", None, False)
        assert not far.local_tls, (targets, identity)
    for state in ({"cookies": [{"name": "a", "value": "bbbb", "domain": ".example.com"}]},
                  {"origins": [{"origin": "https://example.com", "localStorage": []}]}, {"cookies": [{"name": "a"}]}):
        mixed = _scan(scan_input.load({"schema_version": 1, "targets": [{"url": "http://127.0.0.1:3000"}],
                                       "credentials": [{"storage_state": state}]}), runners.local, "s", None, True)
        assert not mixed.local_tls, ("a session for another host keeps certificate checks on", state)


def _demo_personas() -> None:
    """Named credentials: the route check and ZAP send each tier's first; a page opens with its route's own
    saved session, signed out for null, the tier default without one; every value is a secret."""
    admin, reader = ({"cookies": [{"name": "s", "value": v, "domain": "127.0.0.1"}]} for v in ("admin-aaaa", "reader-aaaa"))
    doc = scan_input.load(_demo_doc(
        credentials=[{"name": "admin", "storage_state": admin}, {"name": "reader", "storage_state": reader},
                     {"tier": "api", "bearer": _BEARER_VALUE}],
        # Non-page routes first: an API route signed out and a form POST on the tier default never choose a page's session.
        routes=[{"path": "/admin", "tier": "api", "credential": None}, {"path": "/", "method": "POST"},
                {"path": "/", "credential": "reader"}, {"path": "/admin"}, {"path": "/about", "credential": None}]))
    s = _scan(doc, runners.local, "s", None, True)
    assert s.targets[0]["credential"] == {"kind": "cookie", "header_value": "s=admin-aaaa"}, "the tier default"
    routes, states = _browser_routes(s)
    assert routes == ["/", "/admin", "/about"] and states == {"/": reader, "/admin": admin}, states
    assert {"admin-aaaa", "reader-aaaa", _BEARER_VALUE} <= set(secret_values(doc))
    blob = json.dumps({"accessToken": "leaf-token-aaaa", "theme": "dark", "api": "http://127.0.0.1:3101",
                       "inner": json.dumps({"refresh": "deep-token-aaaa"})})
    pairs = [{"name": "apiBase", "value": "http://127.0.0.1:3101"}, {"name": "on", "value": "true"},
             {"name": "back", "value": "http://127.0.0.1:3100/cb?code=query-code-aaaa"}, {"name": "id", "value": "1734567890123"},
             {"name": "session", "value": blob}, {"name": "link", "value": "http://127.0.0.1:3100/reset/path-token-aaaa"},
             {"name": "odd", "value": "http://[::1"}, {"name": "quoted", "value": json.dumps(json.dumps(["wrapped-token-aaaa"]))},
             {"name": "deep", "value": "[" * 100000 + "]" * 100000}]
    noisy = scan_input.load(_demo_doc(routes=[], credentials=[
        {"cookie": "sid=12345678", "storage_state": {"cookies": [{"name": "n", "value": "https://h/x"}],
                                                     "origins": [{"origin": "x", "localStorage": pairs}]}},
        {"tier": "api", "bearer": "Bearer eyJtoken-aaaa"}]))
    found = set(secret_values(noisy))
    assert {"12345678", "https://h/x", "http://127.0.0.1:3100/cb?code=query-code-aaaa", "1734567890123", blob,
            "leaf-token-aaaa", "deep-token-aaaa", "wrapped-token-aaaa", "http://127.0.0.1:3100/reset/path-token-aaaa",
            "http://[::1", "eyJtoken-aaaa", "Bearer eyJtoken-aaaa"} <= found, "fails closed: every cookie, any doubt"
    assert not found & {"http://127.0.0.1:3101", "true", "dark"}, "a bare URL, a boolean, a short JSON leaf: data"


def _demo_excluded() -> None:
    """One exclude rule (ZAP's): any case, under the path, dot segments resolved, percent-encoded characters, a
    sibling prefix kept, and a path outside the route-pattern grammar still excluded (it once failed open)."""
    for path, hit in (("/admin", True), ("/ADMIN/users", True), ("/admin/", True), ("/public/../admin/x", True),
                      ("/%61dmin", True), ("/administrator", False), ("/about", False), ("/v1.0/x", True), ("/v1x0", False)):
        assert _excluded(path, ["/admin/**", "/v1.0"]) is hit, (path, hit)
    assert not _excluded("/admin", [])
    try:
        scan_input.load(_demo_doc(exclude=["/a b"]))
    except scan_input.InputError as exc:
        assert "exclude[0]" in str(exc), exc
    else:
        raise AssertionError("an exclude ZAP could never match as written was accepted")


class _App:
    """A Runner stand-in for the whole image: curl answers from a tiny app, zap.sh writes a clean report,
    Lighthouse and the UI probe print clean reports, and the UI probe's land mode reports each page in `lands`
    landing there. Records each program it ran, and what each last got on stdin."""

    def __init__(self, lands: dict[str, str] | None = None) -> None:
        """Nothing run yet."""
        self.lands = lands or {}
        self.ran: list[str] = []
        self.argv: list[list[str]] = []
        self.cacert: list[bool] = []
        self.stdin: dict[str, bytes | None] = {}

    def __call__(self, argv: Any, *, stdin: bytes | None = None, timeout: float | None = None, env: Any = None) -> Any:
        """Answers one program."""
        from .probe import Ran

        name = os.path.basename(argv[0]) if argv[0] != "node" else os.path.basename(argv[1])
        self.ran.append(name)
        self.argv.append(list(argv))
        self.stdin[name] = stdin
        if name == "curl":
            url = argv[argv.index("--url") + 1]
            self.cacert.append("--cacert" in argv and os.path.exists(argv[argv.index("--cacert") + 1]))
            path = urlsplit(url).path
            status = 404 if "__aidw" in path else 200 if ("-H" in argv or path in ("/", "/about")) else 401
            return Ran(0, f"{status} {url}", "")
        if name == "zap.sh":
            home = argv[argv.index("-dir") + 1]
            for file, text in (("zap.json", '{"site": [{"@name": "x", "alerts": []}]}'), ("zap-sites.yaml", "[]")):
                with open(os.path.join(home, file), "w", encoding="utf-8") as handle:
                    handle.write(text)
            return Ran(0, "", "")
        if name in ("lighthouse", "lighthouse.mjs"):
            return Ran(0, json.dumps({"categories": {"performance": {"score": 1}, "accessibility": {"score": 1}}, "audits": {}}), "")
        given = json.loads(stdin or b"{}")
        if given.get("mode") == "land":
            landed = {r["path"]: given["baseUrl"] + self.lands.get(r["path"], r["path"]) for r in given["routes"]}
            return Ran(0, json.dumps({"findings": [], "routesChecked": 0, "errors": [], "landed": landed}), "")
        return Ran(0, json.dumps({"findings": [], "routesChecked": 2, "errors": [],
                                  "viewportsChecked": {"320x640": 2, "768x1024": 2, "1280x800": 2}}), "")


def _demo_real_checks() -> None:
    """The real checks through a stand-in image: every check ok, a perfect score, exit 0, the CA file used and
    removed; ZAP after the browser checks; a signed-in page that redirects goes into the UI probe as the page it
    lands on."""
    app = _App(lands={"/notes/1": "/home"})
    result = run(_demo_doc(), runner=app, now=_DEMO_NOW)
    assert {c: e["status"] for c, e in result["checks"].items()} == dict.fromkeys(CHECKS, "ok"), result["checks"]
    assert result["summary"]["score"] == 100 and exit_code(result) == 0, result["summary"]
    assert result["auth_check"]["passed"] and result["prod_routes"]["passed"] and result["zap"]["status"] == "complete"
    assert set(app.ran) == {"curl", "zap.sh", "lighthouse.mjs", "ui-probe.mjs"} and all(app.cacert), (set(app.ran), app.cacert)
    assert app.ran.index("lighthouse.mjs") < app.ran.index("ui-probe.mjs") < app.ran.index("zap.sh"), app.ran
    assert app.ran.count("ui-probe.mjs") == 2, "the land mode, then the scan"
    probed = json.loads(app.stdin["ui-probe.mjs"] or b"{}")["routes"]
    assert [r["path"] for r in probed] == ["/home", "/about"] and probed[0]["storageState"], probed
    assert result["lighthouse"]["boot"] == "production" and result["ui_probe"]["status"] == "passed"
    signed_in = [a for a in app.argv if a[0] == "node" and a[1].endswith("lighthouse.mjs")]
    assert signed_in and all(a[-1] == "--ignore-certificate-errors" for a in signed_in), "local: the IdP's own CA"
    remote = run(_demo_doc(targets=[{"url": "https://staging.example.com"}], credentials=[], checks=["zap"]), runner=_App(),
                 allow_remote=True, now=_DEMO_NOW)
    assert "passive scan" in remote["checks"]["zap"]["reason"], remote["checks"]


def _demo_fenced_landing() -> None:
    """A signed-in page that lands on an excluded path goes into the UI probe as itself: the excluded one is
    never opened."""
    fenced = _App(lands={"/notes/1": "/admin/home"})
    run(_demo_doc(exclude=["/admin/**"], checks=["ui"]), runner=fenced, now=_DEMO_NOW)
    fenced_paths = [r["path"] for r in json.loads(fenced.stdin["ui-probe.mjs"] or b"{}")["routes"]]
    assert fenced_paths == ["/notes/1", "/about"], ("an excluded landing is never opened", fenced_paths)


def _demo_mask_result() -> None:
    """mask_result: a credential that is a closed word ("High", "missing", "ediu" inside "Medium") leaves every
    closed field as it was, so the records' gates read as before; a real secret in free text is masked; a value
    outside a gate-read field's vocabulary fails its check closed. And run masks with it: a session cookie named
    like a record status leaves the statuses alone."""
    leak = "planted-evidence-aaaa"
    alert = {"rule_id": "40012", "name": "Cross Site Scripting", "risk": "High", "confidence": "Medium", "instances": [
        {"method": "GET", "url": f"http://127.0.0.1:3100/?s={leak}", "path": "/", "param": "s", "attack": "", "evidence": leak}]}
    result: dict[str, Any] = {"checks": {c: {"status": "ok", "reason": "", "duration_ms": 1} for c in CHECKS},
              "zap": {"status": "complete", "boot": "production", "alerts": [alert], "filtered": [], "reason": ""},
              "prod_routes": {"status": "complete", "passed": False, "rows": [{"path": "/x", "status": 404, "verdict": "missing"}]},
              "ui_probe": {"status": "failed", "blocking": [{"check": "overflow", "route": "/x", "severity": "blocking"}]},
              "findings": [{"tool": "zap", "rule_id": "40012", "severity": "high", "title": "Cross Site Scripting", "gating": True}],
              "summary": {"gating": 1, "degraded": []}}
    masked = mask_result(result, ["High", "missing", "ediu", "blocking", leak])
    assert masked["zap"]["alerts"][0]["risk"] == "High" and zap_report.blocking(masked["zap"]), masked["zap"]
    assert masked["zap"]["alerts"][0]["confidence"] == "Medium" and masked["findings"][0]["severity"] == "high"
    assert [r["verdict"] for r in masked["prod_routes"]["rows"] if r["verdict"] in probe.BLOCKING] == ["missing"]
    assert masked["ui_probe"]["blocking"][0]["severity"] == "blocking"
    instance = masked["zap"]["alerts"][0]["instances"][0]
    assert leak not in json.dumps(masked) and instance["evidence"] == redaction.MASK and instance["url"].endswith(redaction.MASK)
    assert masked["checks"] == result["checks"] and masked["summary"] == result["summary"] and exit_code(masked) == 1
    odd = mask_result({**result, "zap": {**result["zap"], "alerts": [{**alert, "risk": f"High {leak}"}]}}, [leak])
    assert odd["checks"]["zap"]["status"] == "failed" and "risk value outside" in odd["checks"]["zap"]["reason"], odd["checks"]
    assert odd["summary"]["degraded"] == ["zap"] and exit_code(odd) == 2 and leak not in json.dumps(odd)
    # As a check that errored: no record still reading "complete" (a reader of result["zap"] once saw a measured
    # scan whose masked alert blocked nothing), none of its findings, and the DAST leg not measured.
    assert odd["zap"] is None and odd["findings"] == [] and odd["summary"]["gating"] == 0, odd
    assert odd["summary"]["legs"]["dast"] is None and odd["prod_routes"] == masked["prod_routes"], odd["summary"]
    named = run(_demo_doc(credentials=[{"tier": "ui", "cookie": "session=complete"}]), executors=_leaky(), now=_DEMO_NOW)
    assert named["prod_routes"]["status"] == named["zap"]["status"] == "complete" and named["summary"]["degraded"] == []


def _demo() -> None:
    """Self-check: the runs, the deadline, safety, the document worked out, and the real checks."""
    _demo_mask_result()
    _demo_runs()
    _demo_broken()
    _demo_deadline()
    _demo_overrides()
    _demo_safety()
    _demo_routes()
    _demo_gaps()
    _demo_tls()
    _demo_personas()
    _demo_excluded()
    _demo_real_checks()
    _demo_fenced_landing()
    print("scan self-check: ok")


if __name__ == "__main__":
    _demo()
