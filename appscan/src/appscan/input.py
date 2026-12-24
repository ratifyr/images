"""The scan's input document (schema/input-1.json): checked against the published schema and the rules a
schema cannot say, then filled with its defaults. Also the small JSON Schema subset appscan's two schemas use,
so the schema a user reads (`appscan schema input`) is exactly the one a scan enforces.

In a scan every setting comes from the document's `settings` block over this image's defaults, never from the
environment (settings_view): `settings.overrides` sets any appscan.settings name by its environment text, and
the block's named fields win over it.

Credentials: several per tier, each named (a name is unique on its tier); the first of a tier is its default,
which the route check and ZAP send. A route's `credential` names one on the route's tier, null for signed out;
without one, a route opens with its tier's default.

`python -m appscan.input`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from functools import lru_cache
from importlib import resources
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

from . import settings
from .zap_plan import _exclude_regex, _origin, filter_pattern_problem

# The run order: ZAP last, so its active scan never writes to the app before the browser checks measure it.
CHECKS = ("routes_signed_out", "routes", "lighthouse", "ui", "zap")
DEFAULT_DEADLINE_SECONDS = 2400
HEADER_KINDS = ("cookie", "bearer")

# The settings block: its path -> the appscan.settings name it sets.
SETTINGS: dict[tuple[str, ...], str] = {
    ("lighthouse", "a11y_min"): "LIGHTHOUSE_A11Y_MIN",
    ("lighthouse", "perf_min"): "LIGHTHOUSE_PERF_MIN",
    ("lighthouse", "blocking_audits"): "LIGHTHOUSE_BLOCKING_AUDITS",
    ("zap", "minutes", "spider"): "AIDW_ZAP_SPIDER_MINUTES",
    ("zap", "minutes", "passive_wait"): "AIDW_ZAP_PASSIVE_WAIT_MINUTES",
    ("zap", "minutes", "active"): "AIDW_ZAP_ACTIVE_MINUTES",
    ("zap", "budget_seconds"): "AIDW_ZAP_TIME_BUDGET_SECONDS",
    ("zap", "heap_mb"): "AIDW_ZAP_JVM_HEAP_MB",
    ("weights", "route_security"): "APP_SCAN_WEIGHT_ROUTE_SECURITY",
    ("weights", "accessibility"): "APP_SCAN_WEIGHT_ACCESSIBILITY",
    ("weights", "dast"): "APP_SCAN_WEIGHT_DAST",
    ("weights", "performance"): "APP_SCAN_WEIGHT_PERFORMANCE",
}


class InputError(ValueError):
    """A document that breaks its schema or its rules; the message lists every problem, one per line."""


@lru_cache(maxsize=None)
def _schema_text(name: str) -> str:
    """A published schema's text, read once."""
    return (resources.files("appscan") / "schema" / f"{name}-1.json").read_text(encoding="utf-8")


def schema(name: str) -> dict[str, Any]:
    """A published schema (`input` or `app`), as a fresh dict."""
    return dict(json.loads(_schema_text(name)))


# ---- the JSON Schema subset ----

_TYPES: dict[str, Any] = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}


def _is(value: Any, kind: str) -> bool:
    """Whether `value` is of JSON Schema type `kind` (a bool is never a number)."""
    if kind in ("integer", "number"):
        return not isinstance(value, bool) and isinstance(value, int if kind == "integer" else (int, float))
    return isinstance(value, _TYPES[kind])


def _resolved(node: Mapping[str, Any], root: Mapping[str, Any]) -> Mapping[str, Any]:
    """`node` with its `$ref` (to #/$defs/<name>) replaced by the definition, its own keys kept."""
    ref = node.get("$ref")
    if ref is None:
        return node
    return {**root["$defs"][ref.removeprefix("#/$defs/")], **{k: v for k, v in node.items() if k != "$ref"}}


def problems(value: Any, node: Mapping[str, Any], root: Mapping[str, Any], where: str = "") -> list[str]:
    """Every way `value` breaks schema `node` ($ref to #/$defs, type, enum, properties, required,
    additionalProperties, minProperties, items, minItems, minLength, maxLength, minimum, maximum, pattern), as
    'where: what'. `root` holds the $defs."""
    node = _resolved(node, root)
    at = where or "the document"
    kinds = node.get("type")
    if kinds is not None:
        kinds = [kinds] if isinstance(kinds, str) else kinds
        if not any(_is(value, kind) for kind in kinds):
            return [f"{at}: must be {' or '.join(kinds)}"]
    if "enum" in node and not any(value == e and type(value) is type(e) for e in node["enum"]):
        return [f"{at}: must be one of {', '.join(json.dumps(e) for e in node['enum'])}"]
    if isinstance(value, dict):
        return _object_problems(value, node, root, where)
    if isinstance(value, list):
        return _array_problems(value, node, root, where)
    return _scalar_problems(value, node, at)


def _object_problems(value: dict[str, Any], node: Mapping[str, Any], root: Mapping[str, Any], where: str) -> list[str]:
    """An object's problems: required and unknown keys, its size, and each value's own."""
    at = where or "the document"
    found = [f"{at}: missing required key {key!r}" for key in node.get("required", ()) if key not in value]
    if len(value) < node.get("minProperties", 0):
        found.append(f"{at}: needs at least {node['minProperties']} entry")
    props, extra = node.get("properties", {}), node.get("additionalProperties", True)
    for key, item in value.items():
        path = f"{where}.{key}" if where else key
        if key in props:
            found += problems(item, props[key], root, path)
        elif extra is False:
            found.append(f"{at}: unknown key {key!r}")
        elif isinstance(extra, Mapping):
            found += problems(item, extra, root, path)
    return found


def _array_problems(value: list[Any], node: Mapping[str, Any], root: Mapping[str, Any], where: str) -> list[str]:
    """An array's problems: its length and each item's own."""
    found = [f"{where}: needs at least {node['minItems']} item(s)"] if len(value) < node.get("minItems", 0) else []
    if "items" in node:
        for i, item in enumerate(value):
            found += problems(item, node["items"], root, f"{where}[{i}]")
    return found


@lru_cache(maxsize=None)
def _ecma(pattern: str) -> re.Pattern[str]:
    r"""A schema pattern (ECMA-262, no flags) as a Python regex. There `$` matches only at the very end; Python's
    also matches before a final newline, so "web\n" would pass "^[a-z]+$". Each `$` outside a character class
    becomes `\Z`."""
    out: list[str] = []
    escaped = in_class = False
    for ch in pattern:
        if escaped:
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        elif ch == "$" and not in_class:
            ch = r"\Z"
        out.append(ch)
    return re.compile("".join(out))


def _scalar_problems(value: Any, node: Mapping[str, Any], at: str) -> list[str]:
    """A string's length and pattern, a number's range."""
    if isinstance(value, str):
        if len(value) < node.get("minLength", 0) or len(value) > node.get("maxLength", len(value)):
            return [f"{at}: must be {node.get('minLength', 0)} to {node.get('maxLength', 'any')} characters"]
        if "pattern" in node and not _ecma(node["pattern"]).search(value):
            return [f"{at}: must match {node['pattern']}"]
    elif _is(value, "number"):
        if value < node.get("minimum", value) or value > node.get("maximum", value):
            return [f"{at}: must be between {node.get('minimum', '-')} and {node.get('maximum', '-')}"]
    return []


# ---- the input document ----

def _target_rules(targets: list[dict[str, Any]]) -> list[str]:
    """Each target URL names a host and carries no user name or password; target names are unique."""
    found = []
    for i, target in enumerate(targets):
        parts = urlsplit(target["url"])
        if not parts.hostname:
            found.append(f"targets[{i}].url: names no host")
        if "@" in parts.netloc:
            found.append(f"targets[{i}].url: must not carry a user name or password (use credentials)")
    names = [t["name"] for t in targets if "name" in t]
    found += [f"targets: the name {n!r} is used twice" for n in sorted({n for n in names if names.count(n) > 1})]
    return found


def _credential_rules(credentials: list[dict[str, Any]]) -> list[str]:
    """A credential is one header kind (cookie or bearer), with or without a storage state. A tier with more
    than one names each, and a name is unique on its tier."""
    found = []
    names: dict[str, list[Any]] = {}
    for i, credential in enumerate(credentials):
        names.setdefault(credential.get("tier", "ui"), []).append(credential.get("name"))
        kinds = [k for k in HEADER_KINDS if k in credential]
        if len(kinds) > 1:
            found.append(f"credentials[{i}]: holds both cookie and bearer: give each credential one kind")
        elif not kinds and "storage_state" not in credential:
            found.append(f"credentials[{i}]: holds no cookie, bearer or storage_state")
    for tier, given in sorted(names.items()):
        if len(given) > 1 and None in given:
            found.append(f"credentials: the {tier} tier has {len(given)}: name each one (the first is its default)")
        found += [f"credentials: the name {n!r} is used twice on the {tier} tier"
                  for n in sorted({n for n in given if n is not None and given.count(n) > 1})]
    return found


def _route_credential_rules(doc: Mapping[str, Any]) -> list[str]:
    """A route's credential names one on the route's tier (null: signed out)."""
    default_tier = "ui" if any(t.get("tier", "ui") == "ui" for t in doc["targets"]) else "api"
    named = {(c.get("tier", "ui"), c.get("name")) for c in doc.get("credentials") or []}
    found = []
    for i, route in enumerate(doc.get("routes") or []):
        tier, name = route.get("tier") or default_tier, route.get("credential")
        if name is not None and (tier, name) not in named:
            found.append(f"routes[{i}].credential: no {tier} credential is named {name!r}")
    return found


def _overrides(doc: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """settings.overrides, each value read by its name's own parser as if it were the environment's text (a
    list joined with commas): (the values, the problems)."""
    values: dict[str, Any] = {}
    found = []
    for name, raw in ((doc.get("settings") or {}).get("overrides") or {}).items():
        if name not in settings._ENV:
            found.append(f"settings.overrides.{name}: no such setting (a scan sets appscan.settings' names, such as "
                         "E2E_ROUTES_MAX; the image's paths are fixed)")
            continue
        try:
            values[name] = settings._ENV[name][2](",".join(raw) if isinstance(raw, list) else str(raw))
        except ValueError as exc:
            found.append(f"settings.overrides.{name}: {exc}")
    return values, found


def _path_rules(doc: Mapping[str, Any]) -> list[str]:
    """Each exclude path is one ZAP can exclude; each ZAP filter is a rule id and a legal filter path."""
    found = []
    for i, path in enumerate(doc.get("exclude") or []):
        try:
            _exclude_regex(path)
        except ValueError as exc:
            found.append(f"exclude[{i}]: {exc}")
    for i, row in enumerate(((doc.get("settings") or {}).get("zap") or {}).get("filters") or []):
        problem = filter_pattern_problem(row["path"])
        if not str(row["rule_id"]).isdecimal():
            problem = f"rule_id {row['rule_id']!r} is not a ZAP rule number"
        if problem:
            found.append(f"settings.zap.filters[{i}]: {problem}")
    return found


def _default_targets(doc: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The targets, each named, tiered and without a trailing slash."""
    return [{"name": t.get("name") or f"target-{i + 1}", "url": t["url"].rstrip("/"), "tier": t.get("tier", "ui"),
             **({"framework": t["framework"]} if "framework" in t else {})} for i, t in enumerate(doc["targets"])]


def _default_routes(doc: Mapping[str, Any], targets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The routes, each with a tier (ui when a ui target is scanned), access, roles, source and an upper-case
    method."""
    route_tier = "ui" if any(t["tier"] == "ui" for t in targets) else "api"
    return [{"tier": route_tier, "access": None, "roles": [], "source": None, **r,
             "method": str(r.get("method") or "GET").upper()} for r in doc.get("routes") or []]


def _identity(doc: Mapping[str, Any]) -> dict[str, str]:
    """The identity block, its idp_origin cut to the canonical scheme://host[:port] (a given path, trailing
    slash or upper-case host would never match the URL a redirect lands on)."""
    identity = {"idp_origin": "", "ca_pem": "", **(doc.get("identity") or {})}
    identity["idp_origin"] = _origin(identity["idp_origin"]) or identity["idp_origin"]
    return identity


def _defaults(doc: Mapping[str, Any]) -> dict[str, Any]:
    """A valid document with every default filled in."""
    targets = _default_targets(doc)
    return {
        "schema_version": 1, "targets": targets, "routes": _default_routes(doc, targets),
        "anonymous": list(doc.get("anonymous") or []), "exclude": list(doc.get("exclude") or []),
        "identity": _identity(doc),
        "credentials": [{"tier": "ui", **c} for c in doc.get("credentials") or []],
        "design": doc.get("design") or None,
        "checks": [c for c in CHECKS if c in doc.get("checks", CHECKS)],
        "settings": dict(doc.get("settings") or {}),
    }


def load(doc: Any) -> dict[str, Any]:
    """The input document checked (schema, then rules) and filled with its defaults. Raises InputError naming
    every problem. Credential values never appear in a message."""
    root = schema("input")
    found = problems(doc, root, root)
    if not found:
        found = (_target_rules(doc["targets"]) + _credential_rules(doc.get("credentials") or [])
                 + _route_credential_rules(doc) + _path_rules(doc) + _overrides(doc)[1])
    if found:
        raise InputError("\n".join(found))
    return _defaults(doc)


def _dig(block: Mapping[str, Any], path: tuple[str, ...]) -> Any:
    """The value at `path` inside nested dicts, or None."""
    value: Any = block
    for key in path:
        value = value.get(key) if isinstance(value, Mapping) else None
    return value


def settings_view(doc: Mapping[str, Any]) -> SimpleNamespace:
    """The settings a scan binds (settings.bind): this image's defaults (the environment ignored), the
    document's settings.overrides over them, and the settings block's named fields over those."""
    values = {**settings.defaults(), **_overrides(doc)[0]}
    for path, name in SETTINGS.items():
        value = _dig(doc.get("settings") or {}, path)
        if value is not None:
            values[name] = frozenset(value) if isinstance(value, list) else value
    return SimpleNamespace(**values)


def deadline_seconds(doc: Mapping[str, Any]) -> int:
    """The whole scan's time limit."""
    return int((doc.get("settings") or {}).get("deadline_seconds") or DEFAULT_DEADLINE_SECONDS)


# ---- self-check ----

def _example() -> dict[str, Any]:
    """The design's example document, with low-entropy demo values in place of credentials."""
    return {
        "schema_version": 1,
        "targets": [{"name": "web", "url": "http://127.0.0.1:3101/", "tier": "ui"},
                    {"name": "api", "url": "http://127.0.0.1:3102", "tier": "api"}],
        "routes": [{"path": "/orders/[id]", "method": "get", "tier": "ui", "access": "roles", "roles": ["admin"], "source": "rule"},
                   {"path": "/reports", "credential": "reader"}, {"path": "/about", "credential": None}],
        "anonymous": ["/", "/about"],
        "exclude": ["/signin-oidc", "/api/auth/**"],
        "identity": {"idp_origin": "https://localhost:3190", "ca_pem": "demo certificate"},
        "credentials": [{"name": "widest", "tier": "ui", "cookie": "session=demo-cookie-aaaa", "storage_state": {}},
                        {"name": "reader", "tier": "ui", "storage_state": {}},
                        {"name": "widest", "tier": "api", "bearer": "demo-bearer-aaaa"}],
        "design": {},
        "checks": ["routes_signed_out", "routes", "lighthouse", "ui", "zap"],
        "settings": {"lighthouse": {"a11y_min": 90, "perf_min": 0, "blocking_audits": ["color-contrast"]},
                     "zap": {"minutes": {"spider": 2, "passive_wait": 1, "active": 3}, "heap_mb": 1024,
                             "safe_methods_only": False, "filters": [{"rule_id": "10038", "path": "/api/**"}]},
                     "overrides": {"E2E_ROUTES_MAX": 5, "AIDW_ZAP_LOG_TAIL_CHARS": "800", "APP_SCAN_WEIGHT_DAST": 0.5,
                                   "LIGHTHOUSE_BLOCKING_AUDITS": ["target-size"], "LIGHTHOUSE_A11Y_MIN": 70},
                     "deadline_seconds": 2400},
    }


def _refused(doc: Any) -> str:
    """The InputError message load() raises for `doc` (AssertionError when it loads)."""
    try:
        load(doc)
    except InputError as exc:
        return str(exc)
    raise AssertionError(f"accepted: {doc!r}")


def _demo() -> None:
    """Self-check: the example loads with its defaults; the settings view; every refusal names its problem and
    never a credential value."""
    doc = load(_example())
    # Patterns mean what JSON Schema says: `$` is the end of the string, never "before a final newline".
    assert _scalar_problems("web\n", {"pattern": "^[a-z]+$"}, "x") == ["x: must match ^[a-z]+$"]
    assert _scalar_problems("web", {"pattern": "^[a-z]+$"}, "x") == []
    assert _ecma(r"^[$]\$a$").pattern == r"^[$]\$a\Z", "a $ in a class or escaped stays a dollar sign"
    assert doc["targets"][0] == {"name": "web", "url": "http://127.0.0.1:3101", "tier": "ui"}, doc["targets"]
    assert doc["routes"][0] == {"path": "/orders/[id]", "method": "GET", "tier": "ui", "access": "roles", "roles": ["admin"],
                                "source": "rule"}, doc["routes"]
    assert doc["design"] is None and doc["checks"] == list(CHECKS) and doc["credentials"][2]["tier"] == "api"
    assert [r.get("credential", "absent") for r in doc["routes"]] == ["absent", "reader", None], "absent: the tier default"
    bare = load({"schema_version": 1, "targets": [{"url": "https://staging.example.com"}], "checks": ["zap", "ui"],
                 "routes": [{"path": "/x", "method": "post"}]})
    assert bare["targets"] == [{"name": "target-1", "url": "https://staging.example.com", "tier": "ui"}], bare
    assert bare["checks"] == ["ui", "zap"] and bare["routes"][0]["method"] == "POST" and bare["identity"]["idp_origin"] == ""
    slashed = load({**_example(), "identity": {"idp_origin": "https://Login.example.com:8443/tenant/"}})
    assert slashed["identity"]["idp_origin"] == "https://login.example.com:8443", "an origin, never a path"
    view = settings_view(doc)
    assert view.LIGHTHOUSE_BLOCKING_AUDITS == frozenset({"color-contrast"}) and view.AIDW_ZAP_SPIDER_MINUTES == 2, "a named field wins"
    assert (view.E2E_ROUTES_MAX, view.AIDW_ZAP_LOG_TAIL_CHARS, view.APP_SCAN_WEIGHT_DAST, view.LIGHTHOUSE_A11Y_MIN) == (5, 800, 0.5, 90)
    assert set(vars(view)) == settings.NAMES and settings_view(bare).E2E_ROUTES_MAX == settings.defaults()["E2E_ROUTES_MAX"]
    assert deadline_seconds(doc) == 2400 and deadline_seconds(bare) == DEFAULT_DEADLINE_SECONDS
    example = _example()
    ui_only = [{"cookie": "a=demo-1"}]

    def overriding(**values: Any) -> dict[str, Any]:
        """The example with these settings.overrides."""
        return {**example, "settings": {"overrides": values}}

    cases = [
        ({**example, "colour": "red"}, "the document: unknown key 'colour'"),
        ({**example, "targets": [{"url": "ftp://127.0.0.1"}]}, "targets[0].url: must match ^https?://"),
        ({**example, "targets": [{"url": "http://u:p@127.0.0.1"}]}, "must not carry a user name or password"),
        ({**example, "checks": ["zap", "sqlmap"]}, "checks[1]: must be one of"),
        ({**example, "credentials": [{"cookie": "session=demo-cookie-aaaa", "bearer": "demo-bearer-aaaa"}]},
         "credentials[0]: holds both cookie and bearer"),
        ({**example, "credentials": [{"tier": "api"}]}, "credentials[0]: holds no cookie, bearer or storage_state"),
        ({**example, "credentials": [{"storage_state": {"cookies": 5}}]}, "credentials[0].storage_state.cookies: must be array"),
        ({**example, "credentials": [{"storage_state": {"cookies": ["a"]}}]},
         "credentials[0].storage_state.cookies[0]: must be object"),
        ({**example, "credentials": [{"storage_state": {"origins": [{"origin": "http://h", "localStorage": 7}]}}]},
         "credentials[0].storage_state.origins[0].localStorage: must be array"),
        ({**example, "credentials": [{"cookie": "a=demo-1"}, {"cookie": "a=demo-2"}]}, "the ui tier has 2: name each one"),
        ({**example, "credentials": [{"name": "a", "cookie": "a=demo-1"}, {"name": "a", "cookie": "a=demo-2"}]},
         "the name 'a' is used twice on the ui tier"),
        ({**example, "credentials": ui_only, "routes": [{"path": "/x", "credential": "reader"}]},
         "routes[0].credential: no ui credential is named 'reader'"),
        ({**example, "routes": [{"path": "/api/x", "tier": "api", "credential": "reader"}]},
         "routes[0].credential: no api credential is named 'reader'"),
        (overriding(ZAP_DIR="/opt/zap"), "settings.overrides.ZAP_DIR: no such setting"),
        (overriding(NOT_A_SETTING=1), "settings.overrides.NOT_A_SETTING: no such setting"),
        (overriding(AIDW_ZAP_ACTIVE_MINUTES=0), "settings.overrides.AIDW_ZAP_ACTIVE_MINUTES: invalid literal for pos_int()"),
        (overriding(E2E_ROUTES_MAX="many"), "settings.overrides.E2E_ROUTES_MAX: invalid literal for int()"),
        (overriding(E2E_ROUTES_MAX=True), "settings.overrides.E2E_ROUTES_MAX: must be string or number or array"),
        ({**example, "schema_version": True}, "schema_version: must be one of 1"),
        ({**example, "exclude": ["/a/*/b"]}, "exclude[0]: must match"),
        ({**example, "exclude": ["/a b"]}, "exclude[0]: must match"),
        ({**example, "settings": {"zap": {"minutes": {"spider": 0}}}}, "settings.zap.minutes.spider: must be between 1 and 120"),
        ({**example, "settings": {"zap": {"filters": [{"rule_id": "x", "path": "/"}]}}}, "is not a ZAP rule number"),
        ({**example, "targets": [{"name": "a", "url": "http://h"}, {"name": "a", "url": "http://g"}]}, "the name 'a' is used twice"),
        ({"targets": []}, "missing required key 'schema_version'"),
        ([], "the document: must be object"),
    ]
    for bad, want in cases:
        message = _refused(bad)
        assert want in message and "demo-cookie" not in message and "demo-bearer" not in message, (want, message)
    assert "targets: needs at least 1 item(s)" in _refused({"schema_version": 1, "targets": []})
    assert problems("abc", {"type": "string", "maxLength": 2}, {}) == ["the document: must be 0 to 2 characters"]
    assert schema("app")["title"].startswith("appscan start file") and "$defs" in schema("input")
    print("input self-check: ok")


if __name__ == "__main__":
    _demo()
