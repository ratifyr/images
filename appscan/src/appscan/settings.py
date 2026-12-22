"""Every setting appscan reads, resolved live through module __getattr__ at each read, never snapshotted.

Unbound (the image's CLI and MCP server outside a scan): the environment variable, else this image's default.
The names and env vars are ratifyr's (`config.<NAME>`), so one deploy configuration serves both. Bound
(`settings.bind(view)`: a scan binds its input document's `settings` block; ratifyr binds its live config
view): every name is read from the view instead, strictly -- a name the view does not define raises
AttributeError, never a silent fallback to this table.
"""
from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any

_A = "/opt/ratifyr/appscan"


def _pos_int(raw: str) -> int:
    """`int`, rejecting values below 1 (ratifyr's pos_int): for counts, caps and timeouts, where 0 or a
    negative silently disables whatever the setting bounds."""
    value = int(raw)
    if value < 1:
        raise ValueError(f"invalid literal for pos_int(): {raw!r} (must be 1 or more)")
    return value


def _csv_set(value: str) -> frozenset[str]:
    """A comma-separated list as a set of its non-empty, trimmed items."""
    return frozenset(x.strip() for x in value.split(",") if x.strip())


# name: (env var, default text, parser). Read from the environment at each access.
_ENV: dict[str, tuple[str, str, Callable[[str], Any]]] = {
    # Lighthouse (lighthouse.py).
    "LIGHTHOUSE_PERF_MIN": ("LIGHTHOUSE_PERF_MIN", "0", int),
    "LIGHTHOUSE_A11Y_MIN": ("LIGHTHOUSE_A11Y_MIN", "90", int),
    "LIGHTHOUSE_BLOCKING_AUDITS": ("LIGHTHOUSE_BLOCKING_AUDITS", "color-contrast,meta-viewport,target-size", _csv_set),
    "E2E_LIGHTHOUSE_TIMEOUT_SECONDS": ("AIDW_E2E_LIGHTHOUSE_TIMEOUT_SECONDS", "150", int),
    "E2E_LIGHTHOUSE_AUDIT_TEXT_CHARS": ("AIDW_E2E_LIGHTHOUSE_AUDIT_TEXT_CHARS", "120", int),
    "E2E_LIGHTHOUSE_FAILING_AUDITS_MAX": ("AIDW_E2E_LIGHTHOUSE_FAILING_AUDITS_MAX", "12", int),
    "E2E_ROUTES_MAX": ("AIDW_E2E_ROUTES_MAX", "12", int),
    # The UI probe's per-route budget (ui_probe.py). ratifyr borrowed E2E_LIGHTHOUSE_TIMEOUT_SECONDS; the
    # same default, now its own setting.
    "UI_PROBE_TIMEOUT_SECONDS": ("AIDW_UI_PROBE_TIMEOUT_SECONDS", "150", _pos_int),
    # How much of a UI probe that printed no report is kept in its reason: head and tail.
    "E2E_BOOT_FAILURE_LOG_HEAD_CHARS": ("AIDW_E2E_BOOT_FAILURE_LOG_HEAD_CHARS", "1500", int),
    "E2E_BOOT_FAILURE_LOG_TAIL_CHARS": ("AIDW_E2E_BOOT_FAILURE_LOG_TAIL_CHARS", "1500", int),
    # OWASP ZAP (zap_plan.py, zap_report.py, the scan run).
    "AIDW_ZAP_TIME_BUDGET_SECONDS": ("AIDW_ZAP_TIME_BUDGET_SECONDS", "900", _pos_int),
    "AIDW_ZAP_JVM_HEAP_MB": ("AIDW_ZAP_JVM_HEAP_MB", "1024", _pos_int),
    "AIDW_ZAP_SPIDER_MINUTES": ("AIDW_ZAP_SPIDER_MINUTES", "2", _pos_int),
    "AIDW_ZAP_PASSIVE_WAIT_MINUTES": ("AIDW_ZAP_PASSIVE_WAIT_MINUTES", "1", _pos_int),
    "AIDW_ZAP_ACTIVE_MINUTES": ("AIDW_ZAP_ACTIVE_MINUTES", "3", _pos_int),
    "AIDW_ZAP_FEEDBACK_HEAD_CHARS": ("AIDW_ZAP_FEEDBACK_HEAD_CHARS", "800", _pos_int),
    "AIDW_ZAP_FEEDBACK_TAIL_CHARS": ("AIDW_ZAP_FEEDBACK_TAIL_CHARS", "400", _pos_int),
    "AIDW_ZAP_FIX_ENTRIES_MAX": ("AIDW_ZAP_FIX_ENTRIES_MAX", "30", _pos_int),
    "AIDW_ZAP_FIX_ENTRY_PATHS_MAX": ("AIDW_ZAP_FIX_ENTRY_PATHS_MAX", "10", _pos_int),
    "AIDW_ZAP_LOG_HEAD_CHARS": ("AIDW_ZAP_LOG_HEAD_CHARS", "400", _pos_int),
    "AIDW_ZAP_LOG_TAIL_CHARS": ("AIDW_ZAP_LOG_TAIL_CHARS", "1600", _pos_int),
    # Route probes (probe.py). Code floors in probe.py can only raise the first two.
    "AUTH_GATE_CURL_TIMEOUT_SECONDS": ("AIDW_AUTH_GATE_CURL_TIMEOUT_SECONDS", "15", _pos_int),
    "AUTH_GATE_MAX_PROBES": ("AIDW_AUTH_GATE_MAX_PROBES", "200", _pos_int),
    "AIDW_ROUTE_PROBE_BATCH_SECONDS": ("AIDW_ROUTE_PROBE_BATCH_SECONDS", "300", _pos_int),
    "AIDW_PROD_ROUTE_CHECK_MAX_PROBES": ("AIDW_PROD_ROUTE_CHECK_MAX_PROBES", "200", _pos_int),
    # The App Scan score's leg weights (rows.app_scan_category).
    "APP_SCAN_WEIGHT_ROUTE_SECURITY": ("APP_SCAN_WEIGHT_ROUTE_SECURITY", "0.35", float),
    "APP_SCAN_WEIGHT_ACCESSIBILITY": ("APP_SCAN_WEIGHT_ACCESSIBILITY", "0.25", float),
    "APP_SCAN_WEIGHT_DAST": ("APP_SCAN_WEIGHT_DAST", "0.25", float),
    "APP_SCAN_WEIGHT_PERFORMANCE": ("APP_SCAN_WEIGHT_PERFORMANCE", "0.15", float),
}

# name: fixed value, not tunable by env (where this image installs things).
_FIXED: dict[str, Any] = {
    # ZAP, with its private JRE at jre/ inside.
    "ZAP_DIR": f"{_A}/zap",
    # lighthouse.mjs and ui-probe.mjs.
    "JS_DIR": f"{_A}/js",
    # The global node_modules that holds lighthouse and playwright (NODE_PATH for the two scripts). The
    # browser is CHROME_PATH, from the image's environment.
    "NODE_MODULES_DIR": f"{_A}/node/lib/node_modules",
}

NAMES: frozenset[str] = frozenset(_ENV) | frozenset(_FIXED)

_bound: Any = None


def bind(view: Any) -> None:
    """Read every setting from `view` (an object whose attributes are the settings) from now on.
    `bind(None)` returns to this table."""
    global _bound
    _bound = view


def defaults() -> dict[str, Any]:
    """Every setting at this image's default, the environment ignored: what a scan's input document starts
    from (audit item 7: in a scan, no value comes from the environment)."""
    return {**{name: parse(default) for name, (_env, default, parse) in _ENV.items()}, **_FIXED}


def __getattr__(name: str) -> Any:
    """A setting's live value: the bound view's, else its environment variable or this image's default."""
    if name not in NAMES:
        raise AttributeError(name)
    if _bound is not None:
        return getattr(_bound, name)
    if name in _FIXED:
        return _FIXED[name]
    env, default, parse = _ENV[name]
    return parse(os.environ.get(env, default))


def _demo() -> None:
    """Unbound defaults, an env override, pos_int, strict binding, unbinding."""
    import types
    from unittest import mock

    assert __getattr__("AIDW_ZAP_TIME_BUDGET_SECONDS") == 900 and __getattr__("JS_DIR") == "/opt/ratifyr/appscan/js"
    assert __getattr__("LIGHTHOUSE_BLOCKING_AUDITS") == frozenset({"color-contrast", "meta-viewport", "target-size"})
    assert __getattr__("APP_SCAN_WEIGHT_ROUTE_SECURITY") == 0.35 and __getattr__("UI_PROBE_TIMEOUT_SECONDS") == 150
    with mock.patch.dict(os.environ, {"AIDW_E2E_ROUTES_MAX": "5"}):
        assert __getattr__("E2E_ROUTES_MAX") == 5
        assert defaults()["E2E_ROUTES_MAX"] == 12 and set(defaults()) == NAMES, "defaults ignore the environment"
    with mock.patch.dict(os.environ, {"AIDW_ZAP_ACTIVE_MINUTES": "0"}):
        try:
            __getattr__("AIDW_ZAP_ACTIVE_MINUTES")
            raise AssertionError("a 0 cap must be refused")
        except ValueError:
            pass
    try:
        __getattr__("NOT_A_SETTING")
        raise AssertionError("an unknown name must raise")
    except AttributeError:
        pass
    view = types.SimpleNamespace(E2E_ROUTES_MAX=7)
    bind(view)
    try:
        assert __getattr__("E2E_ROUTES_MAX") == 7
        view.E2E_ROUTES_MAX = 8  # live: the view's value at each read
        assert __getattr__("E2E_ROUTES_MAX") == 8
        try:
            __getattr__("LIGHTHOUSE_A11Y_MIN")
            raise AssertionError("a bound view missing a name must raise, not fall back")
        except AttributeError:
            pass
    finally:
        bind(None)
    assert __getattr__("E2E_ROUTES_MAX") == 12
    print("settings self-check: ok")


if __name__ == "__main__":
    _demo()
