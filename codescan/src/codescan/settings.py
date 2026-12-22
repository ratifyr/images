"""Every setting codescan reads (`workflow_config.<NAME>` in core.py, `config.<NAME>` in policy.py), resolved
live through module __getattr__ at each read, never snapshotted.

Unbound (the image, the CLI, the MCP server): the environment variable, else this image's default. The env
names are ratifyr's, so one deploy configuration serves both. Bound (ratifyr, at agent start:
`settings.bind(view)`): every name is read from ratifyr's live config view instead, strictly -- a name the
view does not define raises AttributeError, never a silent fallback to this table, so a setting codescan
adds later cannot hide from ratifyr's Org Settings.
"""
from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any

_T, _C = "/opt/ratifyr/tools", "/opt/ratifyr/codescan"


def _csv_set(value: str) -> frozenset[str]:
    """A comma-separated list as a set of its non-empty, trimmed items."""
    return frozenset(x.strip() for x in value.split(",") if x.strip())


# name: (env var, default text, parser). Read from the environment at each access.
_ENV: dict[str, tuple[str, str, Callable[[str], Any]]] = {
    "LIZARD_MAX_CCN": ("LIZARD_MAX_CCN", "20", int),
    "LIZARD_HIGH_CCN": ("LIZARD_HIGH_CCN", "25", int),
    "MAX_DUPLICATION_PERCENT": ("QUALITY_MAX_DUPLICATION_PERCENT", "3.0", float),
    "DOC_COVERAGE_MIN_PERCENT": ("DOC_COVERAGE_MIN_PERCENT", "50.0", float),
    "AIDW_DEV_DEPENDENCY_GROUPS": ("AIDW_DEV_DEPENDENCY_GROUPS", "dev,devDependencies,optional-dev", _csv_set),
    "SECURITY_SEVERITY_FLOOR": ("SECURITY_SEVERITY_FLOOR", "medium", str),
    # semgrep's per-rule limit (`--timeout`, with `--timeout-threshold 0`).
    "SEMGREP_RULE_TIMEOUT_SECONDS": ("AIDW_SEMGREP_RULE_TIMEOUT_SECONDS", "30", int),
    # Most scopes one scan policy may declare.
    "AIDW_SCAN_POLICY_MAX_SCOPES": ("AIDW_SCAN_POLICY_MAX_SCOPES", "50", int),
    # Code Health (health.py): nominal leg weights (unmeasured legs' weight is redistributed) and the
    # security-tool share below which the whole score is scaled down.
    "MIN_SECURITY_COVERAGE": ("HEALTH_MIN_SECURITY_COVERAGE", "1.0", float),
    "HEALTH_WEIGHT_SECURITY": ("HEALTH_WEIGHT_SECURITY", "0.40", float),
    "HEALTH_WEIGHT_COVERAGE": ("HEALTH_WEIGHT_COVERAGE", "0.12", float),
    "HEALTH_WEIGHT_DEPENDENCIES": ("HEALTH_WEIGHT_DEPENDENCIES", "0.12", float),
    "HEALTH_WEIGHT_AC_VERIFICATION": ("HEALTH_WEIGHT_AC_VERIFICATION", "0.10", float),
    "HEALTH_WEIGHT_ACCESSIBILITY": ("HEALTH_WEIGHT_ACCESSIBILITY", "0.07", float),
    "HEALTH_WEIGHT_COMPLEXITY": ("HEALTH_WEIGHT_COMPLEXITY", "0.06", float),
    "HEALTH_WEIGHT_PERFORMANCE": ("HEALTH_WEIGHT_PERFORMANCE", "0.05", float),
    "HEALTH_WEIGHT_DUPLICATION": ("HEALTH_WEIGHT_DUPLICATION", "0.04", float),
    "HEALTH_WEIGHT_MAINTAINABILITY": ("HEALTH_WEIGHT_MAINTAINABILITY", "0.04", float),
    # Where this image keeps the semgrep rule packs and the offline OSV database. The rule packs answer at
    # /opt/aidw/semgrep-rules (a symlink): semgrep prefixes every rule id with the --config path.
    "SEMGREP_RULES_DIR": ("AIDW_SEMGREP_RULES_DIR", "/opt/aidw/semgrep-rules", str),
    "OSV_DB_DIR": ("AIDW_OSV_DB_DIR", "/opt/ratifyr/data/osv", str),
    # trivy's database (scanbase bakes it here); ratifyr points it at its fresher scan-data volume.
    "TRIVY_DB_DIR": ("AIDW_TRIVY_DB_DIR", "/opt/ratifyr/data/trivy", str),
    # Days after which the baked vulnerability data counts as old (the MCP scan and the report say so).
    "SCAN_DATA_MAX_AGE_DAYS": ("AIDW_SCAN_DATA_MAX_AGE_DAYS", "7", int),
}

# name: fixed value, not tunable by env (where this image installs things). ratifyr binds its own.
_FIXED: dict[str, Any] = {
    # Node tools run as `node <package script>`: the image keeps no node_modules/.bin symlinks.
    "TOOL_BINARIES": {
        "scc": f"{_T}/scc/bin/scc", "gitleaks": f"{_T}/gitleaks/bin/gitleaks", "osv-scanner": f"{_T}/osv-scanner/bin/osv-scanner",
        "trivy": f"{_T}/trivy/bin/trivy", "syft": f"{_T}/syft/bin/syft",
        "lizard": f"{_C}/venv/bin/lizard", "semgrep": f"{_C}/venv/bin/semgrep", "checkov": f"{_C}/venv/bin/checkov",
        "interrogate": f"{_C}/venv/bin/interrogate", "bandit": f"{_C}/bandit/bin/bandit",
        "jscpd": f"{_C}/node/bin/node {_C}/lint/node_modules/jscpd/run-jscpd.js",
    },
    "TRIVY_NO_DB": ("no trivy vulnerability database in TRIVY_DB_DIR (AIDW_TRIVY_DB_DIR, default /opt/ratifyr/data/trivy): "
                    "the image is broken or the setting names the wrong folder (codescan selftest checks the baked one)"),
    # The tool names a scan-policy scope may name (None: codescan's tools plus ratifyr's own, policy.py) and the
    # secret scanners a scope may never name.
    "KNOWN_SCAN_TOOLS": None,
    "SECRET_SCAN_TOOLS": frozenset({"gitleaks"}),
}

NAMES: frozenset[str] = frozenset(_ENV) | frozenset(_FIXED)

# The settings ratifyr tunes when it runs the CLI in its scan box (box mode), each with the environment
# variable it passes (`docker exec -e`): its live Org Settings (config._SETTINGS, the same env names) and the
# scan data and rule folders it binds (config._CODESCAN_FACTS). The rest of NAMES ratifyr never needs to
# pass: TOOL_BINARIES (the image's own), TRIVY_NO_DB (a message), KNOWN_SCAN_TOOLS and SECRET_SCAN_TOOLS (scan
# policy only; ratifyr applies its policy itself).
RATIFYR_TUNED: dict[str, str] = {name: _ENV[name][0] for name in (
    "LIZARD_MAX_CCN", "LIZARD_HIGH_CCN", "MAX_DUPLICATION_PERCENT", "DOC_COVERAGE_MIN_PERCENT",
    "AIDW_DEV_DEPENDENCY_GROUPS", "SECURITY_SEVERITY_FLOOR", "SEMGREP_RULE_TIMEOUT_SECONDS",
    "AIDW_SCAN_POLICY_MAX_SCOPES", "MIN_SECURITY_COVERAGE", "HEALTH_WEIGHT_SECURITY", "HEALTH_WEIGHT_COVERAGE",
    "HEALTH_WEIGHT_DEPENDENCIES", "HEALTH_WEIGHT_AC_VERIFICATION", "HEALTH_WEIGHT_ACCESSIBILITY",
    "HEALTH_WEIGHT_COMPLEXITY", "HEALTH_WEIGHT_PERFORMANCE", "HEALTH_WEIGHT_DUPLICATION",
    "HEALTH_WEIGHT_MAINTAINABILITY", "SCAN_DATA_MAX_AGE_DAYS", "SEMGREP_RULES_DIR", "OSV_DB_DIR", "TRIVY_DB_DIR",
)}

_bound: Any = None


def bind(view: Any) -> None:
    """Read every setting from `view` (an object whose attributes are ratifyr's live settings) from now on.
    `bind(None)` returns to this table."""
    global _bound
    _bound = view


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
    """Unbound defaults, an env override, strict binding, unbinding."""
    import types
    from unittest import mock

    assert __getattr__("LIZARD_MAX_CCN") == 20 and __getattr__("TRIVY_DB_DIR") == "/opt/ratifyr/data/trivy"
    with mock.patch.dict(os.environ, {"LIZARD_MAX_CCN": "33"}):
        assert __getattr__("LIZARD_MAX_CCN") == 33
    try:
        __getattr__("NOT_A_SETTING")
        raise AssertionError("an unknown name must raise")
    except AttributeError:
        pass
    view = types.SimpleNamespace(LIZARD_MAX_CCN=7)
    bind(view)
    try:
        assert __getattr__("LIZARD_MAX_CCN") == 7
        view.LIZARD_MAX_CCN = 8  # live: the view's value at each read
        assert __getattr__("LIZARD_MAX_CCN") == 8
        try:
            __getattr__("LIZARD_HIGH_CCN")
            raise AssertionError("a bound view missing a name must raise, not fall back")
        except AttributeError:
            pass
    finally:
        bind(None)
    assert __getattr__("LIZARD_MAX_CCN") == 20
    # Box mode: every setting ratifyr tunes is read from its env var (a value unlike the default reaches the
    # read), and every other name is one ratifyr never passes (RATIFYR_TUNED's comment says why).
    for name, env in RATIFYR_TUNED.items():
        text = _ENV[name][1] + "9"  # parses with the name's parser, unlike the default
        with mock.patch.dict(os.environ, {env: text}):
            assert __getattr__(name) == _ENV[name][2](text) != _ENV[name][2](_ENV[name][1]), name
    assert NAMES - set(RATIFYR_TUNED) == {"TOOL_BINARIES", "TRIVY_NO_DB", "KNOWN_SCAN_TOOLS", "SECRET_SCAN_TOOLS"}
    print("settings self-check: ok")


if __name__ == "__main__":
    _demo()
