"""The agent settings the copied parsers read (`workflow_config.<NAME>` in _copied.py), with the same
environment variable names and defaults as ai-dev-workflow agent/src/config.py at 2186fbb. Read live
through module __getattr__, so an env override applies without a restart (the agent's own rule)."""
from __future__ import annotations

import os

_DEFAULTS = {  # name: (env var, default, parser)
    "LIZARD_MAX_CCN": ("LIZARD_MAX_CCN", "20", int),
    "LIZARD_HIGH_CCN": ("LIZARD_HIGH_CCN", "25", int),
    "MAX_DUPLICATION_PERCENT": ("QUALITY_MAX_DUPLICATION_PERCENT", "3.0", float),
    "DOC_COVERAGE_MIN_PERCENT": ("DOC_COVERAGE_MIN_PERCENT", "50.0", float),
    "AIDW_DEV_DEPENDENCY_GROUPS": ("AIDW_DEV_DEPENDENCY_GROUPS", "dev,devDependencies,optional-dev",
                                   lambda v: frozenset(x.strip() for x in v.split(",") if x.strip())),
    "SECURITY_SEVERITY_FLOOR": ("SECURITY_SEVERITY_FLOOR", "medium", str),
    # ai-dev-workflow 24166ba: semgrep's per-rule limit (`--timeout`, with `--timeout-threshold 0`).
    "SEMGREP_RULE_TIMEOUT_SECONDS": ("AIDW_SEMGREP_RULE_TIMEOUT_SECONDS", "30", int),
    # Most scopes one scan policy may declare (ai-dev-workflow config.py AIDW_SCAN_POLICY_MAX_SCOPES).
    "AIDW_SCAN_POLICY_MAX_SCOPES": ("AIDW_SCAN_POLICY_MAX_SCOPES", "50", int),
    # Code Health (health.py), ai-dev-workflow da263604: nominal leg weights (unmeasured legs' weight is
    # redistributed) and the security-tool share below which the whole score is scaled down.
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
}


def __getattr__(name: str):
    """A setting's live value: its environment variable, else the default, parsed."""
    try:
        env, default, parse = _DEFAULTS[name]
    except KeyError:
        raise AttributeError(name) from None
    return parse(os.environ.get(env, default))
