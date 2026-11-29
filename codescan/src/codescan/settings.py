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
}


def __getattr__(name: str):
    try:
        env, default, parse = _DEFAULTS[name]
    except KeyError:
        raise AttributeError(name) from None
    return parse(os.environ.get(env, default))
