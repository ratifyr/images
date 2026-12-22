"""A scanner's settings table: each name read live from its environment variable (else the image's default) or
a fixed value, or -- once bound -- from a view strictly. codescan.settings and appscan.settings each hold one
and resolve their module attributes through it (module __getattr__), so a value is never snapshotted.

Bound (`bind(view)`: ratifyr's live config view, or an appscan scan's input `settings` block): every name is
read from the view, and a name the view does not define raises AttributeError -- never a silent fallback to the
table, so a setting added later cannot hide from whoever binds.

Self-check: `python -m ratifyr_report.settings`.
"""
from __future__ import annotations

import os
from collections.abc import Callable, Mapping
from typing import Any


def csv_set(value: str) -> frozenset[str]:
    """A comma-separated list as a set of its non-empty, trimmed items."""
    return frozenset(x.strip() for x in value.split(",") if x.strip())


class Table:
    """`env`: name -> (environment variable, default text, parser), read at each access. `fixed`: name -> value,
    not tunable by the environment (where the image installs things)."""

    def __init__(self, env: Mapping[str, tuple[str, str, Callable[[str], Any]]], fixed: Mapping[str, Any]) -> None:
        """The table over `env` and `fixed`, unbound."""
        self.env, self.fixed = env, fixed
        self.names: frozenset[str] = frozenset(env) | frozenset(fixed)
        self._bound: Any = None

    def bind(self, view: Any) -> None:
        """Read every setting from `view` (an object whose attributes are the settings) from now on.
        `bind(None)` returns to this table."""
        self._bound = view

    def get(self, name: str) -> Any:
        """A setting's live value: the bound view's, else its environment variable or the image's default."""
        if name not in self.names:
            raise AttributeError(name)
        if self._bound is not None:
            return getattr(self._bound, name)
        if name in self.fixed:
            return self.fixed[name]
        env, default, parse = self.env[name]
        return parse(os.environ.get(env, default))

    def defaults(self) -> dict[str, Any]:
        """Every setting at the image's default, the environment ignored."""
        return {**{name: parse(default) for name, (_env, default, parse) in self.env.items()}, **self.fixed}


def _demo() -> None:
    """Unbound defaults, an env override, defaults() ignoring it, strict binding, unbinding."""
    import types
    from unittest import mock

    table = Table({"N": ("RATIFYR_REPORT_DEMO_N", "3", int), "S": ("RATIFYR_REPORT_DEMO_S", "a, b,,", csv_set)},
                  {"DIR": "/opt/x"})
    assert table.get("N") == 3 and table.get("S") == frozenset({"a", "b"}) and table.get("DIR") == "/opt/x"
    with mock.patch.dict(os.environ, {"RATIFYR_REPORT_DEMO_N": "5"}):
        assert table.get("N") == 5 and table.defaults() == {"N": 3, "S": frozenset({"a", "b"}), "DIR": "/opt/x"}
    try:
        table.get("MISSING")
        raise AssertionError("an unknown name must raise")
    except AttributeError:
        pass
    view = types.SimpleNamespace(N=7)
    table.bind(view)
    try:
        view.N = 8  # live: the view's value at each read
        assert table.get("N") == 8
        try:
            table.get("DIR")
            raise AssertionError("a bound view missing a name must raise, not fall back")
        except AttributeError:
            pass
    finally:
        table.bind(None)
    assert table.get("N") == 3
    print("settings self-check: ok")


if __name__ == "__main__":
    _demo()
