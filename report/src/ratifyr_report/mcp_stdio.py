"""What the scanners' MCP servers (codescan, appscan) share: a tool answer capped to what an assistant reads in
one result, and serving over stdio with the protocol stream kept clean and an exit at end of input.

Needs the `mcp` package (both images have it). Self-check: `python -m ratifyr_report.mcp_stdio`.
"""
from __future__ import annotations

import json
import os
import sys
from collections.abc import AsyncIterator, Callable
from io import TextIOWrapper
from typing import Any

import anyio
from mcp.server.stdio import stdio_server


def cap_findings(view: dict[str, Any], findings: list[dict[str, Any]], most: int, chars: int) -> dict[str, Any]:
    """`view` with at most `most` of `findings` (in their order) and `chars` of JSON in all (as the tool returns
    it: json.dumps, no indent); `more` counts the rest."""
    shown = findings[:most]
    view.update(findings=shown, more=len(findings) - len(shown))
    while shown and len(json.dumps(view)) > chars:
        shown = shown[: max(len(shown) * 9 // 10, len(shown) - 1)]
        view.update(findings=shown, more=len(findings) - len(shown))
    return view


def _exit_now(stop: Callable[[], None]) -> None:
    """`stop` (kill what the scan started), then leave without waiting for worker threads."""
    stop()
    sys.stderr.flush()
    os._exit(0)


class _Stdin:
    """stdin's lines for the stdio transport. At end of input the app has closed the session: stop the scan and
    exit now, instead of waiting for a scan nobody will read."""

    def __init__(self, stop: Callable[[], None]) -> None:
        """Wrap the process's stdin, decoded as UTF-8 (a bad byte becomes U+FFFD, never an exception)."""
        self._file = anyio.wrap_file(TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace"))
        self._stop = stop

    def __aiter__(self) -> AsyncIterator[str]:
        """The lines, then the exit at end of input."""
        return self._lines()

    async def _lines(self) -> AsyncIterator[str]:
        """Yield each line; at end of input, stop the scan and exit."""
        async for line in self._file:
            yield line
        _exit_now(self._stop)


def serve_stdio(build_server: Callable[[], Any], stop: Callable[[], None]) -> int:
    """Serve the FastMCP server `build_server` makes over stdio until the app closes the session, then `stop`
    and exit. File descriptor 1 is stderr from before the server is built, so no print and no child process
    can corrupt the protocol stream."""
    protocol = os.fdopen(os.dup(1), "wb", buffering=0)
    os.dup2(2, 1)  # fd 1 is stderr from here on: stray output never reaches the protocol stream
    sys.stdout = TextIOWrapper(os.fdopen(1, "wb", buffering=0, closefd=False), encoding="utf-8", line_buffering=True)
    server = build_server()

    async def serve() -> None:
        """The stdio transport on the saved protocol stream and the wrapped stdin."""
        out = anyio.wrap_file(TextIOWrapper(protocol, encoding="utf-8", write_through=True))
        async with stdio_server(stdin=_Stdin(stop), stdout=out) as (read, write):  # type: ignore[arg-type]
            await server._mcp_server.run(read, write, server._mcp_server.create_initialization_options())  # noqa: SLF001

    anyio.run(serve)
    _exit_now(stop)
    return 0


def _demo() -> None:
    """The cap: at most `most` findings, then fewer until the JSON fits, `more` counting the rest."""
    few = cap_findings({"summary": {}}, [{"id": i} for i in range(3)], 10, 1000)
    assert few["findings"] == [{"id": 0}, {"id": 1}, {"id": 2}] and few["more"] == 0
    many = [{"id": i, "text": "x" * 100} for i in range(40)]
    capped = cap_findings({"summary": {}}, many, 30, 2000)
    assert len(json.dumps(capped)) <= 2000 and capped["more"] == 40 - len(capped["findings"]) > 10
    assert capped["findings"] == many[: len(capped["findings"])], "the order is kept"
    assert cap_findings({}, many, 30, 10) == {"findings": [], "more": 40}
    print("mcp_stdio self-check: ok")


if __name__ == "__main__":
    _demo()
