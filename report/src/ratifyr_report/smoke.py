"""What the scanners' MCP smokes (codescan.smoke_mcp, appscan.smoke_mcp) share: a bare MCP client on a server's
stdio, the check-group runner, and the PYTHONPATH that reaches the packages from a child interpreter.

The caller starts the server process (subprocess.Popen with stdin and stdout pipes) and hands it over, so the
programs a smoke starts are named in the smoke itself. Self-check: `python -m ratifyr_report.smoke`.
"""
from __future__ import annotations

import json
import os
import queue
import threading
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from types import ModuleType
from typing import Any

CALL_SECONDS = 60
STOP_SECONDS = 10


class StdioClient:
    """A bare MCP client on a started server's stdio (`proc`, a Popen with stdin and stdout pipes):
    newline-delimited JSON-RPC; notifications kept in order in `notes`."""

    def __init__(self, proc: Any, name: str) -> None:
        """Read `proc`'s output in a thread; `name` is the clientInfo name the handshake sends."""
        self.proc, self.name = proc, name
        self.notes: list[dict[str, Any]] = []
        self._inbox: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._last_id = 0
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        """Queue every message the server writes; None at end of its output."""
        for line in self.proc.stdout:
            self._inbox.put(json.loads(line))
        self._inbox.put(None)

    def send(self, method: str, params: dict[str, Any] | None = None, *, notify: bool = False) -> int:
        """Write one request (or notification); returns the request id."""
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        if not notify:
            self._last_id += 1
            msg["id"] = self._last_id
        self.proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
        self.proc.stdin.flush()
        return self._last_id

    def wait(self, until: Callable[[dict[str, Any]], bool], timeout: float) -> dict[str, Any]:
        """Read until a message satisfies `until`; notifications on the way are kept in self.notes."""
        deadline = time.monotonic() + timeout
        while True:
            try:
                msg = self._inbox.get(timeout=max(0.0, deadline - time.monotonic()))
            except queue.Empty:
                raise TimeoutError(f"no answer within {timeout} s") from None
            if msg is None:
                raise EOFError("the server closed its output")
            if "id" not in msg:
                self.notes.append(msg)
            if until(msg):
                return msg

    def call(self, method: str, params: dict[str, Any] | None = None, timeout: float = CALL_SECONDS) -> dict[str, Any]:
        """One request and its result."""
        rid = self.send(method, params)
        msg = self.wait(lambda m: m.get("id") == rid and "method" not in m, timeout)
        if "error" in msg:
            raise RuntimeError(f"{method}: {msg['error']}")
        return dict(msg["result"])

    def tool(self, name: str, args: dict[str, Any] | None = None, progress: str | None = None,
             timeout: float = CALL_SECONDS) -> tuple[bool, list[str]]:
        """(is an error, the text parts) of one tool call, with `progress` as its progress token when given."""
        params: dict[str, Any] = {"name": name, "arguments": args or {}}
        if progress:
            params["_meta"] = {"progressToken": progress}
        result = self.call("tools/call", params, timeout)
        return bool(result.get("isError")), [c.get("text", "") for c in result["content"]]

    def start(self) -> dict[str, Any]:
        """The MCP handshake; returns the server's initialize result."""
        from mcp.types import LATEST_PROTOCOL_VERSION

        info = self.call("initialize", {"protocolVersion": LATEST_PROTOCOL_VERSION, "capabilities": {},
                                        "clientInfo": {"name": self.name, "version": "1"}})
        self.send("notifications/initialized", notify=True)
        return info

    def close(self) -> float:
        """End the input (the app closed the session); seconds until the server exited, inf if it did not
        within STOP_SECONDS (it is killed then)."""
        self.proc.stdin.close()
        began = time.monotonic()
        while self.proc.poll() is None:
            if time.monotonic() - began > STOP_SECONDS:
                self.proc.kill()
                self.proc.wait()
                return float("inf")
            time.sleep(0.05)
        return time.monotonic() - began


def run_checks(groups: Iterable[tuple[str, Callable[[], list[str]]]]) -> list[str]:
    """Run each (label, check); returns every failure as "label: message", and prints an ok line per group that
    passed. A check that raises is a failure, not a crash."""
    fails: list[str] = []
    for label, run in groups:
        try:
            found = run()
        except Exception as exc:  # noqa: BLE001 -- a broken server is a smoke failure, not a crash
            found = [f"{type(exc).__name__}: {exc}"]
        fails += [f"{label}: {msg}" for msg in found]
        if not found:
            print(f"ok   {label}")
    return fails


def source_path(*modules: ModuleType) -> str:
    """PYTHONPATH for a child interpreter that imports these packages: each one's parent directory, once (one in
    an image's venv, two in a checkout: src and ../report/src)."""
    return os.pathsep.join(dict.fromkeys(str(Path(str(m.__file__)).resolve().parent.parent) for m in modules))


class _Process:
    """A stand-in for a Popen in the self-check: pipes to a server thread that answers each request."""

    def __init__(self) -> None:
        """The pipes and the answering thread."""
        read, write = os.pipe()
        to_server, self.stdin = os.fdopen(read, "rb"), os.fdopen(write, "wb")
        read, write = os.pipe()
        self.stdout, from_server = os.fdopen(read, "rb"), os.fdopen(write, "wb")
        self.done = threading.Event()
        threading.Thread(target=self._serve, args=(to_server, from_server), daemon=True).start()

    def _serve(self, requests: Any, answers: Any) -> None:
        """Each request gets a progress notification, then its result (a tool call: its name as text)."""
        for line in requests:
            msg = json.loads(line)
            if "id" not in msg:
                continue
            content = [{"type": "text", "text": msg["params"].get("name", "")}]
            for out in ({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}},
                        {"jsonrpc": "2.0", "id": msg["id"], "result": {"content": content, "isError": False}}):
                answers.write((json.dumps(out) + "\n").encode("utf-8"))
                answers.flush()
        answers.close()
        self.done.set()

    def poll(self) -> int | None:
        """0 once the server thread has ended, else None."""
        return 0 if self.done.is_set() else None

    def kill(self) -> None:
        """Nothing to kill: the thread ends with its input."""

    def wait(self) -> int:
        """The exit code."""
        return 0


def _demo() -> None:
    """The client over a stand-in server: a tool call, its notification kept, close; run_checks; source_path."""
    import contextlib
    import io

    import ratifyr_report

    c = StdioClient(_Process(), "demo")
    assert c.tool("scan", {"x": 1}, progress="p") == (False, ["scan"])
    assert c.notes == [{"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}}]
    assert c.close() < STOP_SECONDS
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        fails = run_checks([("a", lambda: []), ("b", lambda: ["bad"]), ("c", lambda: [][0])])
    assert fails == ["b: bad", "c: IndexError: list index out of range"] and out.getvalue() == "ok   a\n", fails
    assert source_path(ratifyr_report, ratifyr_report) == str(Path(ratifyr_report.__file__).resolve().parent.parent)
    print("smoke self-check: ok")


if __name__ == "__main__":
    _demo()
