"""The one place appscan starts a program. `local` is the probe.Runner a scan uses: an argument list, never a
shell, in a process group of its own, so a timeout kills everything it started (ZAP's JVM, Chromium and its
helpers), with exit TIMED_OUT as under coreutils' `timeout`. `bounded` caps every run at the scan's deadline,
so no process outlives the scan. `stop_all` kills every running program and starts no new one until
`reset_stop` (the MCP server, when its caller cancels a scan or closes the session).

`python -m appscan.runner`.
"""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from collections.abc import Mapping, Sequence

from .probe import TIMED_OUT, Ran, Runner

KILL_WAIT_SECONDS = 5  # what a killed process gets to hand back the output it already wrote
_LIVE: set[subprocess.Popen[bytes]] = set()  # every program `local` is running
_LIVE_LOCK = threading.Lock()
_STOP = threading.Event()


def _text(data: bytes | None) -> str:
    """Process output as text (undecodable bytes replaced, never an error)."""
    return (data or b"").decode("utf-8", "replace")


def _kill(proc: subprocess.Popen[bytes]) -> None:
    """Kills the process and everything it started (its process group); the process alone where the platform
    has no process groups."""
    killpg = getattr(os, "killpg", None)
    try:
        if killpg is not None:
            killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except ProcessLookupError:
        pass


def local(argv: Sequence[str], *, stdin: bytes | None = None, timeout: float | None = None,
          env: Mapping[str, str] | None = None) -> Ran:
    """Runs `argv` (no shell) with `stdin` and the environment plus `env`, and returns its exit code and output.
    At `timeout` seconds the whole process group is killed and the exit code is TIMED_OUT. Raises OSError when
    the program cannot start. After stop_all, answers TIMED_OUT without starting anything."""
    with _LIVE_LOCK:  # held across the start: stop_all never misses a program starting as it runs
        if _STOP.is_set():
            return Ran(TIMED_OUT, "", "stopped before it started")
        proc = subprocess.Popen(list(argv), stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env={**os.environ, **env} if env else None, start_new_session=True)
        _LIVE.add(proc)
    try:
        out, err = proc.communicate(stdin, timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill(proc)
        try:
            out, err = proc.communicate(timeout=KILL_WAIT_SECONDS)
        except subprocess.TimeoutExpired:  # a grandchild outside the group still holds the pipes
            out, err = b"", b""
        return Ran(TIMED_OUT, _text(out), f"{_text(err)}\nkilled after {timeout:g}s")
    finally:
        with _LIVE_LOCK:
            _LIVE.discard(proc)
    return Ran(proc.returncode, _text(out), _text(err))


def stop_all() -> None:
    """Kill every program `local` is running (each one's process group) and start none until reset_stop."""
    with _LIVE_LOCK:
        _STOP.set()
        running = list(_LIVE)
    for proc in running:
        _kill(proc)


def reset_stop() -> None:
    """Let `local` start programs again (a new scan, once the stopped one has returned)."""
    _STOP.clear()


def bounded(run: Runner, deadline: float) -> Runner:
    """`run` with every process's timeout capped at `deadline` (a time.monotonic() value). Past the deadline
    nothing starts: the call answers TIMED_OUT at once."""
    def capped(argv: Sequence[str], *, stdin: bytes | None = None, timeout: float | None = None,
               env: Mapping[str, str] | None = None) -> Ran:
        """One run, inside the deadline."""
        left = deadline - time.monotonic()
        if left <= 0:
            return Ran(TIMED_OUT, "", "the scan deadline passed before this started")
        return run(argv, stdin=stdin, timeout=left if timeout is None else min(timeout, left), env=env)
    return capped


# ---- self-check ----

_CHILD = """import os, sys, time
data = sys.stdin.read()
if data == "sleep":
    time.sleep(60)
sys.stdout.write(data.upper() + os.environ.get("APPSCAN_DEMO", ""))
sys.stderr.write("to stderr")
sys.exit(3)
"""


def _demo() -> None:
    """Self-check: stdin, environment, exit code and both outputs; a timeout kills and answers TIMED_OUT; a
    missing program raises OSError; the deadline caps a timeout and refuses to start past it."""
    import sys
    import tempfile

    with tempfile.TemporaryDirectory() as work:
        child = os.path.join(work, "child.py")
        with open(child, "w", encoding="utf-8") as handle:
            handle.write(_CHILD)
        ran = local([sys.executable, child], stdin=b"hi", env={"APPSCAN_DEMO": "!"})
        assert ran == Ran(3, "HI!", "to stderr"), ran
        assert local([sys.executable, child]).stdout == "", "no stdin: an empty one, never the console"
        started = time.monotonic()
        slow = local([sys.executable, child], stdin=b"sleep", timeout=1)
        assert slow.returncode == TIMED_OUT and "killed after 1s" in slow.stderr, slow
        assert time.monotonic() - started < 30, "the timeout killed it"
        try:
            local([os.path.join(work, "no-such-program")])
            raise AssertionError("a missing program must raise")
        except OSError:
            pass
        seen: list[float | None] = []

        def spy(argv: Sequence[str], *, stdin: bytes | None = None, timeout: float | None = None,
                env: Mapping[str, str] | None = None) -> Ran:
            """Records the timeout it was given."""
            seen.append(timeout)
            return Ran(0, "", "")

        soon = bounded(spy, time.monotonic() + 30)
        soon(["x"], timeout=600)
        soon(["x"])
        soon(["x"], timeout=5)
        assert all(t is not None and 25 < t <= 30 for t in seen[:2]) and seen[2] == 5, seen
        late = bounded(spy, time.monotonic() - 1)(["x"])
        assert late.returncode == TIMED_OUT and len(seen) == 3, "past the deadline nothing starts"
        _demo_stop(child)
    print("runner self-check: ok")


def _demo_stop(child: str) -> None:
    """stop_all kills a running program at once and refuses new ones until reset_stop."""
    import sys

    got: list[Ran] = []
    worker = threading.Thread(target=lambda: got.append(local([sys.executable, child], stdin=b"sleep", timeout=60)))
    started = time.monotonic()
    worker.start()
    while not _LIVE and time.monotonic() - started < 30:
        time.sleep(0.05)
    try:
        stop_all()
        worker.join(30)
        assert got and got[0].returncode != 3 and time.monotonic() - started < 30, ("killed, not finished", got)
        assert local([sys.executable, child]) == Ran(TIMED_OUT, "", "stopped before it started")
    finally:
        reset_stop()
    assert local([sys.executable, child], stdin=b"x").returncode == 3 and not _LIVE, "starts again after reset_stop"


if __name__ == "__main__":
    _demo()
