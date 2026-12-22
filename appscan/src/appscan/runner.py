"""The one place appscan starts a program. `local` is the probe.Runner a scan uses: an argument list, never a
shell, in a process group of its own, so a timeout stops everything it started (ZAP's JVM, Chromium and its
helpers), with exit TIMED_OUT as under coreutils' `timeout`. Stopping sends SIGTERM to the group first, so a
program that cleans up on it can (Lighthouse's chrome-launcher starts Chrome in a group of its own and kills it
only from its SIGTERM handler), then SIGKILL to what is left. `bounded` caps every run at the scan's deadline,
so no process outlives the scan. `stop_all` stops every running program and starts no new one until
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

TERM_WAIT_SECONDS = 3  # what a stopped program gets to clean up after SIGTERM, before SIGKILL
KILL_WAIT_SECONDS = 5  # what a killed process gets to hand back the output it already wrote
_LIVE: set[subprocess.Popen[bytes]] = set()  # every program `local` is running
_LIVE_LOCK = threading.Lock()
_STOP = threading.Event()


def _text(data: bytes | None) -> str:
    """Process output as text (undecodable bytes replaced, never an error)."""
    return (data or b"").decode("utf-8", "replace")


def _signal(proc: subprocess.Popen[bytes], name: str) -> None:
    """Signal `name` (SIGTERM or SIGKILL) to the process and everything it started (its process group); where
    the platform has no process groups, the process alone is killed."""
    killpg = getattr(os, "killpg", None)
    try:
        if killpg is not None:
            killpg(proc.pid, getattr(signal, name))
        else:
            proc.kill()
    except ProcessLookupError:
        pass


def _stopped(proc: subprocess.Popen[bytes]) -> tuple[bytes | None, bytes | None]:
    """Stops a process that ran out of time: SIGTERM to its group, SIGKILL to the group after
    TERM_WAIT_SECONDS (or as soon as the process exits: nothing of the group outlives it), and the output it
    wrote."""
    out: bytes | None = None
    err: bytes | None = None
    _signal(proc, "SIGTERM")
    try:
        out, err = proc.communicate(timeout=TERM_WAIT_SECONDS)
    except subprocess.TimeoutExpired:
        pass
    _signal(proc, "SIGKILL")
    if out is None:
        try:
            out, err = proc.communicate(timeout=KILL_WAIT_SECONDS)
        except subprocess.TimeoutExpired:  # a grandchild outside the group still holds the pipes
            pass
    return out, err


def local(argv: Sequence[str], *, stdin: bytes | None = None, timeout: float | None = None,
          env: Mapping[str, str] | None = None) -> Ran:
    """Runs `argv` (no shell) with `stdin` and the environment plus `env`, and returns its exit code and output.
    At `timeout` seconds the whole process group is stopped (_stopped) and the exit code is TIMED_OUT. Raises
    OSError when the program cannot start. After stop_all, answers TIMED_OUT without starting anything."""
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
        late_out, late_err = _stopped(proc)
        return Ran(TIMED_OUT, _text(late_out), f"{_text(late_err)}\nkilled after {timeout:g}s")
    finally:
        with _LIVE_LOCK:
            _LIVE.discard(proc)
    return Ran(proc.returncode, _text(out), _text(err))


def _kill_all(procs: list[subprocess.Popen[bytes]]) -> None:
    """SIGKILL to each process's group (a group already gone is skipped)."""
    for proc in procs:
        _signal(proc, "SIGKILL")


def stop_all() -> None:
    """Stop every program `local` is running and start none until reset_stop: SIGTERM to each one's process
    group now, SIGKILL TERM_WAIT_SECONDS later from a timer thread, so the caller (an event loop) never
    blocks."""
    with _LIVE_LOCK:
        _STOP.set()
        running = list(_LIVE)
    for proc in running:
        _signal(proc, "SIGTERM")
    threading.Timer(TERM_WAIT_SECONDS, _kill_all, (running,)).start()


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

_CHILD = """import os, signal, sys, time
data = sys.stdin.read()
if data == "term":
    def cleaned(*_):
        sys.stdout.write("cleaned up")
        sys.exit(0)
    signal.signal(signal.SIGTERM, cleaned)
if data in ("sleep", "term"):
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
        if hasattr(os, "killpg"):
            term = local([sys.executable, child], stdin=b"term", timeout=1)
            assert term.returncode == TIMED_OUT and term.stdout == "cleaned up", ("SIGTERM first", term)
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
