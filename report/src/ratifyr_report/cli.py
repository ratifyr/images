"""What the scanners' command lines share: writing an output to a file or stdout, the --format output with its
side outputs, --progress lines, and the build date from an image's manifest.

Self-check: `python -m ratifyr_report.cli`.
"""
from __future__ import annotations

import json
import sys
from collections.abc import Callable, Mapping
from datetime import date
from pathlib import Path
from typing import Any


def write_out(text: str, out: str | None) -> None:
    """Write to `out`, or to stdout without one."""
    if out:
        Path(out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def write_outputs(render: Mapping[str, Callable[[], str]], fmt: str, out: str | None,
                  also: Mapping[str, str | None]) -> None:
    """`render[fmt]` to `out` (stdout without one), then each `also` format to its path when one was given."""
    write_out(render[fmt](), out)
    for side, path in also.items():
        if path:
            Path(path).write_text(render[side](), encoding="utf-8")


def progress_line(event: Mapping[str, Any]) -> None:
    """One --progress event as a JSON line on stderr, flushed at once."""
    print(json.dumps(event), file=sys.stderr, flush=True)


def manifest_date(manifest: Path) -> str | None:
    """The day an image was built (YYYY-MM-DD, its manifest's built_at); None outside the image."""
    try:
        return date.fromisoformat(str(json.loads(manifest.read_text(encoding="utf-8"))["built_at"])[:10]).isoformat()
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _demo() -> None:
    """Outputs to a file and to stdout, side outputs only when asked for, and the manifest's date."""
    import contextlib
    import io
    import tempfile

    render = {"json": lambda: "{}\n", "md": lambda: "# md\n", "sarif": lambda: "sarif\n"}
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        write_outputs(render, "json", str(work / "r.json"), {"md": str(work / "r.md"), "sarif": None})
        assert sorted(p.name for p in work.iterdir()) == ["r.json", "r.md"]
        assert (work / "r.md").read_text(encoding="utf-8") == "# md\n"
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            write_out("page\n", None)
            progress_line({"event": "done"})
        assert stdout.getvalue() == "page\n" and stderr.getvalue() == '{"event": "done"}\n'
        manifest = work / "manifest.json"
        manifest.write_text('{"built_at": "2026-12-20T05:41:00Z"}', encoding="utf-8")
        assert manifest_date(manifest) == "2026-12-20"
        manifest.write_text('{"built_at": "soon"}', encoding="utf-8")
        assert manifest_date(manifest) is None and manifest_date(work / "missing.json") is None
    print("cli self-check: ok")


if __name__ == "__main__":
    _demo()
