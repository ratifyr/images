#!/usr/bin/env python3
"""SUPPORTED-TOOLCHAINS.md from tools.lock.json's `sdks` block (toolchain image). Stub until the
toolchain image lands: prints the policy paragraph (design section U, verbatim in ratifyr's README)
and whatever the block holds."""
import json
import pathlib
import sys

lock = json.loads((pathlib.Path(__file__).resolve().parents[1] / "tools.lock.json").read_text(encoding="utf-8"))
out = [
    "# Supported toolchains",
    "",
    "The toolchain image carries the two newest GA majors of each runtime (.NET, Node.js and Python) and defaults to the newest. "
    "A new major is added on its GA day (never a preview or RC); the major two back leaves the image in the same change and stays "
    "available on demand. A repository selects its runtime with the file its ecosystem already uses (`global.json`, "
    "`.nvmrc`/`.node-version`/`engines`, `.python-version`/`requires-python`). Frameworks and their CLIs are not part of the image.",
    "",
]
for rt, versions in lock["sdks"].items():
    if rt.startswith("_"):
        continue
    out.append(f"- **{rt}**: " + (", ".join(str(v) for v in versions) if versions else "(not built yet)"))
sys.stdout.write("\n".join(out) + "\n")
