#!/usr/bin/env python3
"""SUPPORTED-TOOLCHAINS.md from tools.lock.json's `sdks` block (the toolchain image): the policy
paragraph (design section U, verbatim in ratifyr's README) and one table row per baked SDK."""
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
    "| Runtime | Major | Version | Default | Support | Added |",
    "|---|---|---|---|---|---|",
]
for rt, entries in lock["sdks"].items():
    if rt.startswith("_"):
        continue
    for e in entries:
        out.append(f"| {rt} | {e['major']} | {e['version']} | {'yes' if e.get('default') else ''} | {e.get('support', '')} | {e.get('added', '')} |")
sys.stdout.write("\n".join(out) + "\n")
