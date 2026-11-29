#!/usr/bin/env python3
"""Re-resolve the sha256 fields in tools.lock.json from each tool's upstream checksums file (after
Renovate bumped `version`). Only github-releases entries with `checksums_url` and `url_template`.
Stdlib only; needs network. `--check` exits 1 if anything would change (nightly guard)."""
from __future__ import annotations

import json
import pathlib
import re
import sys
import urllib.request

LOCK = pathlib.Path(__file__).resolve().parents[1] / "tools.lock.json"


def asset_name(tool: dict, arch: str) -> str:
    """The release asset file name for one architecture, from the lock's url_template."""
    amap = tool.get("arch_map", {})
    fmt = {"version": tool["version"], "arch": arch}
    for key in re.findall(r"\{(arch_\w+)\}", tool["url_template"]):  # {arch_trivy}, {arch_mise}, ...
        fmt[key] = amap.get(arch, arch)
    return tool["url_template"].format(**fmt).rsplit("/", 1)[1]


def main() -> int:
    """Re-resolve every github-releases sha256 from the upstream checksum files (--check: report only)."""
    check = "--check" in sys.argv
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    changed = []
    for name, t in lock["tools"].items():
        if t.get("datasource") != "github-releases" or not t.get("checksums_url") or not t.get("url_template"):
            continue
        if "{arch}" in t["checksums_url"]:  # one sha384 file per archive (chisel): not a sha256 list, refreshed by hand
            continue
        with urllib.request.urlopen(t["checksums_url"].format(version=t["version"]), timeout=60) as r:
            sums = r.read().decode()
        # "sha  name", "sha *name" (binary mode) or "sha  ./name" (mise)
        table = {line.split()[1].lstrip("*").removeprefix("./"): line.split()[0] for line in sums.splitlines() if len(line.split()) >= 2}
        for arch in ("amd64", "arm64"):
            want = table.get(asset_name(t, arch))
            if want is None:
                print(f"{name}: no checksum line for {asset_name(t, arch)}")
                return 1
            if t["sha256"].get(arch) != want:
                changed.append(f"{name}[{arch}] {t['sha256'].get(arch)} -> {want}")
                t["sha256"][arch] = want
    if changed:
        print("\n".join(changed))
        if check:
            return 1
        LOCK.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
    print(f"{len(changed)} sha256 fields {'would change' if check else 'updated'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
