"""Write uv's Python downloads list for the lock's CPython builds: uv-downloads.py <lock> <dpkg arch>.

uv installs only builds it has metadata for, and its embedded list follows its own release: uv 0.13.12
wanted python-build-standalone 20261201 while the lock pinned 20261110, so `uv python install` asked the
local mirror for files that were never fetched. The lock is the pin; given this list through
UV_PYTHON_DOWNLOADS_JSON_URL, any uv version installs exactly the locked, checksum-checked archives.
Same entry shape as uv's crates/uv-python-managed/download-metadata.json.
"""

import json
import sys


def entries(lock: dict, arch: str) -> dict:
    """One uv download entry per sdks.python row, for the dpkg architecture `arch`."""
    out = {}
    for e in lock["sdks"]["python"]:
        a = e["arch_map"][arch]
        major, minor, patch = (int(n) for n in e["version"].split("."))
        url = e["url_template"].format(build=e["build"], version=e["version"], arch_python=a)
        out[f"cpython-{e['version']}-linux-{a}-gnu"] = {
            "name": "cpython", "arch": {"family": a, "variant": None}, "os": "linux", "libc": "gnu",
            "major": major, "minor": minor, "patch": patch, "prerelease": "",
            "url": url.replace("+", "%2B"), "sha256": e["sha256"][arch], "variant": None, "build": e["build"],
        }
    return out


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as f:
        json.dump(entries(json.load(f), sys.argv[2]), sys.stdout, indent=1)
