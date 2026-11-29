#!/usr/bin/env python3
"""The copyleft tools an image installs from a GitHub release, as an SPDX JSON document the sources job
reads beside the image SBOM: syft finds no package inside some static binaries (hadolint's Haskell
binary), so the source of a GPL tool would otherwise be missed. A tool counts when <image>/tools.json
installs it itself (no "from") and its tools.lock.json license names an id license-policy.json classes
copyleft_process. Its source is the upstream tag (pkg:github), which release-sources.py fetches.
  lock-components.py <image>      print the document
  lock-components.py --selftest"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]


def components(image: str, root: pathlib.Path = ROOT) -> dict:
    """SPDX packages for the image's own lock tools, with their declared licenses."""
    lock = json.loads((root / "tools.lock.json").read_text(encoding="utf-8"))["tools"]
    copyleft = set(json.loads((root / "license-policy.json").read_text(encoding="utf-8"))["copyleft_process"])
    own = [t["name"] for t in json.loads((root / image / "tools.json").read_text(encoding="utf-8"))["tools"] if "from" not in t]
    packages = []
    for name in own:
        t = lock.get(name) or {}
        ids = set(re.split(r"\s+(?:AND|OR|WITH)\s+", t.get("license", "")))
        if t.get("datasource") not in ("github-releases", "github-tags") or not ids & copyleft:
            continue
        tag = ("v" if (t.get("extract_version") or "").startswith("^v") else "") + t["version"]
        packages.append({"name": name, "versionInfo": tag, "licenseDeclared": t["license"],
                         "externalRefs": [{"referenceType": "purl", "referenceLocator": f"pkg:github/{t['package']}@{tag}"}]})
    return {"spdxVersion": "SPDX-2.3", "name": f"{image}-lock-components", "packages": packages}


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        doc = components("imagescan")
        refs = [r["referenceLocator"] for p in doc["packages"] for r in p["externalRefs"]]
        assert any(r.startswith("pkg:github/hadolint/hadolint@v") for r in refs), refs
        assert "dockle" not in [p["name"] for p in doc["packages"]], "dockle is Apache-2.0"
        assert components("scanbase")["packages"] == [], "scanbase installs no copyleft release binary"
        print("lock-components self-check: ok")
        sys.exit(0)
    print(json.dumps(components(sys.argv[1]), indent=2))
