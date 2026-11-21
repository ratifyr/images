#!/usr/bin/env bash
# Usage: scripts/image-license-gate.sh <image> <sbom.spdx.json>
# The release pipeline's license step: judge an image's SPDX SBOM against license-policy.json.
#   1. Go modules syft lists from a compiled binary's build info carry no license (a binary has none
#      to read), so they are not judged here; their licenses come from the tool's own source at the
#      pinned tag (the per-tool notices step in lock-bump.yml). The count is printed.
#   2. Python packages syft leaves at NOASSERTION get their license from the image's own *.dist-info
#      metadata (scripts/sbom_licenses.py, shared with ai-dev-workflow); only those directories are
#      extracted from the image.
#   3. scripts/license-policy.mjs (shared) fails any package the policy does not allow, by name.
# Needs docker, GNU tar, python3 and node on PATH (PYTHON overrides python3). The SBOM is not modified.
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: $0 <image> <sbom.spdx.json>" >&2; exit 2; }
image=$1 sbom=$2
here="$(cd "$(dirname "$0")" && pwd)"
py=${PYTHON:-python3}
work="$(mktemp -d)"
cid=""
trap '[ -n "$cid" ] && docker rm "$cid" >/dev/null; rm -rf "$work"' EXIT
mkdir -p "$work/fs"
cid=$(docker create "$image")
# An image without Python packages has no match and tar exits non-zero; that fails closed anyway (a
# Python package left without its metadata keeps NOASSERTION and the gate fails it by name).
docker export "$cid" | tar -x -C "$work/fs" --wildcards --no-same-owner '*.dist-info/*' || true
"$py" -I - "$sbom" "$work/sbom.spdx.json" <<'EOF'
import json, sys
sbom = json.load(open(sys.argv[1], encoding="utf-8"))
go = {p["SPDXID"] for p in sbom.get("packages", []) if "from go module information" in p.get("sourceInfo", "")}
sbom["packages"] = [p for p in sbom["packages"] if p["SPDXID"] not in go]
sbom["relationships"] = [r for r in sbom.get("relationships", []) if r.get("spdxElementId") not in go and r.get("relatedSpdxElement") not in go]
json.dump(sbom, open(sys.argv[2], "w", encoding="utf-8"))
print(f"image-license-gate: {len(go)} Go modules from compiled binaries not judged here (licenses via the per-tool notices)")
EOF
"$py" "$here/sbom_licenses.py" "$work/sbom.spdx.json" "$work/fs"
node "$here/license-policy.mjs" "$work/sbom.spdx.json"
