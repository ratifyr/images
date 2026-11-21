#!/usr/bin/env sh
# "No tool installed twice" (design section O): every */tools.json lists the tools an image INSTALLS;
# a tool an image receives by COPY --from another image is listed with "from": "<image>" and is not
# an install. A name installed by two images fails. POSIX sh + python3 (both on every runner).
set -eu
cd "$(dirname "$0")/.."
python3 - <<'PY'
import json, glob, sys, collections
owners = collections.defaultdict(list)
for f in sorted(glob.glob("*/tools.json")):
    doc = json.load(open(f, encoding="utf-8"))
    for t in doc["tools"]:
        if "from" in t:
            continue
        owners[t["name"]].append(doc["image"])
dup = {k: v for k, v in owners.items() if len(v) > 1}
for k, v in sorted(dup.items()):
    print(f"DUPLICATE install: {k} in {', '.join(v)}")
print(f"{sum(len(v) for v in owners.values())} tools across {len(glob.glob('*/tools.json'))} images, {len(dup)} duplicates")
sys.exit(1 if dup else 0)
PY
