#!/usr/bin/env python3
"""gc.yml: stdin = the GitHub packages `versions` JSON for one image (argv[1]); stdout = one line per
version to delete: `<image> <id> <tags> <age>d`. Never a v* tag, never anything with "sources" in a
tag; daily YYYY.MM.DD tags after 30 days; tree-*/sha tags after 90 days; untagged after 1 day."""
import datetime
import json
import re
import sys

image = sys.argv[1]
now = datetime.datetime.now(datetime.timezone.utc)
DAILY = re.compile(r"\d{4}\.\d{2}\.\d{2}")
SHA = re.compile(r"[0-9a-f]{7,40}")
for v in json.load(sys.stdin):
    tags = v["metadata"]["container"]["tags"]
    age = (now - datetime.datetime.fromisoformat(v["created_at"].replace("Z", "+00:00"))).days
    if any(t.startswith("v") and t[1:2].isdigit() for t in tags):
        continue  # never v*
    if any("sources" in t for t in tags):
        continue  # never *-sources
    if any(t == "latest" for t in tags):
        continue
    if not tags and age > 1:
        print(image, v["id"], "untagged", f"{age}d")
    elif any(DAILY.fullmatch(t) for t in tags) and age > 30:
        print(image, v["id"], ",".join(tags), f"{age}d")
    elif any(t.startswith("tree-") or SHA.fullmatch(t) for t in tags) and age > 90:
        print(image, v["id"], ",".join(tags), f"{age}d")
