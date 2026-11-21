#!/usr/bin/env python3
"""drift.yml step 1: for every github-releases entry in tools.lock.json, compare the pinned version
with the latest stable upstream release (via `gh api`); print one line per pin more than 30 days
behind. Prints nothing when every pin is current. Stdlib + gh."""
import datetime
import json
import pathlib
import subprocess

LOCK = pathlib.Path(__file__).resolve().parents[1] / "tools.lock.json"
MAX_DAYS = 30

lock = json.loads(LOCK.read_text(encoding="utf-8"))
now = datetime.datetime.now(datetime.timezone.utc)
for name, t in lock["tools"].items():
    if t.get("datasource") != "github-releases":
        continue
    rel = json.loads(subprocess.check_output(["gh", "api", f"repos/{t['package']}/releases/latest"]))
    latest = rel["tag_name"].lstrip("v")
    if latest == t["version"]:
        continue
    published = datetime.datetime.fromisoformat(rel["published_at"].replace("Z", "+00:00"))
    age = (now - published).days
    if age > MAX_DAYS:
        print(f"{name} {t['version']} is {age} days behind {latest}")
