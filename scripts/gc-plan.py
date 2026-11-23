#!/usr/bin/env python3
"""gc.yml: stdin = the GitHub packages `versions` JSON for one image (argv[1]); stdout = one line per
version to delete: `<image> <id> <tags> <age>d`. Never a v* tag, never anything with "sources" in a
tag, never `latest`, never a digest ratifyr's release lock pins (--keep FILE: any text, every
sha256:<64 hex> in it is kept); daily YYYY.MM.DD tags after 30 days; tree-*/sha tags after 90 days;
untagged after 1 day.
  gc-plan.py <image> [--keep FILE] < versions.json
  gc-plan.py --selftest"""
import datetime
import json
import re
import sys

DAILY = re.compile(r"\d{4}\.\d{2}\.\d{2}")
SHA = re.compile(r"[0-9a-f]{7,40}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def plan(image: str, versions: list, keep: set, now: datetime.datetime) -> list:
    out = []
    for v in versions:
        tags = v["metadata"]["container"]["tags"]
        age = (now - datetime.datetime.fromisoformat(v["created_at"].replace("Z", "+00:00"))).days
        if v.get("name") in keep:
            continue  # ratifyr's release lock pins this digest
        if any(t.startswith("v") and t[1:2].isdigit() for t in tags):
            continue  # never v*
        if any("sources" in t for t in tags):
            continue  # never *-sources
        if any(t == "latest" for t in tags):
            continue
        if not tags and age > 1:
            out.append(f"{image} {v['id']} untagged {age}d")
        elif any(DAILY.fullmatch(t) for t in tags) and age > 30:
            out.append(f"{image} {v['id']} {','.join(tags)} {age}d")
        elif any(t.startswith("tree-") or SHA.fullmatch(t) for t in tags) and age > 90:
            out.append(f"{image} {v['id']} {','.join(tags)} {age}d")
    return out


def _selftest() -> None:
    now = datetime.datetime(2026, 11, 23, tzinfo=datetime.timezone.utc)
    def ago(d):
        return (now - datetime.timedelta(days=d)).isoformat().replace("+00:00", "Z")
    pinned = "sha256:" + "a" * 64
    def v(i, tags, days, name=""):
        return {"id": i, "name": name or f"sha256:{i:064x}", "created_at": ago(days), "metadata": {"container": {"tags": tags}}}
    versions = [v(1, ["2026.10.01"], 53), v(2, ["2026.11.20"], 3), v(3, ["v0.1.0"], 400), v(4, ["2026.09.01"], 83, pinned),
                v(5, ["tree-abc"], 95), v(6, ["abc1234"], 60), v(7, [], 2), v(8, ["v0.1.0-sources"], 400), v(9, ["latest"], 200)]
    got = [line.split()[1] for line in plan("scanbase", versions, {pinned}, now)]
    assert got == ["1", "5", "7"], got  # old daily, old tree-*, untagged; never v*, sources, latest or a pinned digest
    assert DIGEST.findall(f"BASE=ghcr.io/ratifyr/scanbase@{pinned}\n# zeros: sha256:{'0' * 64}") == [pinned, "sha256:" + "0" * 64]
    print("gc-plan self-check: ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        _selftest()
        sys.exit(0)
    keep = set()
    if "--keep" in sys.argv:
        keep = set(DIGEST.findall(open(sys.argv[sys.argv.index("--keep") + 1], encoding="utf-8").read()))
    for line in plan(sys.argv[1], json.load(sys.stdin), keep, datetime.datetime.now(datetime.timezone.utc)):
        print(line)
