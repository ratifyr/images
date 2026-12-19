#!/usr/bin/env python3
"""Carry vendor-blocked accepted findings to a Renovate bump's new pins (owner decision 2026-12-19).

An entry in .trivyignore.yaml marked "carry": "newest-release" accepts a finding that no signed release
of the component fixes yet. Its judged_against versions name the pins it was judged at, and
`trivyignore.py check` fails when a pin moves, so a person re-judges. On a Renovate lock-bump PR the move
is to the newest release past the cool-off (Renovate proposes nothing else), which is exactly the
release the judgment is about: this rewrites those versions to the new pins, records the carry in the
statement, and leaves everything else (expiry included) alone. lock-bump.yml runs it on Renovate
branches only; any other pin move still fails to a person. The PR's own image build then scans the new
binaries: a carried entry the new release no longer needs is harmless and goes at the next re-judge.

  ignore-carry.py              rewrite .trivyignore.yaml in place; prints each carry
  ignore-carry.py --selftest   offline
"""
from __future__ import annotations

import datetime as dt
import json
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from trivyignore import pinned  # noqa: E402 -- the shared script, beside this one

ROOT = pathlib.Path(__file__).resolve().parents[1]


def carry(root: pathlib.Path, today: str) -> list[str]:
    """Move every carry-marked entry's drifted judged_against versions to their pins; the carries made."""
    path = root / ".trivyignore.yaml"
    doc = json.loads(path.read_text(encoding="utf-8"))
    done: list[str] = []
    for e in doc["vulnerabilities"]:
        if e.get("carry") != "newest-release":
            continue
        moved = []
        for j in e["judged_against"]:
            now = pinned(root, j["pin"])
            if now and now != j["version"]:
                moved.append(f"{j['tool']} {j['version']} -> {now}")
                j["version"] = now
        if moved:
            e["statement"] += f" Carried on {today} with a Renovate bump to the newest release: {'; '.join(moved)}."
            done.append(f"{e['id']}: {'; '.join(moved)}")
    if done:
        path.write_bytes((json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
    return done


def _selftest() -> None:
    """A carry-marked entry follows its moved pin and says so; an unmarked one is left to fail drift."""
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        (root / "tools.lock.json").write_text(json.dumps({"tools": {"x": {"version": "2.0"}}}), encoding="utf-8")
        entry = {"id": "CVE-1", "statement": "s.", "judged_against": [
            {"tool": "x", "version": "1.0", "pin": "tools.lock.json:tools.x.version"}]}
        (root / ".trivyignore.yaml").write_text(json.dumps({"vulnerabilities": [
            {**entry, "carry": "newest-release"}, {**entry, "id": "CVE-2"}]}), encoding="utf-8")
        assert carry(root, "2026-12-20") == ["CVE-1: x 1.0 -> 2.0"]
        a, b = json.loads((root / ".trivyignore.yaml").read_text(encoding="utf-8"))["vulnerabilities"]
        assert a["judged_against"][0]["version"] == "2.0" and "Carried on 2026-12-20" in a["statement"], a
        assert b["judged_against"][0]["version"] == "1.0" and b["statement"] == "s.", b
        assert carry(root, "2026-12-21") == []
    print("ignore-carry selftest: ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        _selftest()
    else:
        for line in carry(ROOT, dt.date.today().isoformat()):
            print(f"carried {line}")
