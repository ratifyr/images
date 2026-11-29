#!/usr/bin/env python3
"""drift.yml step 1: for every github-releases entry in tools.lock.json, compare the pinned version
with the latest stable upstream release; print one line per pin more than 30 days behind. Prints
nothing when every pin is current. Stdlib + gh.
  drift-pins.py                              latest releases via `gh api` (GH_TOKEN)
  drift-pins.py --offline-fixture FILE [--now ISO]  latest releases from FILE: {"owner/repo": {"tag_name",
                                             "published_at"}}; proves the logic without the network
  drift-pins.py --selftest                   the canned fixture under scripts/fixtures/drift"""
import datetime
import json
import pathlib
import subprocess
import sys
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
LOCK = HERE.parent / "tools.lock.json"
MAX_DAYS = 30


def behind(tools: dict, latest_of, now: datetime.datetime) -> list:
    """One line per github-releases pin more than MAX_DAYS behind the latest stable release."""
    out = []
    for name, t in tools.items():
        if t.get("datasource") != "github-releases":
            continue
        rel = latest_of(t["package"])
        latest = rel["tag_name"].lstrip("v")
        if latest == t["version"]:
            continue
        published = datetime.datetime.fromisoformat(rel["published_at"].replace("Z", "+00:00"))
        age = (now - published).days
        if age > MAX_DAYS:
            out.append(f"{name} {t['version']} is {age} days behind {latest}")
    return out


def _gh_latest(package: str) -> dict:
    """The latest stable release of owner/repo from the GitHub API."""
    path = f"repos/{package}/releases/latest"
    try:
        return json.loads(subprocess.check_output(["gh", "api", path]))
    except subprocess.CalledProcessError:
        # An org with an IP allow list (aquasecurity) refuses the Actions token on its public repos;
        # the anonymous API answers.
        with urllib.request.urlopen(f"https://api.github.com/{path}", timeout=30) as r:
            return json.load(r)


def _arg(name: str):
    """The value after a command-line flag, or None."""
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else None


def _selftest() -> None:
    """behind() on canned releases: current, recently behind and long behind pins."""
    fixture = json.loads((HERE / "fixtures/drift/releases.json").read_text(encoding="utf-8"))
    tools = {
        "current": {"datasource": "github-releases", "package": "acme/current", "version": "1.2.0"},
        "fresh-behind": {"datasource": "github-releases", "package": "acme/fresh", "version": "2.0.0"},
        "stale": {"datasource": "github-releases", "package": "acme/stale", "version": "0.9.0"},
        "pypi-tool": {"datasource": "pypi", "package": "whatever", "version": "1.0"},
    }
    now = datetime.datetime(2026, 11, 23, tzinfo=datetime.timezone.utc)
    got = behind(tools, fixture.__getitem__, now)
    assert got == ["stale 0.9.0 is 53 days behind 1.0.0"], got  # a 10-day-old release is inside the window
    print("drift-pins self-check: ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        _selftest()
        sys.exit(0)
    fixture_file = _arg("--offline-fixture")
    if fixture_file:
        latest_of = json.loads(pathlib.Path(fixture_file).read_text(encoding="utf-8")).__getitem__
    else:
        latest_of = _gh_latest
    now = datetime.datetime.fromisoformat(_arg("--now")) if _arg("--now") else datetime.datetime.now(datetime.timezone.utc)
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    for line in behind(lock["tools"], latest_of, now):
        print(line)
