#!/usr/bin/env python3
"""drift.yml step 2: read a scanbase manifest.json and print one line per vulnerability database
older than 2 days. Prints nothing when every database is fresh.
  drift-data.py manifest.json
  drift-data.py --selftest"""
import datetime
import json
import sys

MAX_DAYS = 2


def stale(manifest: dict, now: datetime.datetime) -> list:
    """One line per scanbase database older than MAX_DAYS."""
    out = []
    for name, db in (manifest.get("databases") or {}).items():
        when = datetime.datetime.fromisoformat(db["updated_at"].replace("Z", "+00:00"))
        if (now - when).days > MAX_DAYS:
            out.append(f"scanbase {name} DB is older than {MAX_DAYS} days ({db['updated_at']})")
    return out


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        now = datetime.datetime(2026, 11, 23, 12, tzinfo=datetime.timezone.utc)
        canned = {"databases": {"trivy": {"updated_at": "2026-11-23T01:00:00Z"}, "osv-npm": {"updated_at": "2026-11-19T00:00:00Z"}}}
        assert stale(canned, now) == ["scanbase osv-npm DB is older than 2 days (2026-11-19T00:00:00Z)"], stale(canned, now)
        assert stale({}, now) == []
        print("drift-data self-check: ok")
        sys.exit(0)
    for line in stale(json.load(open(sys.argv[1], encoding="utf-8")), datetime.datetime.now(datetime.timezone.utc)):
        print(line)
