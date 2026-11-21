#!/usr/bin/env python3
"""drift.yml step 2: read a scanbase manifest.json and print one line per vulnerability database
older than 2 days. Prints nothing when every database is fresh."""
import datetime
import json
import sys

MAX_DAYS = 2
manifest = json.load(open(sys.argv[1], encoding="utf-8"))
now = datetime.datetime.now(datetime.timezone.utc)
for name, db in (manifest.get("databases") or {}).items():
    when = datetime.datetime.fromisoformat(db["updated_at"].replace("Z", "+00:00"))
    if (now - when).days > MAX_DAYS:
        print(f"scanbase {name} DB is older than {MAX_DAYS} days ({db['updated_at']})")
