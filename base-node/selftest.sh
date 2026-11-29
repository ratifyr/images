#!/usr/bin/env bash
# L0 selftest for base-node: scripts/base-selftest.sh plus an offline runtime probe.
exec "$(dirname "$0")/../scripts/base-selftest.sh" "$1" node -e "console.log(process.version, process.versions.openssl, Intl.DateTimeFormat().resolvedOptions().timeZone)"
