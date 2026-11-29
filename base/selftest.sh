#!/usr/bin/env bash
# L0 selftest for base: scripts/base-selftest.sh with no runtime probe (the image runs nothing on its own).
exec "$(dirname "$0")/../scripts/base-selftest.sh" "$1"
