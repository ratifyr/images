#!/usr/bin/env bash
# L0 selftest for base-python: scripts/base-selftest.sh plus an offline runtime probe.
exec "$(dirname "$0")/../scripts/base-selftest.sh" "$1" python3 -c "import ssl, sqlite3, ctypes, lzma, bz2, uuid, zlib, decimal, json, venv; print(ssl.OPENSSL_VERSION)"
