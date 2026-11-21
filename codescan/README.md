# codescan

Built in the next Phase 1b step. `FROM scanbase` plus semgrep with the MIT rule packs (never the
registry packs), checkov, bandit, jscpd, the eslint-security toolchain, osv-scanner with its offline
database, scc, lizard, interrogate and gitleaks under `/opt/ratifyr/codescan/`; CLI
`scan | tools | selftest | smoke | version`; JSON, SARIF and Markdown output; exit codes 0/1/2; an
`action.yml`; shields endpoint JSON for the Phase A badge.

The scanners, parsers, deduplication and SARIF writer are extracted from ratifyr's
`agent/src/repo_scan.py` (6,066 lines, about 20 parsers, nine of them ratifyr-only and staying in
the sandbox). That extraction is a separate task because the file is being edited for the Phase 1
remediation right now; the parity gate (codescan on ratifyr's own tree reproduces the Phase 1
numbers) decides when the agent's adapter replaces the old path.

`tools.json` already lists what this image installs and what it receives from scanbase, so
`scripts/check-no-duplicate-tools.sh` guards the split from day one.
