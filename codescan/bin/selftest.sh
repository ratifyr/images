#!/bin/sh
# L0 selftest (design section U): offline, as the platform user, under 2 minutes. codescan ships
# scanbase's trivy and syft, not scanbase itself, so it checks what scanbase's selftest checks for those:
# - every tool in codescan/tools.txt (trivy and syft included) answers its version command with the
#   version the image was built with
# - /licenses/<tool>/LICENSE non-empty and THIRD-PARTY-NOTICES.md names the tool
# - the OSV offline databases (npm, NuGet, PyPI) and both rule packs at the locked SHAs are present, and
#   semgrep loads every rule of ratifyr's platform pack (--profile ratifyr's semgrep-platform)
# - the trivy database, the CA bundle (TLS for ratifyr's scan-data refresh) and /licenses/LICENSE are present
# - the telemetry and offline env keys are set; uid 10001; no executables under the data dirs
# - nothing under /opt/ratifyr, /opt/aidw or /licenses is world-writable, group-writable or not root's
set -u
fail=0
ok()   { echo "ok   $1"; }
bad()  { echo "FAIL $1"; fail=1; }

C=/opt/ratifyr/codescan
bin() {
  case "$1" in
    semgrep|checkov|lizard|interrogate) echo "$C/venv/bin/$1" ;;
    bandit) echo "$C/bandit/bin/bandit" ;;
    jscpd) echo "$C/node/bin/node $C/lint/node_modules/jscpd/run-jscpd.js" ;;
    eslint) echo "$C/node/bin/node $C/lint/node_modules/eslint/bin/eslint.js" ;;
    *) echo "/opt/ratifyr/tools/$1/bin/$1" ;;
  esac
}
while read -r tool ver; do
  b="$(bin "$tool")"
  # shellcheck disable=SC2086  # $b is "node <script>" for the Node tools
  out="$($b --version 2>&1 || $b version 2>&1)"
  echo "$out" | grep -q "$ver" && ok "$tool $ver" || bad "$tool: expected $ver, got: $(echo "$out" | head -1)"
  [ -s "/licenses/$tool/LICENSE" ] && ok "/licenses/$tool/LICENSE" || bad "/licenses/$tool/LICENSE missing"
  grep -q "^### $tool\$" /licenses/THIRD-PARTY-NOTICES.md && ok "notices list $tool" || bad "THIRD-PARTY-NOTICES.md does not list $tool"
done < "$C/tools.txt"

for e in npm NuGet PyPI; do
  [ -s "/opt/ratifyr/data/osv/osv-scalibr/$e/all.zip" ] && ok "OSV $e database" || bad "OSV $e database missing"
done
for sha in $(sed -n 's/.*"\([0-9a-f]\{40\}\)".*/\1/p' "$C/manifest.json"); do
  grep -q " $sha " "$C/semgrep-rules/MANIFEST" && ok "rule pack $sha" || bad "rule pack $sha not in MANIFEST"
done
[ -L /opt/aidw/semgrep-rules ] && [ -n "$(find /opt/aidw/semgrep-rules/ -name '*.yaml' | head -1)" ] && ok "rule ids at /opt/aidw/semgrep-rules" || bad "/opt/aidw/semgrep-rules missing"
# The platform pack (--profile ratifyr): semgrep-platform's parser fails the tool unless semgrep loaded every
# PLATFORM_ARTIFACT_RULE_IDS and BYPASS_RULE_IDS rule from PLATFORM_RULES_DIR, so a clean run proves the pack.
P=/opt/aidw/semgrep-rules/aidw-platform
t="$(mktemp -d)"; echo "x = 1" > "$t/a.py"
"$C/bin/codescan" scan "$t" --profile ratifyr --tools semgrep-platform --out "$t/r.json" >/dev/null 2>&1; rc=$?
[ -s "$P/NOTICE" ] && [ "$rc" = "0" ] && ok "platform rule pack at $P" || bad "platform rule pack at $P: scan exit $rc, $(grep -o '"notes": "[^"]*' "$t/r.json" 2>/dev/null | head -1)"
rm -rf "$t"
# The pack's own rule tests: every ruleid/ok annotation in its fixtures, against the semgrep this image ships.
# semgrep --test exits 0 when it finds no tests at all, so the pass line itself is required.
t="$(mktemp -d)"
HOME="$t" "$C/venv/bin/semgrep" --test --metrics off --config "$P" "$C/semgrep-platform-tests" > "$t/out" 2>&1 \
  && grep -q "All tests passed" "$t/out" && ok "platform rule tests: $(grep -m1 -o '[0-9]*/[0-9]*' "$t/out")" \
  || bad "platform rule tests: $(grep -m1 -i -E 'fail|no unit tests' "$t/out")"
rm -rf "$t"
[ "$(readlink -f /usr/local/bin/node)" = "$C/node/bin/node" ] && ok "node at /usr/local/bin/node" || bad "/usr/local/bin/node is not codescan's node"
[ "$(readlink -f /usr/local/bin/bandit)" = "$C/bandit/bin/bandit" ] && ok "bandit at /usr/local/bin/bandit" || bad "/usr/local/bin/bandit is not codescan's bandit"
[ -x "$C/bandit/bin/bandit" ] && [ ! -e "$C/venv/bin/bandit" ] && ok "bandit in its own venv only" || bad "bandit is not (only) in $C/bandit"
[ -s "$C/sbom.spdx.json" ] && ok "codescan SBOM baked" || bad "codescan SBOM missing"
[ -s /opt/ratifyr/data/trivy/db/trivy.db ] && ok "trivy DB present" || bad "trivy DB missing"
[ -s /licenses/LICENSE ] && ok "/licenses/LICENSE" || bad "/licenses/LICENSE missing"
[ -s /etc/ssl/certs/ca-certificates.crt ] && ok "CA bundle" || bad "no CA bundle: /etc/ssl/certs/ca-certificates.crt"
[ ! -e /opt/ratifyr/tools/grype ] && [ ! -e /opt/ratifyr/data/grype ] && [ ! -e /opt/ratifyr/tools/cosign ] \
  && ok "no grype, grype DB or cosign" || bad "grype, its DB or cosign shipped again"

for k in SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0 npm_config_update_notifier=false DO_NOT_TRACK=1 \
         TRIVY_SKIP_VERSION_CHECK=true TRIVY_SKIP_DB_UPDATE=true SYFT_CHECK_FOR_APP_UPDATE=false; do
  n="${k%%=*}"; v="${k#*=}"
  cur="$(printenv "$n" || true)"  # ENV values are exported, so no eval is needed
  [ "$cur" = "$v" ] && ok "env $k" || bad "env $n=$cur (want $v)"
done
[ "$(id -u)" = "10001" ] && ok "uid 10001" || bad "running as uid $(id -u)"
cnt="$(find /opt/ratifyr/data -type f -perm /111 2>/dev/null | wc -l)"
[ "$cnt" = "0" ] && ok "no executables under data/" || bad "$cnt executables under data/"
ww="$(find /opt/ratifyr /opt/aidw /licenses -perm -o+w ! -type l 2>/dev/null | head -3)"
[ -z "$ww" ] && ok "nothing world-writable" || bad "world-writable: $ww"
nr="$(find /opt/ratifyr /licenses ! -type l \( ! -user 0 -o ! -group 0 -o -perm -g+w \) 2>/dev/null | head -3)"
[ -z "$nr" ] && ok "root-owned, not group-writable" || bad "not root-owned or group-writable: $nr"

[ "$fail" = "0" ] && echo "codescan selftest OK" || { echo "codescan selftest FAILED"; exit 1; }
