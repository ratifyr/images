#!/bin/sh
# L0 selftest (design section U): offline, as the platform user, under 2 minutes. First scanbase's own
# selftest (its tools, databases, env, uid, permissions), then codescan's layer:
# - every tool in codescan/tools.txt answers its version command with the locked version
# - /licenses/<tool>/LICENSE non-empty and THIRD-PARTY-NOTICES.md names the tool
# - the OSV offline databases (npm, NuGet, PyPI) and both rule packs at the locked SHAs are present
# - the telemetry env keys are set; no executables under the OSV data dir
set -u
fail=0
ok()   { echo "ok   $1"; }
bad()  { echo "FAIL $1"; fail=1; }

/opt/ratifyr/bin/selftest.sh || fail=1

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
[ "$(readlink -f /usr/local/bin/node)" = "$C/node/bin/node" ] && ok "node at /usr/local/bin/node" || bad "/usr/local/bin/node is not codescan's node"
[ "$(readlink -f /usr/local/bin/bandit)" = "$C/bandit/bin/bandit" ] && ok "bandit at /usr/local/bin/bandit" || bad "/usr/local/bin/bandit is not codescan's bandit"
[ -x "$C/bandit/bin/bandit" ] && [ ! -e "$C/venv/bin/bandit" ] && ok "bandit in its own venv only" || bad "bandit is not (only) in $C/bandit"
[ -s "$C/sbom.spdx.json" ] && ok "codescan SBOM baked" || bad "codescan SBOM missing"

for k in SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0 npm_config_update_notifier=false DO_NOT_TRACK=1; do
  n="${k%%=*}"; v="${k#*=}"
  cur="$(printenv "$n" || true)"  # ENV values are exported, so no eval is needed
  [ "$cur" = "$v" ] && ok "env $k" || bad "env $n=$cur (want $v)"
done
cnt="$(find /opt/ratifyr/data/osv -type f -perm /111 2>/dev/null | wc -l)"
[ "$cnt" = "0" ] && ok "no executables under data/osv" || bad "$cnt executables under data/osv"
ww="$(find "$C" /opt/aidw -perm -o+w ! -type l 2>/dev/null | head -3)"
[ -z "$ww" ] && ok "nothing world-writable in codescan" || bad "world-writable: $ww"

[ "$fail" = "0" ] && echo "codescan selftest OK" || { echo "codescan selftest FAILED"; exit 1; }
