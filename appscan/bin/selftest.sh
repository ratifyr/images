#!/bin/sh
# L0 selftest (design section U): offline (`docker run --network none`), as the platform user, under 2 minutes.
# - every tool in appscan/tools.txt answers its version command with the version the image was built with,
#   has /licenses/<tool>/LICENSE, and THIRD-PARTY-NOTICES.md names it
# - ZAP's pruned add-ons are absent; its JRE is private (no java on PATH, no JAVA_HOME)
# - chromium-headless-shell has every shared library, prints a page's DOM, and Playwright launches it at the
#   pinned version; lighthouse.mjs's chrome-launcher resolves
# - ZAP in -cmd mode, as a scan starts it, listens on loopback only and never on 8080 (/proc/net/tcp and
#   tcp6 polled through a short plan)
# - the SBOM, manifest, CA bundle and /licenses/LICENSE are present; telemetry env keys set; uid 10001
# - nothing under /opt/ratifyr or /licenses is world-writable, group-writable or not root's
set -u
fail=0
ok()   { echo "ok   $1"; }
bad()  { echo "FAIL $1"; fail=1; }

A=/opt/ratifyr/appscan
Z=$A/zap
NM=$A/node/lib/node_modules
T="$(mktemp -d)"
zap() { d=$1; shift; JAVA_HOME="$Z/jre" JAVA_TOOL_OPTIONS="-XX:-UsePerfData -Djava.io.tmpdir=$T" "$Z/zap.sh" -cmd -silent -dir "$T/zap-$d" "$@"; }
version() {
  case "$1" in
    zap) zap v -version 2>&1 ;;
    temurin-jre) "$Z/jre/bin/java" -XX:-UsePerfData -version 2>&1 ;;
    lighthouse) lighthouse --version 2>&1 ;;
    playwright) node "$NM/playwright/cli.js" --version 2>&1 ;;
    chromium-headless-shell) "$CHROME_PATH" --version 2>&1 ;;
    node) node --version 2>&1 ;;
    *) echo "no version command for $1" ;;
  esac
}
while read -r tool ver; do
  out="$(version "$tool")"
  echo "$out" | grep -qF "$ver" && ok "$tool $ver" || bad "$tool: expected $ver, got: $(echo "$out" | tail -1)"
  [ -s "/licenses/$tool/LICENSE" ] && ok "/licenses/$tool/LICENSE" || bad "/licenses/$tool/LICENSE missing"
  grep -q "^### $tool\$" /licenses/THIRD-PARTY-NOTICES.md && ok "notices list $tool" || bad "THIRD-PARTY-NOTICES.md does not list $tool"
done < "$A/tools.txt"
[ "$(grep -c . "$A/tools.txt")" = "6" ] && ok "six tools in tools.txt" || bad "tools.txt: $(tr '\n' ' ' < "$A/tools.txt")"
for id in LGPL-2.1-only EPL-1.0 CDDL-1.1 Classpath-exception-2.0; do
  [ -s "/licenses/zap/$id.txt" ] && ok "/licenses/zap/$id.txt" || bad "/licenses/zap/$id.txt missing"
done

left="$(ls "$Z/plugin" | grep -E '^(jwt|selenium|webdriverlinux|spiderAjax|client|hud|fuzz|zest)-')"
[ -z "$left" ] && ok "ZAP add-ons pruned" || bad "ZAP add-ons still present: $left"
[ -z "$(command -v java)" ] && [ -z "${JAVA_HOME:-}" ] && ok "JRE private: no java on PATH, no JAVA_HOME" \
  || bad "java on PATH ($(command -v java)) or JAVA_HOME=${JAVA_HOME:-}"

missing="$(ldd "$CHROME_PATH" 2>&1 | grep 'not found')"
[ -z "$missing" ] && ok "chromium-headless-shell libraries" || bad "chromium-headless-shell lacks: $missing"
dom="$("$CHROME_PATH" --no-sandbox --disable-gpu --dump-dom 'data:text/html,<p id=x>appscan-ok</p>' 2>"$T/chrome.err")"
echo "$dom" | grep -q 'appscan-ok' && ok "chromium-headless-shell renders a page" \
  || bad "chromium-headless-shell --dump-dom: $(tail -3 "$T/chrome.err")"
pw="$(NODE_PATH="$NM" node -e '
  const { chromium } = require("playwright");
  require.resolve("lighthouse/node_modules/chrome-launcher");
  chromium.launch({ executablePath: process.env.CHROME_PATH }).then(async (b) => {
    const p = await b.newPage(); await p.setContent("<p>appscan-ok</p>");
    console.log(b.version(), await p.textContent("p")); await b.close();
  }).catch((e) => { console.log(String(e).split("\n")[0]); process.exit(1); });' 2>&1)"
want="$(sed -n 's/^chromium-headless-shell //p' "$A/tools.txt")"
[ "$pw" = "$want appscan-ok" ] && ok "Playwright launches chromium-headless-shell $want" || bad "Playwright launch: $pw"

# ZAP -cmd, started with the scan's own argv (appscan.zap.command), on a plan that only waits while the sockets
# table is read every half second. ZAP always opens its proxy/API and its OAST callback server; every LISTEN
# (state 0A) row must be loopback (127.0.0.1, ::ffff:127.0.0.1 or ::1) and none on 8080. Nothing else runs here.
mkdir -p "$T/zh/tmp"
cat > "$T/plan.yaml" <<'EOF'
env:
  contexts:
    - name: selftest
      urls: ["http://127.0.0.1:9"]
jobs:
  - type: delay
    parameters:
      time: "00:00:08"
EOF
"$A/venv/bin/python" -I -c 'import os, sys
from appscan.zap import command
argv, env = command(sys.argv[1], sys.argv[2])
os.execve(argv[0], argv, {**os.environ, **env})' "$T/zh" "$T/plan.yaml" > "$T/zap.log" 2>&1 &
zpid=$!
listening=""; outside=""; seen=0
while kill -0 "$zpid" 2>/dev/null; do
  listening="$listening $(awk 'FNR > 1 && $4 == "0A" { print $2 }' /proc/net/tcp /proc/net/tcp6 2>/dev/null)"
  outside="$outside $(awk 'FNR > 1 && $4 == "0A" { split($2, a, ":"); if (a[2] == "1F90" || (a[1] !~ /^(0100007F|0000000000000000FFFF00000100007F|00000000000000000000000001000000)$/)) print $2 }' \
    /proc/net/tcp /proc/net/tcp6 2>/dev/null)"
  seen=$((seen + 1)); sleep 0.5
done
wait "$zpid"; rc=$?
[ "$rc" = "0" ] && [ "$seen" -gt 10 ] && ok "ZAP -cmd plan ran (exit 0, ${seen} samples)" \
  || bad "ZAP -cmd plan: exit $rc after $seen samples: $(tail -3 "$T/zap.log")"
n="$(echo $listening | tr ' ' '\n' | sort -u | grep -c .)"
[ -z "$(echo $outside)" ] && ok "ZAP -cmd listens on loopback only ($n sockets, none on 8080)" \
  || bad "ZAP -cmd listened beyond loopback or on 8080: $(echo $outside | tr ' ' '\n' | sort -u | tr '\n' ' ')"

[ "$(appscan version | sed -n 's/^ *"appscan": "\(.*\)",$/\1/p')" = "$(sed -n 's/.*"appscan": *"\([^"]*\)".*/\1/p' "$A/manifest.json")" ] \
  && ok "appscan version is the manifest's" || bad "appscan version: $(appscan version 2>&1 | head -3)"
[ -s "$A/sbom.spdx.json" ] && ok "appscan SBOM baked" || bad "appscan SBOM missing"
[ -s /licenses/LICENSE ] && ok "/licenses/LICENSE" || bad "/licenses/LICENSE missing"
[ -s /etc/ssl/certs/ca-certificates.crt ] && ok "CA bundle" || bad "no CA bundle: /etc/ssl/certs/ca-certificates.crt"
[ -x "$(command -v curl)" ] && ok "curl" || bad "no curl"

for k in DO_NOT_TRACK=1 npm_config_update_notifier=false PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 \
         CHROME_PATH=$A/chromium/chrome-headless-shell; do
  n="${k%%=*}"; v="${k#*=}"
  cur="$(printenv "$n" || true)"
  [ "$cur" = "$v" ] && ok "env $k" || bad "env $n=$cur (want $v)"
done
[ "$(id -u)" = "10001" ] && ok "uid 10001" || bad "running as uid $(id -u)"
ww="$(find /opt/ratifyr /licenses -perm -o+w ! -type l 2>/dev/null | head -3)"
[ -z "$ww" ] && ok "nothing world-writable" || bad "world-writable: $ww"
nr="$(find /opt/ratifyr /licenses ! -type l \( ! -user 0 -o ! -group 0 -o -perm -g+w \) 2>/dev/null | head -3)"
[ -z "$nr" ] && ok "root-owned, not group-writable" || bad "not root-owned or group-writable: $nr"
rm -rf "$T"

[ "$fail" = "0" ] && echo "appscan selftest OK" || { echo "appscan selftest FAILED"; exit 1; }
