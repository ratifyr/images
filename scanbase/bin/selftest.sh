#!/bin/sh
# L0 selftest (design section U): offline, as the platform user, under 2 minutes.
# - every tool in tools.txt answers its version command with the locked version
# - both vulnerability databases are present, and the CA bundle (TLS)
# - the telemetry/offline env keys are set
# - /licenses/<tool>/LICENSE non-empty, THIRD-PARTY-NOTICES.md names every tool
# - running as uid 10001; nothing under /opt/ratifyr or /licenses is writable by others
set -u
fail=0
ok()   { echo "ok   $1"; }
bad()  { echo "FAIL $1"; fail=1; }

while read -r tool ver; do
  case "$tool" in
    cosign) out="$(cosign version 2>&1)" ;;
    *)      out="$("$tool" --version 2>&1 || "$tool" version 2>&1)" ;;
  esac
  echo "$out" | grep -q "$ver" && ok "$tool $ver" || bad "$tool: expected $ver, got: $(echo "$out" | head -1)"
  [ -s "/licenses/$tool/LICENSE" ] && ok "/licenses/$tool/LICENSE" || bad "/licenses/$tool/LICENSE missing"
  grep -q "^### $tool" /licenses/THIRD-PARTY-NOTICES.md && ok "notices list $tool" || bad "THIRD-PARTY-NOTICES.md does not list $tool"
done < /opt/ratifyr/tools.txt

[ -s /opt/ratifyr/data/trivy/db/trivy.db ] && ok "trivy DB present" || bad "trivy DB missing"
[ -n "$(find /opt/ratifyr/data/grype -name 'vulnerability.db' 2>/dev/null)" ] && ok "grype DB present" || bad "grype DB missing"
[ -s /licenses/LICENSE ] && ok "/licenses/LICENSE" || bad "/licenses/LICENSE missing"
[ -s /opt/ratifyr/sbom.spdx.json ] && ok "SBOM baked" || bad "SBOM missing"
[ -s /etc/ssl/certs/ca-certificates.crt ] && ok "CA bundle (TLS for cosign and DB refresh)" || bad "no CA bundle: /etc/ssl/certs/ca-certificates.crt"

for k in TRIVY_SKIP_VERSION_CHECK=true GRYPE_CHECK_FOR_APP_UPDATE=false SYFT_CHECK_FOR_APP_UPDATE=false DO_NOT_TRACK=1 TRIVY_SKIP_DB_UPDATE=true GRYPE_DB_AUTO_UPDATE=false; do
  n="${k%%=*}"; v="${k#*=}"
  cur="$(printenv "$n" || true)"  # ENV values are exported, so no eval is needed
  [ "$cur" = "$v" ] && ok "env $k" || bad "env $n=$cur (want $v)"
done

[ "$(id -u)" = "10001" ] && ok "uid 10001" || bad "running as uid $(id -u)"
ww="$(find /opt/ratifyr /licenses -perm -o+w 2>/dev/null | head -3)"
[ -z "$ww" ] && ok "nothing world-writable" || bad "world-writable: $ww"
# Every image built on scanbase (codescan, imagescan) runs this too: whatever it installs under these
# trees must be root's and not group-writable (a tarball's uid 1001/501 used to survive into the image).
nr="$(find /opt/ratifyr /licenses ! -type l \( ! -user 0 -o ! -group 0 -o -perm -g+w \) 2>/dev/null | head -3)"
[ -z "$nr" ] && ok "root-owned, not group-writable" || bad "not root-owned or group-writable: $nr"
cnt="$(find /opt/ratifyr/data -type f -perm /111 2>/dev/null | wc -l)"
[ "$cnt" = "0" ] && ok "no executables under data/" || bad "$cnt executables under data/"

[ "$fail" = "0" ] && echo "selftest OK" || { echo "selftest FAILED"; exit 1; }
