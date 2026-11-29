#!/bin/sh
# L0 selftest (design section U): offline, as the platform user. First scanbase's own selftest (its tools,
# databases, env, uid, root ownership and permissions over /opt/ratifyr and /licenses), then imagescan's layer:
# - every tool in imagescan/tools.txt answers its version command with the locked version
# - /licenses/<tool>/LICENSE non-empty and THIRD-PARTY-NOTICES.md names the tool
# - the CLI's own offline self-check (policy validation incl. every bundled policy, tar sizing, trivy parsing)
# - the release syft settings are baked; the env keys are set
set -u
fail=0
ok()   { echo "ok   $1"; }
bad()  { echo "FAIL $1"; fail=1; }

/opt/ratifyr/bin/selftest.sh || fail=1

H=/opt/ratifyr/imagescan
while read -r tool ver; do
  out="$("/opt/ratifyr/tools/$tool/bin/$tool" --version 2>&1)"
  echo "$out" | grep -q "$ver" && ok "$tool $ver" || bad "$tool: expected $ver, got: $(echo "$out" | head -1)"
  [ -s "/licenses/$tool/LICENSE" ] && ok "/licenses/$tool/LICENSE" || bad "/licenses/$tool/LICENSE missing"
  grep -q "^### $tool\$" /licenses/THIRD-PARTY-NOTICES.md && ok "notices list $tool" || bad "THIRD-PARTY-NOTICES.md does not list $tool"
done < "$H/tools.txt"

/opt/ratifyr/imagescan/bin/imagescan selfcheck && ok "CLI selfcheck" || bad "CLI selfcheck"
[ -s "$H/syft-image.yaml" ] && ok "release syft settings baked" || bad "syft-image.yaml missing"
[ -s "$H/lib/notices.py" ] && ok "notices generator baked" || bad "notices.py missing"
[ -s "$H/sbom.spdx.json" ] && ok "imagescan SBOM baked" || bad "imagescan SBOM missing"
for k in TRIVY_SKIP_CHECK_UPDATE=true PYTHONDONTWRITEBYTECODE=1 DO_NOT_TRACK=1; do
  n="${k%%=*}"; v="${k#*=}"
  cur="$(printenv "$n" || true)"  # ENV values are exported, so no eval is needed
  [ "$cur" = "$v" ] && ok "env $k" || bad "env $n=$cur (want $v)"
done

[ "$fail" = "0" ] && echo "imagescan selftest OK" || { echo "imagescan selftest FAILED"; exit 1; }
