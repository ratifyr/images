#!/bin/sh
# L1 smoke (design section U): the output-format contract. Per scanner a fixture with known findings
# and a clean twin. Counts come from a real run and live in <dir>/expectations.json; a count change
# fails until a human updates the file with a reason (git history is the reason log).
# Vulnerability databases move daily, so the vulnerable fixture asserts "at least N" plus one named
# advisory that must keep appearing; the clean twin and the SBOM package counts are exact.
set -u
dir="${1:-/opt/ratifyr/smoke}"
exp="$dir/expectations.json"
fail=0
ok()  { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
want() { sed -n "s/^[[:space:]]*\"$1\":[[:space:]]*\"\{0,1\}\([^\",]*\)\"\{0,1\},\{0,1\}$/\1/p" "$exp" | head -1; }

tmpl_trivy='{{ range . }}{{ range .Vulnerabilities }}{{ .VulnerabilityID }}{{ "\n" }}{{ end }}{{ end }}'



trivy_ids()  { trivy fs --quiet --scanners vuln --format template --template "$tmpl_trivy" "$1" 2>/dev/null | grep . | sort -u; }
grype_ids()  { grype "dir:$1" -q -o template -t /opt/ratifyr/smoke/grype.tmpl 2>/dev/null | grep . | sort -u; }
syft_names() { syft scan "dir:$1" -q -o template -t /opt/ratifyr/smoke/syft.tmpl 2>/dev/null | grep . | sort -u; }

if [ "${RECORD:-}" = "1" ]; then
  # write expectations from this real run (human reviews the diff)
  tv="$(trivy_ids "$dir/vuln" | wc -l)"; gv="$(grype_ids "$dir/vuln" | wc -l)"; sv="$(syft_names "$dir/vuln" | wc -l)"
  tc="$(trivy_ids "$dir/clean" | wc -l)"; gc="$(grype_ids "$dir/clean" | wc -l)"; sc="$(syft_names "$dir/clean" | wc -l)"
  first="$(trivy_ids "$dir/vuln" | grep -m1 '^CVE-' || true)"
  printf '{\n  "recorded_at": "%s",\n  "trivy_vuln_min": %s,\n  "trivy_vuln_must_include": "%s",\n  "trivy_clean": %s,\n  "grype_vuln_min": %s,\n  "grype_clean": %s,\n  "syft_vuln_packages": %s,\n  "syft_clean_packages": %s\n}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$tv" "$first" "$tc" "$gv" "$gc" "$sv" "$sc"
  exit 0
fi

[ -s "$exp" ] || { echo "no expectations at $exp (run with RECORD=1 to write them)"; exit 1; }

tv="$(trivy_ids "$dir/vuln" | wc -l)"; tc="$(trivy_ids "$dir/clean" | wc -l)"
[ "$tv" -ge "$(want trivy_vuln_min)" ] && ok "trivy vuln fixture: $tv ids (>= $(want trivy_vuln_min))" || bad "trivy vuln fixture: $tv ids (< $(want trivy_vuln_min))"
trivy_ids "$dir/vuln" | grep -q "^$(want trivy_vuln_must_include)$" && ok "trivy reports $(want trivy_vuln_must_include)" || bad "trivy no longer reports $(want trivy_vuln_must_include)"
[ "$tc" = "$(want trivy_clean)" ] && ok "trivy clean twin: $tc" || bad "trivy clean twin: $tc (want $(want trivy_clean))"

gv="$(grype_ids "$dir/vuln" | wc -l)"; gc="$(grype_ids "$dir/clean" | wc -l)"
[ "$gv" -ge "$(want grype_vuln_min)" ] && ok "grype vuln fixture: $gv ids (>= $(want grype_vuln_min))" || bad "grype vuln fixture: $gv ids (< $(want grype_vuln_min))"
[ "$gc" = "$(want grype_clean)" ] && ok "grype clean twin: $gc" || bad "grype clean twin: $gc (want $(want grype_clean))"

sv="$(syft_names "$dir/vuln" | wc -l)"; sc="$(syft_names "$dir/clean" | wc -l)"
[ "$sv" = "$(want syft_vuln_packages)" ] && ok "syft vuln fixture: $sv packages" || bad "syft vuln fixture: $sv packages (want $(want syft_vuln_packages))"
[ "$sc" = "$(want syft_clean_packages)" ] && ok "syft clean twin: $sc packages" || bad "syft clean twin: $sc packages (want $(want syft_clean_packages))"

cosign version >/dev/null 2>&1 && ok "cosign runs" || bad "cosign does not run"

[ "$fail" = "0" ] && echo "smoke OK" || { echo "smoke FAILED"; exit 1; }
