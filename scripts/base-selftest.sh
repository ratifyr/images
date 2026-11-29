#!/usr/bin/env bash
# L0 selftest for the chiselled bases (design section U). The images have no shell, so the checks run
# outside them: the root file system is exported into a throwaway ubuntu container (binutils for
# readelf), and trivy runs from the scanbase image against the image itself.
#
#   scripts/base-selftest.sh <image> [probe command...]
#
# Checks: OS = Ubuntu 24.04 and >= 1 package (trivy); every dpkg package has a non-empty copyright
# file; every ELF's NEEDED libraries resolve inside the image; user ratifyr = 10001 and the image runs
# as 10001; nothing world-writable (sticky directories such as /tmp excepted); /licenses/LICENSE and
# THIRD-PARTY-NOTICES.md present; the optional probe command (python3 -c ... / node -e ...) succeeds
# offline. SCANNER overrides the trivy image (default ghcr.io/ratifyr/scanbase:latest).
set -uo pipefail
img="$1"; shift
scanner="${SCANNER:-ghcr.io/ratifyr/scanbase:latest}"
fail=0
ok()  { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

user="$(docker image inspect -f '{{.Config.User}}' "$img")"
[ "$user" = "10001" ] && ok "image user 10001" || bad "image user is '$user'"

cid="$(docker create "$img" /nonexistent)"
# shellcheck disable=SC2016
report="$(docker export "$cid" | MSYS_NO_PATHCONV=1 docker run --rm -i ubuntu:24.04 bash -c '
  set -u; mkdir /r; tar -x -C /r 2>/dev/null
  apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq binutils >/dev/null 2>&1 || echo "FAIL could not install binutils"
  grep -q "^ID=ubuntu$" /r/etc/os-release && grep -q "^VERSION_ID=\"24.04\"$" /r/etc/os-release && echo "ok   /etc/os-release is Ubuntu 24.04" || echo "FAIL /etc/os-release is not Ubuntu 24.04"
  pkgs="$(cat /r/var/lib/dpkg/status /r/var/lib/dpkg/status.d/* 2>/dev/null | sed -n "s/^Package: //p" | sort -u)"
  n="$(echo "$pkgs" | grep -c .)"; echo "ok   $n dpkg packages"
  missing=""; for p in $pkgs; do [ -s "/r/usr/share/doc/$p/copyright" ] || [ -s "/r/usr/share/doc/${p%%:*}/copyright" ] || missing="$missing $p"; done
  [ -z "$missing" ] && echo "ok   every package has its copyright file" || echo "FAIL no copyright file:$missing"
  unresolved=""; elfs=0
  while IFS= read -r f; do
    head -c4 "$f" 2>/dev/null | grep -q "ELF" || continue
    elfs=$((elfs+1))
    for lib in $(readelf -d "$f" 2>/dev/null | sed -n "s/.*(NEEDED).*\[\(.*\)\]/\1/p"); do
      found=""; for d in "$(dirname "$f")" /r/usr/lib/x86_64-linux-gnu /r/usr/lib/aarch64-linux-gnu /r/usr/lib /r/usr/local/lib /r/usr/lib64; do [ -e "$d/$lib" ] && found=1 && break; done
      [ -n "$found" ] || unresolved="$unresolved ${f#/r}:$lib"
    done
  done < <(find /r -xdev -type f \( -perm -u+x -o -name "*.so*" \))
  [ -z "$unresolved" ] && echo "ok   NEEDED resolves for all $elfs ELF files" || echo "FAIL unresolved NEEDED:$unresolved"
  grep -q "^ratifyr:x:10001:10001:" /r/etc/passwd && echo "ok   passwd has ratifyr 10001" || echo "FAIL no ratifyr 10001 in /etc/passwd"
  ww="$(find /r -xdev ! -type l -perm -0002 ! \( -type d -perm -1000 \) | sed "s#^/r##" | head -5)"
  [ -z "$ww" ] && echo "ok   nothing world-writable" || echo "FAIL world-writable: $ww"
  for f in /r/licenses/LICENSE /r/licenses/THIRD-PARTY-NOTICES.md; do [ -s "$f" ] && echo "ok   ${f#/r}" || echo "FAIL ${f#/r} missing"; done
  for d in /r/licenses/*/; do [ -d "$d" ] || continue; ls "$d" | grep -qi "^license" && echo "ok   ${d#/r} has a LICENSE" || echo "FAIL ${d#/r} has no LICENSE"; done
')"
docker rm "$cid" >/dev/null
echo "$report"
echo "$report" | grep -q "^FAIL" && fail=1

if [ $# -gt 0 ]; then
  if out="$(docker run --rm --network none "$img" "$@" 2>&1)"; then ok "probe: $* -> $(echo "$out" | tail -1)"; else bad "probe failed: $out"; fi
fi

# trivy runs as root inside the scanner only to reach the Docker socket; offline, baked DB. Its own
# template prints the OS-package target ("<image> (ubuntu 24.04)") and the package count -- no jq.
line="$(MSYS_NO_PATHCONV=1 docker run --rm --user 0 -v /var/run/docker.sock:/var/run/docker.sock --entrypoint trivy "$scanner" \
      image --quiet --list-all-pkgs --scanners vuln --format template \
      --template '{{ range . }}{{ if eq .Class "os-pkgs" }}{{ .Target }}|{{ len .Packages }}{{ end }}{{ end }}' "$img" 2>&1)"
os="$(echo "$line" | sed -n 's/.*(\(.*\))|.*/\1/p')"
np="$(echo "$line" | sed -n 's/.*|\([0-9]*\)$/\1/p')"
[ "$os" = "ubuntu 24.04" ] && ok "trivy sees $os" || bad "trivy OS: '$os' (trivy said: $line)"
[ "${np:-0}" -ge 1 ] 2>/dev/null && ok "trivy sees $np OS packages" || bad "trivy sees no OS packages"

[ "$fail" = "0" ] && echo "selftest OK" || { echo "selftest FAILED"; exit 1; }
