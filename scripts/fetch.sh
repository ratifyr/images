#!/usr/bin/env bash
# fetch.sh <arch> <tool>...: download each tool named in tools.lock.json for <arch>, verify the
# lock's sha256, install the binary under /out/opt/ratifyr/tools/<tool>/bin/, put the upstream
# LICENSE (from the archive, else fetched at the pinned tag and checked against license_sha256)
# under /out/licenses/<tool>/, and verify the upstream checksums signature with the just-fetched
# cosign for every tool whose lock entry declares one. Fails on any mismatch.
set -euo pipefail
arch="$1"; shift
lock=/lock.json
out=/out/opt/ratifyr/tools
lic=/out/licenses
mkdir -p "$out" "$lic" /tmp/dl

field() { jq -r ".tools[\"$1\"].$2 // empty" "$lock"; }
url_for() {  # tool -> download url for $arch
  local t="$1" v tmpl a
  v="$(field "$t" version)"; tmpl="$(field "$t" url_template)"
  a="$(jq -r ".tools[\"$t\"].arch_map[\"$arch\"] // \"$arch\"" "$lock")"
  echo "$tmpl" | sed -e "s/{version}/$v/g" -e "s/{arch}/$arch/g" -e "s/{arch_[a-z]*}/$a/g"
}

for t in "$@"; do
  v="$(field "$t" version)"; want="$(jq -r ".tools[\"$t\"].sha256[\"$arch\"]" "$lock")"
  [ -n "$v" ] && [ "$want" != "null" ] || { echo "lock: $t has no version/sha256 for $arch"; exit 1; }
  url="$(url_for "$t")"; file="/tmp/dl/${url##*/}"
  echo "== $t $v ($arch) <- $url"
  curl -fsSL --retry 3 --retry-all-errors -o "$file" "$url"
  echo "$want  $file" | sha256sum -c - >/dev/null || { echo "sha256 mismatch for $t"; exit 1; }
  mkdir -p "$out/$t/bin" "$lic/$t"
  case "$file" in
    # --no-same-owner: as root, tar keeps the archive's uid/gid (1001 for goreleaser builds, 501 for
    # some) and every later COPY --from carries it; installed files are root's.
    *.tar.gz) tar --no-same-owner -xzf "$file" -C "$out/$t" && mv "$out/$t/$t" "$out/$t/bin/$t" ;;
    *)        cp "$file" "$out/$t/bin/$t" ;;
  esac
  chmod 0755 "$out/$t/bin/$t"
  # license: from the archive when present, else the pinned tag; always checked against the lock
  lsha="$(field "$t" license_sha256)"
  if [ -f "$out/$t/LICENSE" ]; then mv "$out/$t/LICENSE" "$lic/$t/LICENSE"; else
    curl -fsSL --retry 3 --retry-all-errors -o "$lic/$t/LICENSE" "$(field "$t" license_url | sed "s/{version}/$v/g")"; fi
  echo "$lsha  $lic/$t/LICENSE" | sha256sum -c - >/dev/null || { echo "LICENSE sha256 mismatch for $t"; exit 1; }
  for n in NOTICE NOTICE.md NOTICE.txt README.md; do [ -f "$out/$t/$n" ] && mv "$out/$t/$n" "$lic/$t/$n" || true; done
  find "$out/$t" -mindepth 1 -maxdepth 1 ! -name bin -exec rm -rf {} +   # archive leftovers (contrib/, docs)
  echo "$v" > "$out/$t/VERSION"
done

# upstream signature verification (D11) with the cosign just installed; identity pinned per tool
cosign="$out/cosign/bin/cosign"
for t in "$@"; do
  typ="$(jq -r ".tools[\"$t\"].signature.type" "$lock")"
  [ "$typ" = "sigstore-bundle" ] || [ "$typ" = "cosign-keyless" ] || { echo "   $t: no upstream signature declared"; continue; }
  v="$(field "$t" version)"
  sums="/tmp/dl/$t.sums"; curl -fsSL --retry 3 --retry-all-errors -o "$sums" "$(field "$t" checksums_url | sed "s/{version}/$v/g")"
  ident="$(jq -r ".tools[\"$t\"].signature.identity_regexp" "$lock")"; issuer="$(jq -r ".tools[\"$t\"].signature.issuer" "$lock")"
  if [ "$typ" = "sigstore-bundle" ]; then
    curl -fsSL --retry 3 --retry-all-errors -o "$sums.bundle" "$(jq -r ".tools[\"$t\"].signature.bundle_url" "$lock" | sed "s/{version}/$v/g")"
    if ! msg="$("$cosign" verify-blob --bundle "$sums.bundle" --certificate-identity-regexp "$ident" --certificate-oidc-issuer "$issuer" "$sums" 2>&1)"; then
      echo "$t: upstream bundle did not verify:"; echo "$msg" | tail -8; exit 1; fi
  else
    curl -fsSL --retry 3 --retry-all-errors -o "$sums.sig" "$(jq -r ".tools[\"$t\"].signature.sig_url" "$lock" | sed "s/{version}/$v/g")"
    curl -fsSL --retry 3 --retry-all-errors -o "$sums.pem" "$(jq -r ".tools[\"$t\"].signature.cert_url" "$lock" | sed "s/{version}/$v/g")"
    if ! msg="$("$cosign" verify-blob --signature "$sums.sig" --certificate "$sums.pem" --certificate-identity-regexp "$ident" --certificate-oidc-issuer "$issuer" "$sums" 2>&1)"; then
      echo "$t: upstream signature did not verify:"; echo "$msg" | tail -8; exit 1; fi
  fi
  want="$(jq -r ".tools[\"$t\"].sha256[\"$arch\"]" "$lock")"
  grep -q "^$want " "$sums" || { echo "$t: lock sha256 not in the signed upstream checksums"; exit 1; }
  echo "   $t: upstream checksums signature verified ($ident)"
done
rm -rf /tmp/dl
# Everything installed is root's and writable by root only (scanbase's selftest asserts it in every image).
chown -R 0:0 "$out" "$lic"
chmod -R go-w "$out" "$lic"
