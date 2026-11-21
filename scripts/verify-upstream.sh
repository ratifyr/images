#!/usr/bin/env bash
# Verify every tools.lock.json entry that declares a signature: the upstream checksums file must
# verify under the declared sigstore identity, and the lock's sha256 values must appear in it. A tool
# that declares a signature type that does not verify fails the run (decision D11). Needs cosign,
# curl and python3 on PATH.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fail=0
python3 - <<'PY' > "$tmp/plan"
import json
lock = json.load(open("tools.lock.json", encoding="utf-8"))
for name, t in lock["tools"].items():
    s = t.get("signature") or {}
    if s.get("type") not in ("sigstore-bundle", "cosign-keyless"):
        continue
    v = t["version"]
    sub = lambda u: u.format(version=v)
    hashes = " ".join(h for h in t["sha256"].values() if h)
    print("\t".join([name, s["type"], sub(t["checksums_url"]), sub(s.get("bundle_url", "")), sub(s.get("sig_url", "")), sub(s.get("cert_url", "")), s["identity_regexp"], s["issuer"], hashes]))
PY
while IFS=$'\t' read -r name typ sums bundle sig cert ident issuer hashes; do
  curl -fsSL -o "$tmp/$name.sums" "$sums"
  if [ "$typ" = "sigstore-bundle" ]; then
    curl -fsSL -o "$tmp/$name.bundle" "$bundle"
    if cosign verify-blob --bundle "$tmp/$name.bundle" --certificate-identity-regexp "$ident" --certificate-oidc-issuer "$issuer" "$tmp/$name.sums" >/dev/null 2>&1; then
      echo "ok   $name: checksums bundle verified ($ident)"
    else
      echo "FAIL $name: bundle did not verify"; fail=1
    fi
  else
    curl -fsSL -o "$tmp/$name.sig" "$sig"
    curl -fsSL -o "$tmp/$name.pem" "$cert"
    if cosign verify-blob --signature "$tmp/$name.sig" --certificate "$tmp/$name.pem" --certificate-identity-regexp "$ident" --certificate-oidc-issuer "$issuer" "$tmp/$name.sums" >/dev/null 2>&1; then
      echo "ok   $name: checksums signature verified ($ident)"
    else
      echo "FAIL $name: signature did not verify"; fail=1
    fi
  fi
  for h in $hashes; do
    grep -q "^$h " "$tmp/$name.sums" || { echo "FAIL $name: lock sha256 $h not in upstream checksums"; fail=1; }
  done
done < "$tmp/plan"
exit $fail
