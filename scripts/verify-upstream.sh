#!/usr/bin/env bash
# Verify every tools.lock.json entry that declares a signature (decision D11; a declared signature that
# does not verify fails the run):
#   sigstore-bundle / cosign-keyless  the upstream checksums file verifies under the declared sigstore
#                                     identity, and the lock's sha256 values appear in it (cosign);
#   minisign                          the checksums file verifies under the pinned public_key, and the
#                                     lock's sha256 values appear in it (minisign);
#   github-attestation                every pinned asset is downloaded, must equal the lock's sha256, and
#                                     must carry a GitHub build attestation from the declared repo
#                                     (`gh attestation verify`, GH_TOKEN set).
# Needs cosign, minisign, gh, curl and python3 on PATH.
#   verify-upstream.sh --selftest     the minisign check on a recorded good and tampered release file
#                                     (scripts/fixtures/minisign: mise 2026.11.8), offline.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fail=0

minisign_ok() { minisign -Vqm "$1" -x "$2" -P "$3" >/dev/null 2>&1; }

if [ "${1:-}" = "--selftest" ]; then
  key="$(python3 -c 'import json; print(json.load(open("tools.lock.json", encoding="utf-8"))["tools"]["mise"]["signature"]["public_key"])')"
  f=scripts/fixtures/minisign
  minisign_ok "$f/SHASUMS256.txt" "$f/SHASUMS256.txt.minisig" "$key" || { echo "FAIL selftest: the recorded good file did not verify"; exit 1; }
  sed '1s/./X/' "$f/SHASUMS256.txt" > "$tmp/tampered"
  if minisign_ok "$tmp/tampered" "$f/SHASUMS256.txt.minisig" "$key"; then echo "FAIL selftest: a tampered file verified"; exit 1; fi
  echo "verify-upstream self-check: ok (minisign good verified, tampered refused)"
  exit 0
fi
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
    print("\x1f".join([name, s["type"], sub(t["checksums_url"]), sub(s.get("bundle_url", "")), sub(s.get("sig_url", "")), sub(s.get("cert_url", "")), s["identity_regexp"], s["issuer"], hashes]))
PY
while IFS=$'\x1f' read -r name typ sums bundle sig cert ident issuer hashes; do
  curl -fsSL --retry 3 --retry-all-errors -o "$tmp/$name.sums" "$sums"
  if [ "$typ" = "sigstore-bundle" ]; then
    curl -fsSL --retry 3 --retry-all-errors -o "$tmp/$name.bundle" "$bundle"
    if cosign verify-blob --bundle "$tmp/$name.bundle" --certificate-identity-regexp "$ident" --certificate-oidc-issuer "$issuer" "$tmp/$name.sums" >/dev/null 2>&1; then
      echo "ok   $name: checksums bundle verified ($ident)"
    else
      echo "FAIL $name: bundle did not verify"; fail=1
    fi
  else
    curl -fsSL --retry 3 --retry-all-errors -o "$tmp/$name.sig" "$sig"
    curl -fsSL --retry 3 --retry-all-errors -o "$tmp/$name.pem" "$cert"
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

# minisign and GitHub attestations: one line per (tool, check). Fields are separated by \x1f, never a
# tab: tab is IFS whitespace, so `read` collapses empty fields and shifts every field after them.
python3 - <<'PY' > "$tmp/plan2"
import json
lock = json.load(open("tools.lock.json", encoding="utf-8"))
for name, t in lock["tools"].items():
    s = t.get("signature") or {}
    v = t["version"]
    if s.get("type") == "minisign":
        hashes = " ".join(h for h in t["sha256"].values() if h)
        print("\x1f".join([name, "minisign", t["checksums_url"].format(version=v), s["sig_url"].format(version=v), s["public_key"], hashes]))
    elif s.get("type") == "github-attestation":
        for arch, sha in t["sha256"].items():
            fields = {"version": v, "arch": arch, f"arch_{name}": (t.get("arch_map") or {}).get(arch, arch)}
            print("\x1f".join([name, "github-attestation", t["url_template"].format(**fields), s["repo"], sha, ""]))
PY
while IFS=$'\x1f' read -r name typ a b c d; do
  if [ "$typ" = "minisign" ]; then
    curl -fsSL --retry 3 --retry-all-errors -o "$tmp/$name.sums" "$a"
    curl -fsSL --retry 3 --retry-all-errors -o "$tmp/$name.minisig" "$b"
    if minisign_ok "$tmp/$name.sums" "$tmp/$name.minisig" "$c"; then
      echo "ok   $name: checksums minisign verified"
      for h in $d; do
        grep -q "^$h " "$tmp/$name.sums" || { echo "FAIL $name: lock sha256 $h not in upstream checksums"; fail=1; }
      done
    else
      echo "FAIL $name: minisign signature did not verify"; fail=1
    fi
  else
    asset="$tmp/$name-$(basename "$a")"
    curl -fsSL --retry 3 --retry-all-errors -o "$asset" "$a"
    if [ "$(sha256sum "$asset" | cut -d' ' -f1)" != "$c" ]; then
      echo "FAIL $name: $(basename "$a") does not match the lock's sha256"; fail=1
    elif gh attestation verify "$asset" --repo "$b" >/dev/null 2>&1; then
      echo "ok   $name: $(basename "$a") attested by $b"
    else
      echo "FAIL $name: $(basename "$a") has no valid attestation from $b"; fail=1
    fi
    rm -f "$asset"
  fi
done < "$tmp/plan2"
exit $fail
