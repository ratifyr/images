#!/usr/bin/env bash
# toolchain/fetch.sh <arch>: download everything the toolchain image installs from tools.lock.json, check
# each file against the lock, and lay it out for the final stage:
#   /out/opt/dotnet                                both .NET SDKs side by side (sdks.dotnet, oldest first so
#                                                  the root LICENSE/ThirdPartyNotices are the newest's)
#   /out/usr/local/share/mise/installs/node/<v>    both Node majors as mise system installs (sdks.node)
#   /out/usr/local/bin/{uv,uvx,mise,gh}            single binaries (tools.uv, tools.mise, tools.gh)
#   /out/licenses/<component>/                     upstream LICENSE/NOTICE texts
#   /pbs/<build>/<file>                            python-build-standalone archives (sdks.python), served to
#                                                  `uv python install` as a local mirror; not copied
#   /nupkg/dotnet-ef.<v>.nupkg                     tools.dotnet-ef, installed from this file only; not copied
#   /npm/npm-<v>.tgz                               tools.npm, replaces each baked Node's own npm; not copied
# Fails on any mismatch. Needs bash, curl, jq, tar, xz, sha256sum, sha512sum, openssl.
set -euo pipefail
arch="$1"
lock=/lock.json
mkdir -p /out/opt/dotnet /out/usr/local/bin /out/licenses /pbs /nupkg /tmp/dl
get() { curl -fsSL --retry 3 --retry-all-errors -o "$2" "$1"; }
# url_template expansion: {version}, {build}, {arch}, {arch_*} (the entry's arch_map value for $arch)
url() {  # <jq path to entry>
  local e="$1" a
  a="$(jq -r "$e.arch_map[\"$arch\"] // \"$arch\"" "$lock")"
  jq -r "$e.url_template" "$lock" | sed -e "s/{version}/$(jq -r "$e.version" "$lock")/g" \
    -e "s/{build}/$(jq -r "$e.build // empty" "$lock")/g" -e "s/{arch}/$arch/g" -e "s/{arch_[a-z]*}/$a/g"
}
check() {  # <algo> <want> <file>
  echo "$2  $3" | "$1sum" -c - >/dev/null || { echo "$1 mismatch: $3"; exit 1; }
}
lic() {  # <dest dir> <url> <sha256>
  mkdir -p "$1"; get "$2" "$1/${2##*/}"; check sha256 "$3" "$1/${2##*/}"
}

# .NET SDKs: N-1 first, then N on top (dotnet's own side-by-side layout; host/fxr end up the newest's)
n="$(jq '.sdks.dotnet | length' "$lock")"
for i in $(seq $((n - 1)) -1 0); do
  e=".sdks.dotnet[$i]"; v="$(jq -r "$e.version" "$lock")"; major="$(jq -r "$e.major" "$lock")"
  f="/tmp/dl/dotnet-sdk-$v.tar.gz"; get "$(url "$e")" "$f"
  check sha512 "$(jq -r "$e.sha512[\"$arch\"]" "$lock")" "$f"
  tar -xzf "$f" -C /out/opt/dotnet --no-same-owner; rm "$f"
  mkdir -p "/out/licenses/dotnet-sdk-$major"
  cp /out/opt/dotnet/LICENSE.txt /out/opt/dotnet/ThirdPartyNotices.txt "/out/licenses/dotnet-sdk-$major/"
  echo "== dotnet-sdk $v"
done

# Node.js: extracted straight into mise's system install layout (mise lists them as "(system)")
n="$(jq '.sdks.node | length' "$lock")"
for i in $(seq 0 $((n - 1))); do
  e=".sdks.node[$i]"; v="$(jq -r "$e.version" "$lock")"; major="$(jq -r "$e.major" "$lock")"
  f="/tmp/dl/node-$v.tar.xz"; get "$(url "$e")" "$f"
  check sha256 "$(jq -r "$e.sha256[\"$arch\"]" "$lock")" "$f"
  d="/out/usr/local/share/mise/installs/node/$v"; mkdir -p "$d"
  tar -xJf "$f" -C "$d" --strip-components=1 --no-same-owner; rm "$f"
  mkdir -p "/out/licenses/node-$major"; cp "$d/LICENSE" "/out/licenses/node-$major/LICENSE"
  echo "== node $v"
done

# CPython builds for uv: the file name uv asks its mirror for is the URL's last segment, "+" unescaped
n="$(jq '.sdks.python | length' "$lock")"
for i in $(seq 0 $((n - 1))); do
  e=".sdks.python[$i]"; u="$(url "$e")"; b="$(jq -r "$e.build" "$lock")"
  mkdir -p "/pbs/$b"; get "$u" "/pbs/$b/${u##*/}"
  check sha256 "$(jq -r "$e.sha256[\"$arch\"]" "$lock")" "/pbs/$b/${u##*/}"
  echo "== python $(jq -r "$e.version" "$lock") (python-build-standalone $b)"
done

# uv + uvx
e='.tools.uv'; v="$(jq -r "$e.version" "$lock")"; f=/tmp/dl/uv.tar.gz; get "$(url "$e")" "$f"
check sha256 "$(jq -r "$e.sha256[\"$arch\"]" "$lock")" "$f"
tar -xzf "$f" -C /tmp/dl; install -m 0755 /tmp/dl/uv-*-unknown-linux-gnu/uv /tmp/dl/uv-*-unknown-linux-gnu/uvx /out/usr/local/bin/
lic /out/licenses/uv "$(jq -r "$e.license_url" "$lock" | sed "s/{version}/$v/g")" "$(jq -r "$e.license_sha256" "$lock")"
lic /out/licenses/uv "$(jq -r "$e.license_apache_url" "$lock" | sed "s/{version}/$v/g")" "$(jq -r "$e.license_apache_sha256" "$lock")"
echo "== uv $v"

# mise
e='.tools.mise'; v="$(jq -r "$e.version" "$lock")"; f=/tmp/dl/mise.tar.gz; get "$(url "$e")" "$f"
check sha256 "$(jq -r "$e.sha256[\"$arch\"]" "$lock")" "$f"
tar -xzf "$f" -C /tmp/dl; install -m 0755 /tmp/dl/mise/bin/mise /out/usr/local/bin/mise
lic /out/licenses/mise "$(jq -r "$e.license_url" "$lock" | sed "s/{version}/$v/g")" "$(jq -r "$e.license_sha256" "$lock")"
echo "== mise $v"

# gh (LICENSE from the archive, checked against the lock)
e='.tools.gh'; v="$(jq -r "$e.version" "$lock")"; f=/tmp/dl/gh.tar.gz; get "$(url "$e")" "$f"
check sha256 "$(jq -r "$e.sha256[\"$arch\"]" "$lock")" "$f"
tar -xzf "$f" -C /tmp/dl; install -m 0755 "/tmp/dl/gh_${v}_linux_${arch}/bin/gh" /out/usr/local/bin/gh
mkdir -p /out/licenses/gh; cp "/tmp/dl/gh_${v}_linux_${arch}/LICENSE" /out/licenses/gh/LICENSE
check sha256 "$(jq -r "$e.license_sha256" "$lock")" /out/licenses/gh/LICENSE
echo "== gh $v"

# dotnet-ef: NuGet's packageHash is base64 sha512
e='.tools["dotnet-ef"]'; v="$(jq -r "$e.version" "$lock")"; f="/nupkg/dotnet-ef.$v.nupkg"; get "$(url "$e")" "$f"
[ "$(openssl dgst -sha512 -binary "$f" | base64 -w0)" = "$(jq -r "$e.sha512_base64" "$lock")" ] || { echo "sha512 mismatch: $f"; exit 1; }
echo "== dotnet-ef $v"

# npm, to replace the copy each baked Node ships (registry dist.integrity = base64 sha512)
e='.tools.npm'; v="$(jq -r "$e.version" "$lock")"; mkdir -p /npm; f="/npm/npm-$v.tgz"; get "$(url "$e")" "$f"
[ "$(openssl dgst -sha512 -binary "$f" | base64 -w0)" = "$(jq -r "$e.sha512_base64" "$lock")" ] || { echo "sha512 mismatch: $f"; exit 1; }
echo "== npm $v"

rm -rf /tmp/dl
# Archives carry their builders' uids (the .NET SDK tarball: 2001, which is the ratifyr sandbox's agent
# uid); everything this image installs is root's, read-only for everyone else.
chown -R 0:0 /out
chmod -R u+rwX,go+rX,go-w /out
