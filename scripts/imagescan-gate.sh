#!/usr/bin/env bash
# One images-repo image's release gate through imagescan: the unpacked size budget, trivy with this
# image's accepted findings only (.trivyignore.yaml, scripts/trivyignore.py for-image), dockle, and
# hadolint over the image's own Dockerfile. The policy is the checkout's imagescan/policies/<name>.json
# (mounted), so a policy change gates the same run that makes it. release.yml calls this; the license
# gate (scripts/image-license-gate.sh) follows it there.
#
# Usage: imagescan-gate.sh <name> <image-ref> <out-dir>
#   IMAGESCAN  the imagescan image (release.yml: this run's build for imagescan itself, the published
#              one otherwise); default ratifyr-imagescan:dev
#   PYTHON     the Python for trivyignore.py; default python3 (on Windows: PYTHON="uv run --no-project python")
#   BASELINE   the published image this build replaces (imagescan scan --baseline): trivy then fails only
#              on findings the baseline lacks, and the size check over budget only on more than 5% growth
#              over it; unset = every finding and any size over budget fails
#   BADGE      also write the result as a shields.io badge, <out-dir>/badge-<name>.json (imagescan scan --badge);
#              unset = no badge (an imagescan older than --badge)
# Writes <out-dir>/imagescan-<name>.md (printed too). Exit: imagescan's -- 0 every check passed,
# 1 a gating check failed, 2 a check could not run.
set -euo pipefail

name="$1" image="$2" out="$3"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$out"
out="$(cd "$out" && pwd)"

read -ra py <<< "${PYTHON:-python3}"
"${py[@]}" "$root/scripts/trivyignore.py" for-image "$name" --out "$out/trivyignore-$name.yaml"

# Docker Desktop under Git Bash: hand docker Windows paths and keep MSYS from rewriting them.
host_path() { (cd "$1" && { pwd -W 2>/dev/null || pwd; }); }
export MSYS_NO_PATHCONV=1

extra=()
[ -n "${BASELINE:-}" ] && extra+=(--baseline "$BASELINE")
[ -n "${BADGE:-}" ] && extra+=(--badge "/out/badge-$name.json")
rc=0
docker run --rm --user 0 -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$(host_path "$out")/trivyignore-$name.yaml:/policy/trivyignore-$name.yaml:ro" \
  -v "$(host_path "$root"):/src:ro" -v "$(host_path "$out"):/out" \
  "${IMAGESCAN:-ratifyr-imagescan:dev}" scan "$image" --policy "/src/imagescan/policies/$name.json" \
  --dockerfile "/src/$name/Dockerfile" --format md --out "/out/imagescan-$name.md" "${extra[@]}" || rc=$?
[ -s "$out/imagescan-$name.md" ] && cat "$out/imagescan-$name.md"
exit "$rc"
