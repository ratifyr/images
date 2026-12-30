#!/usr/bin/env python3
"""github-release.yml: the notes of a codescan or appscan release's GitHub Release. Reads on stdin the commits since
the image's previous release that touch its folder or the shared report package, one record per commit (author,
subject and body split by \\x1f, the record ended by \\x1e: git log --format='%an%x1f%s%x1f%b%x1e'); prints Markdown:
the image and its digest, the changes, the dependency updates apart, and every CVE or GHSA id the commits name (the
OpenSSF release_notes and release_notes_vulns criteria).

  release-notes.py IMAGE VERSION DIGEST COMMIT < records
  release-notes.py --selftest"""
import re
import sys

ADVISORY = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[a-z0-9]{4}){3})\b")
VERSION = re.compile(r"v\d+\.\d+\.\d+")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
NO_ADVISORY = "No change in this release names a publicly known vulnerability (a CVE or GHSA id)."
FIELD, RECORD = "\x1f", "\x1e"


def parse(text: str) -> list:
    """The commits as (author, subject, body) from git log's records."""
    rows = [r.strip("\n").split(FIELD) for r in text.split(RECORD) if r.strip()]
    return [(r[0], r[1], r[2] if len(r) > 2 else "") for r in rows]


def render(image: str, version: str, digest: str, commit: str, commits: list) -> str:
    """One release's notes; `commits` newest first, a Renovate author's commits are the dependency updates."""
    for value, form in ((version, VERSION), (digest, DIGEST), (commit, COMMIT)):
        if not form.fullmatch(value):
            raise SystemExit(f"release-notes: {value!r} is not a {form.pattern}")
    own = [s for a, s, _ in commits if "renovate" not in a.lower()]
    deps = [s for a, s, _ in commits if "renovate" in a.lower()]
    ids = sorted(set(ADVISORY.findall("\n".join(f"{s}\n{b}" for _, s, b in commits))))
    out = [
        f"{image} {version}: `ghcr.io/ratifyr/{image}:{version}` and `docker.io/ratifyr/{image}:{version}`, digest "
        f"`{digest}`, built from {commit[:7]}, signed with cosign (keyless, this repository's workflows).",
        "",
        f"The changes to `{image}/` and the shared `report/` package since the previous {image} release. Daily "
        "rebuilds between releases also carry Ubuntu's security updates, fresh scanner databases and the tool "
        "versions in `tools.lock.json`; SECURITY.md lists the findings no release can fix yet.",
        "",
    ]
    for heading, subjects in (("Changes", own), ("Dependency updates", deps)):
        if subjects:
            out += [f"## {heading}", "", *(f"- {s}" for s in subjects), ""]
    out += ["## Security", "", f"Vulnerabilities these changes fix or name: {', '.join(ids)}." if ids else NO_ADVISORY]
    return "\n".join(out) + "\n"


def _selftest() -> None:
    """Fixed records through parse and render: the header, the sections, the advisory ids, bad input refused."""
    digest, commit = "sha256:" + "a" * 64, "5def1e9" + "0" * 33
    records = (f"A Maintainer{FIELD}appscan 1.2.3: the home page{FIELD}{RECORD}\n"
               f"ratifyr-renovate[bot]{FIELD}Update dependency mcp to v1.30.1{FIELD}Fixes GHSA-abcd-ef12-3456.{RECORD}\n"
               f"A Maintainer{FIELD}Route checks name CVE-2026-1234{FIELD}{RECORD}\n")
    text = render("appscan", "v1.2.3", digest, commit, parse(records))
    assert text.startswith("appscan v1.2.3: `ghcr.io/ratifyr/appscan:v1.2.3` and `docker.io/ratifyr/appscan:v1.2.3`")
    assert "built from 5def1e9," in text and digest in text
    assert "## Changes\n\n- appscan 1.2.3: the home page\n- Route checks name CVE-2026-1234\n" in text
    assert "## Dependency updates\n\n- Update dependency mcp to v1.30.1\n" in text
    assert text.endswith("fix or name: CVE-2026-1234, GHSA-abcd-ef12-3456.\n"), text
    assert parse(f"a{FIELD}s{RECORD}") == [("a", "s", "")]
    assert render("codescan", "v1.3.0", digest, commit, []).endswith(NO_ADVISORY + "\n")
    for bad in (("1.2.3", digest, commit), ("v1.2.3", "sha256:abc", commit), ("v1.2.3", digest, "5def1e9")):
        try:
            render("appscan", *bad, [])
        except SystemExit:
            continue
        raise AssertionError(f"accepted {bad}")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        _selftest()
        print("release-notes selftest ok")
    elif len(sys.argv) == 5:
        sys.stdout.write(render(*sys.argv[1:5], parse(sys.stdin.read())))
    else:
        raise SystemExit(__doc__)
