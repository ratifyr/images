"""gitleaks' own default config without the path allowlist entries that skip committed third-party code.

gitleaks embeds its default config (rules and a global allowlist) in its binary, and `[extend] useDefault = true`
always brings that allowlist along: it skips node_modules, vendor/github.com, bower_components, virtualenv and
site-packages folders, and copies of jquery and other libraries. The owner decided on 2026-12-23 that the secret
scanner reads every committed file, vendored code included. So the image build copies the embedded config out of
the pinned binary (it is stored there verbatim), keeps only the entries in KEEP, and codescan's gitleaks config
extends that file instead of the default. The rules are the binary's own, so they never drift from it.

KEEP holds the entries that skip binary files, scanner config and hash-only files (lockfiles, go.sum, Gradle
checksums), where upstream measured false positives. Any other entry is dropped, so an entry a newer gitleaks adds
is scanned until someone judges it. A KEEP entry the binary no longer has fails the build.

Stdlib only: the Dockerfile's fetch stage runs it as `python3 gitleaks_base.py <gitleaks binary>`.
"""

from __future__ import annotations

import sys
import tomllib

# The first line of gitleaks' generated config/gitleaks.toml (checked at 8.30.1).
_HEAD = b"# This file has been auto-generated. Do not edit manually.\n"

KEEP = (
    r"gitleaks\.toml",
    r"(?i)\.(?:bmp|gif|jpe?g|png|svg|tiff?)$",
    r"(?i)\.(?:eot|[ot]tf|woff2?)$",
    r"(?i)\.(?:docx?|xlsx?|pdf|bin|socket|vsidx|v2|suo|wsuo|.dll|pdb|exe|gltf)$",
    r"go\.(?:mod|sum|work(?:\.sum)?)$",
    r"(?:^|/)gradle\.lockfile$",
    r"(?:^|/)(?:deno\.lock|npm-shrinkwrap\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$",
    r"(?:^|/)(?:Pipfile|poetry)\.lock$",
    r"\.gem$",
    r"verification-metadata\.xml",
    r"Database.refactorlog",
    r"(?:^|/)\.git$",
)


def base_config(binary: bytes) -> str:
    """The default config embedded in a gitleaks binary, with its global allowlist paths cut down to KEEP."""
    start = binary.index(_HEAD)
    text = binary[start:binary.index(b"\0", start)].decode()
    full = tomllib.loads(text)
    missing = [p for p in KEEP if p not in full["allowlist"]["paths"]]
    if missing:
        raise ValueError(f"gitleaks' default allowlist no longer has {missing}: judge its new entries against KEEP")
    begin = text.index("paths = [\n", text.index("[allowlist]\n")) + len("paths = [\n")
    end = text.index("\n]\n", begin)
    kept = [line for line in text[begin:end].split("\n") if line.strip().removesuffix(",")[3:-3] in KEEP]
    out = text[:begin] + "\n".join(kept) + text[end:]
    parsed = tomllib.loads(out)
    if parsed["allowlist"]["paths"] != [p for p in full["allowlist"]["paths"] if p in KEEP] or parsed["rules"] != full["rules"]:
        raise ValueError("cutting gitleaks' allowlist changed more than its paths")
    return out


def _demo() -> None:
    """A config between other bytes, as the binary holds it: only the KEEP paths and every rule survive."""
    toml = (
        "# This file has been auto-generated. Do not edit manually.\n"
        'title = "gitleaks config"\n\n[allowlist]\ndescription = "global allow lists"\npaths = [\n'
        "    '''(?:^|/)node_modules(?:/.*)?$''',\n"
        + "".join(f"    '''{p}''',\n" for p in KEEP)
        + "]\nregexes = [\n    '''^true$''',\n]\n\n[[rules]]\nid = \"a\"\nregex = '''x'''\n"
    )
    cut = tomllib.loads(base_config(b"\x01go" + toml.encode() + b"\0\0tail"))
    assert cut["allowlist"]["paths"] == list(KEEP) and cut["allowlist"]["regexes"] == ["^true$"]
    assert cut["rules"] == [{"id": "a", "regex": "x"}]
    try:
        base_config(toml.replace("    '''\\.gem$''',\n", "").encode() + b"\0")
    except ValueError as exc:
        assert "no longer has" in str(exc)
    else:
        raise AssertionError("a KEEP entry missing from the binary must fail the build")


if __name__ == "__main__":
    _demo()
    with open(sys.argv[1], "rb") as binary:
        sys.stdout.write(base_config(binary.read()))
