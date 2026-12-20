#!/usr/bin/env python3
"""Re-resolve the sha256 fields in tools.lock.json from each tool's upstream checksums file (after
Renovate bumped `version`). Only github-releases entries with `checksums_url` and `url_template`.
npm and nuget entries get their sha512 from the registry instead (npm's dist.integrity, NuGet's
catalog packageHash): the same value a person copied by hand before. That value comes from the
registry that serves the file, and verify-upstream.sh checks no npm or NuGet signature, so those
PRs never automerge (renovate.json5: they wait for a person). With `--base <previous tools.lock.json>` (lock-bump.yml passes the PR's base), a tool whose version
moved also gets its license hashes (`license*_sha256`) refreshed, but only when the license text
changed in its copyright lines alone; any other change keeps the old hash, so the build stays red
until a person compares the two texts. Stdlib only; needs network. `--check` exits 1 if anything
would change (nightly guard). `--selftest` runs offline."""
from __future__ import annotations

import hashlib
import json
import pathlib
import re
import sys
import tempfile
import urllib.request
from collections.abc import Callable

LOCK = pathlib.Path(__file__).resolve().parents[1] / "tools.lock.json"
# A copyright/attribution line: "Copyright (c) 2025-2026 Astral Software Inc.", "(c) 2026 X", "© X".
_COPYRIGHT = re.compile(r"^\s*(?:copyright\b|\(c\)|©)", re.IGNORECASE)


def fetch(url: str) -> bytes:
    """One HTTPS GET (the lock's URLs are all https)."""
    with urllib.request.urlopen(url, timeout=60) as r:  # nosec B310 -- https URLs from the lock only
        return r.read()


def asset_name(tool: dict, arch: str) -> str:
    """The release asset file name for one architecture, from the lock's url_template."""
    amap = tool.get("arch_map", {})
    fmt = {"version": tool["version"], "arch": arch}
    for key in re.findall(r"\{(arch_\w+)\}", tool["url_template"]):  # {arch_trivy}, {arch_mise}, ...
        fmt[key] = amap.get(arch, arch)
    return tool["url_template"].format(**fmt).rsplit("/", 1)[1]


def refresh_sha256(lock: dict, changed: list[str], get: Callable[[str], bytes] | None = None) -> str | None:
    """Re-resolve every github-releases archive sha256 from its upstream checksum file; an error text
    when a checksum line is missing."""
    get = get or fetch
    for name, t in lock["tools"].items():
        if t.get("datasource") != "github-releases" or not t.get("checksums_url") or not t.get("url_template"):
            continue
        if "{arch}" in t["checksums_url"]:  # one sha384 file per archive (chisel): not a sha256 list, refreshed by hand
            continue
        sums = get(t["checksums_url"].format(version=t["version"])).decode()
        # "sha  name", "sha *name" (binary mode) or "sha  ./name" (mise)
        table = {line.split()[1].lstrip("*").removeprefix("./"): line.split()[0] for line in sums.splitlines() if len(line.split()) >= 2}
        for arch in ("amd64", "arm64"):
            want = table.get(asset_name(t, arch))
            if want is None:
                return f"{name}: no checksum line for {asset_name(t, arch)}"
            if t["sha256"].get(arch) != want:
                changed.append(f"{name}[{arch}] {t['sha256'].get(arch)} -> {want}")
                t["sha256"][arch] = want
    return None


def refresh_registry(lock: dict, changed: list[str], get: Callable[[str], bytes] | None = None) -> None:
    """npm entries: `sha512` (the full integrity string) or `sha512_base64` from the registry's
    dist.integrity; nuget entries: `sha512_base64` from NuGet's catalog packageHash."""
    get = get or fetch
    for name, t in lock["tools"].items():
        if t.get("datasource") == "npm":
            integrity = json.loads(get(f"https://registry.npmjs.org/{t['package'].replace('/', '%2F')}/{t['version']}"))["dist"]["integrity"]
            if not integrity.startswith("sha512-"):
                raise ValueError(f"{name}: registry integrity is not sha512: {integrity}")
            key, want = ("sha512", integrity) if "sha512" in t else ("sha512_base64", integrity.removeprefix("sha512-"))
        elif t.get("datasource") == "nuget":
            leaf = json.loads(get(f"https://api.nuget.org/v3/registration5-semver1/{t['package'].lower()}/{t['version'].lower()}.json"))
            if not leaf["catalogEntry"].startswith("https://api.nuget.org/"):
                raise ValueError(f"{name}: catalog entry outside api.nuget.org: {leaf['catalogEntry']}")
            entry = json.loads(get(leaf["catalogEntry"]))
            if entry["packageHashAlgorithm"] != "SHA512":
                raise ValueError(f"{name}: NuGet packageHash is {entry['packageHashAlgorithm']}, not SHA512")
            key, want = "sha512_base64", entry["packageHash"]
        else:
            continue
        if key in t and t[key] != want:
            changed.append(f"{name} {key} {t[key]} -> {want}")
            t[key] = want


def license_terms(text: bytes) -> list[str]:
    """A license text without its copyright lines, whitespace-normalised: what its terms say."""
    lines = text.decode("utf-8", errors="replace").splitlines()
    return [" ".join(line.split()) for line in lines if line.strip() and not _COPYRIGHT.match(line)]


def refresh_licenses(lock: dict, base: dict, changed: list[str], get: Callable[[str], bytes] | None = None) -> list[str]:
    """For each tool whose version moved since `base`: a license text whose new hash differs gets that
    hash when only its copyright lines changed (and the old text still matches the old hash); any other
    change keeps the old hash and is returned for a person to review."""
    get = get or fetch
    review = []
    for name, t in lock["tools"].items():
        old = base.get("tools", {}).get(name)
        if not old or old.get("version") == t["version"]:
            continue
        for key in [k for k in t if k.startswith("license") and k.endswith("_url") and "{version}" in t[k]]:
            sha_key = key[: -len("_url")] + "_sha256"
            new_url = t[key].format(version=t["version"])
            new_text = get(new_url)
            want = hashlib.sha256(new_text).hexdigest()
            if sha_key not in t or want == t[sha_key]:
                continue
            old_url = old.get(key, t[key]).format(version=old["version"])
            old_text = get(old_url)
            if hashlib.sha256(old_text).hexdigest() == old.get(sha_key) and license_terms(new_text) == license_terms(old_text):
                changed.append(f"{name} {sha_key} {t[sha_key]} -> {want} (only its copyright lines changed)")
                t[sha_key] = want
            else:
                review.append(f"{name}: {key} changed beyond its copyright lines; compare {old_url} with {new_url}")
    return review


def main(argv: list[str]) -> int:
    """Refresh the archive (and, with --base, license) hashes; --check reports only."""
    check = "--check" in argv
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    changed: list[str] = []
    error = refresh_sha256(lock, changed)
    if error:
        print(error)
        return 1
    refresh_registry(lock, changed)
    if "--base" in argv:
        base = json.loads(pathlib.Path(argv[argv.index("--base") + 1]).read_text(encoding="utf-8"))
        for line in refresh_licenses(lock, base, changed):
            print(f"::error::{line}")
    if changed:
        print("\n".join(changed))
        if check:
            return 1
        LOCK.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
    print(f"{len(changed)} hash fields {'would change' if check else 'updated'}")
    return 0


def _sha(data: bytes) -> str:
    """sha256 hex of `data`."""
    return hashlib.sha256(data).hexdigest()


def selftest() -> None:
    """Offline: a copyright-only change is taken, a terms change is not, and the archive hashes refresh."""
    mit = b"MIT License\n\nCopyright (c) 2025 Astral Software Inc.\n\nPermission is hereby granted, free of charge\n"
    mit_new = mit.replace(b"(c) 2025 Astral Software Inc.\n", b"(c) 2025-2026 Astral Software Inc.\nCopyright (c) 2026 OpenAI\n")
    busl = b"Business Source License 1.1\n\nCopyright (c) 2026 OpenAI\n"
    url = "https://example.test/{version}/LICENSE"
    texts = {url.format(version="1"): mit, url.format(version="2"): mit_new, url.format(version="3"): busl}
    base = {"tools": {"t": {"version": "1", "license_url": url, "license_sha256": _sha(mit)}}}
    lock = {"tools": {"t": {"version": "2", "license_url": url, "license_sha256": _sha(mit)}}}
    changed: list[str] = []
    assert refresh_licenses(lock, base, changed, texts.__getitem__) == [] and lock["tools"]["t"]["license_sha256"] == _sha(mit_new), changed
    lock["tools"]["t"].update(version="3", license_sha256=_sha(mit))
    review = refresh_licenses(lock, base, [], texts.__getitem__)
    assert review and lock["tools"]["t"]["license_sha256"] == _sha(mit), review
    # An unchanged version is never fetched; a base whose text no longer matches its own hash is reviewed.
    assert refresh_licenses(base, base, [], {}.__getitem__) == []
    lock["tools"]["t"].update(version="2", license_sha256=_sha(mit))
    assert refresh_licenses(lock, {"tools": {"t": {**base["tools"]["t"], "license_sha256": "0" * 64}}}, [], texts.__getitem__)
    # Archive hashes: refreshed from the checksum file, and a missing line is an error.
    tool = {"datasource": "github-releases", "version": "2", "url_template": "https://e.test/{version}/t-{arch}.tgz",
            "checksums_url": "https://e.test/{version}/sums", "sha256": {"amd64": "old", "arm64": "b"}}
    sums = {"https://e.test/2/sums": b"a  t-amd64.tgz\nb *t-arm64.tgz\n"}
    changed = []
    assert refresh_sha256({"tools": {"t": tool}}, changed, sums.__getitem__) is None and tool["sha256"]["amd64"] == "a", changed
    sums = {"https://e.test/2/sums": b"a  t-amd64.tgz\n"}
    assert "no checksum line" in (refresh_sha256({"tools": {"t": tool}}, [], sums.__getitem__) or "")
    # Registry hashes: npm integrity (both field shapes) and the NuGet catalog's packageHash.
    reg = {"https://registry.npmjs.org/@s%2Fa/2": b'{"dist": {"integrity": "sha512-NEW"}}',
           "https://registry.npmjs.org/b/3": b'{"dist": {"integrity": "sha512-NEW"}}',
           "https://api.nuget.org/v3/registration5-semver1/t.x/4.0.json": b'{"catalogEntry": "https://api.nuget.org/c"}',
           "https://api.nuget.org/c": b'{"packageHashAlgorithm": "SHA512", "packageHash": "NEW"}'}
    rlock = {"tools": {"a": {"datasource": "npm", "package": "@s/a", "version": "2", "sha512": "sha512-OLD"},
                       "b": {"datasource": "npm", "package": "b", "version": "3", "sha512_base64": "OLD"},
                       "n": {"datasource": "nuget", "package": "T.X", "version": "4.0", "sha512_base64": "OLD"}}}
    changed = []
    refresh_registry(rlock, changed, reg.__getitem__)
    assert [t.get("sha512", t.get("sha512_base64")) for t in rlock["tools"].values()] == ["sha512-NEW", "NEW", "NEW"] and len(changed) == 3, changed
    _selftest_main(tool, base, texts)
    print("lock-refresh selftest OK")


def _selftest_main(tool: dict, base: dict, texts: dict) -> None:
    """main() on a throwaway lock: --check reports, a run writes, --base takes the copyright-only change,
    a missing checksum line fails."""
    global LOCK, fetch
    saved = LOCK, fetch
    with tempfile.TemporaryDirectory() as tmp:
        LOCK = pathlib.Path(tmp) / "tools.lock.json"
        base_path = pathlib.Path(tmp) / "base.json"
        base_path.write_text(json.dumps(base), encoding="utf-8")
        tool = {**tool, "sha256": {"amd64": "old", "arm64": "b"}, "license_url": base["tools"]["t"]["license_url"],
                "license_sha256": base["tools"]["t"]["license_sha256"]}
        LOCK.write_text(json.dumps({"tools": {"t": tool}}), encoding="utf-8")
        fetch = {**texts, "https://e.test/2/sums": b"a  t-amd64.tgz\nb  t-arm64.tgz\n"}.__getitem__
        try:
            assert main(["--check"]) == 1 and json.loads(LOCK.read_text(encoding="utf-8"))["tools"]["t"]["sha256"]["amd64"] == "old"
            assert main(["--base", str(base_path)]) == 0
            written = json.loads(LOCK.read_text(encoding="utf-8"))["tools"]["t"]
            assert written["sha256"]["amd64"] == "a" and written["license_sha256"] == _sha(texts[base["tools"]["t"]["license_url"].format(version="2")])
            assert main(["--check"]) == 0
            fetch = {"https://e.test/2/sums": b""}.__getitem__
            assert main([]) == 1
        finally:
            LOCK, fetch = saved


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest()
        sys.exit(0)
    sys.exit(main(sys.argv[1:]))
