#!/usr/bin/env python3
"""The images a pull request changes, as pr-build.yml's matrix (JSON on stdout).

An image builds when a file under its directory changes; when a file its Dockerfile names changes
(scripts/fetch.sh, ...), or a file under a directory it names (report/src/ratifyr_report); when imagescan/policies/<image>.json changes; or when a tools.lock.json entry
its Dockerfile or top-level *.sh names changes (a changed entry no image names builds them all).
A change to the build workflow itself builds imagescan, the shortest full run of release.yml.
Images FROM another (ARG BASE without a default) build on the parent's published :latest.

Usage: git diff --name-only BASE HEAD | pr-images.py <owner> [<base tools.lock.json>]   |   pr-images.py --selftest
"""
import json
import re
import sys
import tempfile
from pathlib import Path

PARENT = {"codescan": "scanbase", "imagescan": "scanbase", "base-python": "base", "base-node": "base"}
WORKFLOWS = {".github/workflows/release.yml", ".github/workflows/pr-build.yml"}


def lock_changes(old: dict, new: dict) -> set:
    """Changed tool names under `tools`; any other changed top-level section by its own name."""
    names = set()
    for sec in old.keys() | new.keys():
        a, b = old.get(sec), new.get(sec)
        if a == b:
            continue
        if sec == "tools" and isinstance(a, dict) and isinstance(b, dict):
            names |= {k for k in a.keys() | b.keys() if a.get(k) != b.get(k)}
        else:
            names.add(sec)
    return names


def received(root: Path, image: str) -> set:
    """Tools the image gets by COPY --from another image (its tools.json "from" entries)."""
    f = root / image / "tools.json"
    return {t["name"] for t in json.loads(f.read_text(encoding="utf-8"))["tools"] if "from" in t} if f.is_file() else set()


def by_path(f: str, imgs: list, text: dict) -> set:
    """Images one changed file (other than tools.lock.json) touches."""
    m = re.fullmatch(r"imagescan/policies/([^/]+)\.json", f)
    parts = f.split("/")
    named = ["/".join(parts[:n]) for n in range(2, len(parts) + 1)]  # the file and its parents below the top
    out = {i for i in imgs if i in (parts[0], m and m.group(1)) or any(re.search(rf"{re.escape(d)}/?(?![\w./-])", text[i]) for d in named)}
    return out | {"imagescan"} if f in WORKFLOWS else out


def by_lock(root: Path, imgs: list, text: dict, old_lock: dict, new_lock: dict) -> set:
    """Images that install a changed tools.lock.json entry; all of them for an entry none names."""
    out = set()
    for name in lock_changes(old_lock, new_lock):
        pat = re.compile(rf"(^|[^A-Za-z0-9_.-]){re.escape(name)}([^A-Za-z0-9_-]|$)", re.M)
        # A tool an image receives "from" its parent (tools.json) changes only when the parent rebuilds.
        out |= {i for i in imgs if pat.search(text[i]) and name not in received(root, i)} or set(imgs)
    return out


def plan(root: Path, changed: list, old_lock: dict, new_lock: dict) -> list:
    """The images to build for these changed paths, sorted."""
    imgs = sorted(p.parent.name for p in root.glob("*/Dockerfile"))
    text = {i: "\n".join(p.read_text(encoding="utf-8", errors="replace")
                         for p in (root / i).iterdir() if p.is_file() and (p.name == "Dockerfile" or p.suffix == ".sh"))
            for i in imgs}
    out = set().union(*(by_path(f, imgs, text) for f in changed))
    if "tools.lock.json" in changed:
        out |= by_lock(root, imgs, text, old_lock, new_lock)
    return sorted(out)


def matrix(images: list, owner: str) -> list:
    """pr-build.yml matrix rows: the image and its BASE build argument (the parent's published :latest)."""
    return [{"image": i, "build_args": f"BASE=ghcr.io/{owner}/{PARENT[i]}:latest" if i in PARENT else ""} for i in images]


def main(owner: str, base_lock: str = "") -> None:
    """Changed paths on stdin; the base commit's tools.lock.json as a file when the lock changed."""
    changed = sys.stdin.read().split()
    lock = "tools.lock.json" in changed
    old = json.loads(Path(base_lock).read_text(encoding="utf-8")) if lock else {}
    new = json.loads(Path("tools.lock.json").read_text(encoding="utf-8")) if lock else {}
    print(json.dumps(matrix(plan(Path("."), changed, old, new), owner)))


def selftest() -> None:
    """Path, lock and matrix rules on a throwaway tree."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for img, body in {"scanbase": 'RUN /fetch.sh "$A" trivy syft\nCOPY scripts/fetch.sh /fetch.sh',
                          "codescan": "ARG BASE\nRUN /fetch.sh semgrep  # rule_packs\nCOPY report/src/pkg/ /x",
                          "toolchain": "RUN uv sync"}.items():
            (root / img).mkdir()
            (root / img / "Dockerfile").write_text(body, encoding="utf-8")
        (root / "codescan" / "selftest.sh").write_text("trivy --version", encoding="utf-8")
        (root / "codescan" / "tools.json").write_text('{"tools": [{"name": "trivy", "from": "scanbase"}]}', encoding="utf-8")
        lock ={"tools": {"trivy": {"version": "1"}, "semgrep": {"version": "1"}, "zz": {"version": "1"}},
                "rule_packs": {"a": "1"}}

        def bump(**kw: str) -> dict:
            """The lock with these tools at these versions."""
            return {**lock, "tools": {**lock["tools"], **{k: {"version": v} for k, v in kw.items()}}}

        assert plan(root, ["codescan/requirements.txt"], {}, {}) == ["codescan"]
        assert plan(root, ["scripts/fetch.sh"], {}, {}) == ["scanbase"]
        assert plan(root, ["imagescan/policies/toolchain.json"], {}, {}) == ["toolchain"]
        assert plan(root, ["README.md"], {}, {}) == []
        assert plan(root, ["report/src/pkg/page.py"], {}, {}) == ["codescan"]
        assert plan(root, ["report/src/pkgx/page.py", "report/pyproject.toml"], {}, {}) == []
        assert plan(root, ["tools.lock.json"], lock, bump(trivy="2")) == ["scanbase"]
        assert plan(root, ["tools.lock.json"], lock, bump(semgrep="2")) == ["codescan"]
        assert plan(root, ["tools.lock.json"], lock, {**lock, "rule_packs": {"a": "2"}}) == ["codescan"]
        assert plan(root, ["tools.lock.json"], lock, bump(zz="2")) == ["codescan", "scanbase", "toolchain"]
        assert lock_changes(lock, lock) == set()
        assert matrix(["codescan", "toolchain"], "o") == [
            {"image": "codescan", "build_args": "BASE=ghcr.io/o/scanbase:latest"}, {"image": "toolchain", "build_args": ""}]
    print("pr-images selftest OK")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest()
    else:
        main(*sys.argv[1:3])
