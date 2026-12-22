"""The unhandled-subscribe check (Angular/RxJS): a `.subscribe(...)` call in TypeScript source with no error
callback, neither a second argument nor an object-form `error:` handler, so a failed request fails silently.
ratifyr's `_UNHANDLED_SUBSCRIBE_CHECK_SCRIPT` (agent/src/repo_scan.py), moved here unchanged in behaviour as a
stdlib-only module (the tool runs it as `python -I <this file> .`, with no package around it).

A text heuristic, not a TypeScript parser: test files are skipped. Prints a JSON list of {file, line}
(core.parse_unhandled_subscribe).

CLI: `python -I unhandled_subscribe.py DIR` scans DIR; `--selfcheck` runs the self-check.
"""
import json
import os
import re
import sys

EXCLUDE_DIRS = {
    "node_modules", ".git", "dist", "build", "out", ".next", ".nuxt", ".angular",
    "bin", "obj", "coverage", "agent-work", ".ai-dev-workflow", "vendor",
}
TEST_SUFFIXES = (".spec.ts", ".spec.tsx", ".test.ts", ".test.tsx", ".e2e.ts")


def find_source_files(root):
    """Every .ts/.tsx file under `root` that is not a test, outside EXCLUDE_DIRS and dot-directories."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS and not d.startswith(".")]
        for name in filenames:
            if name.endswith((".ts", ".tsx")) and not name.endswith(TEST_SUFFIXES):
                yield os.path.join(dirpath, name)


def find_calls(text, needle):
    """(offset, argument text) for every `needle` call in `text`; `needle` ends with its opening parenthesis.
    The arguments run to the matching bracket (an unbalanced call reads to the end)."""
    calls = []
    start_index = 0
    while True:
        found = text.find(needle, start_index)
        if found == -1:
            break
        open_paren = found + len(needle) - 1
        depth = 1
        i = open_paren + 1
        while i < len(text) and depth > 0:
            ch = text[i]
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            i += 1
        calls.append((found, text[open_paren + 1 : i - 1]))
        start_index = i
    return calls


def has_top_level_comma(args_text):
    """True when the argument text has a comma outside any brackets: more than one argument."""
    depth = 0
    for ch in args_text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            return True
    return False


def call_has_error_handler(args_text):
    """True when a subscribe call handles errors: no arguments, a second argument, or an `error:` key."""
    stripped = args_text.strip()
    if not stripped:
        return True
    if has_top_level_comma(args_text):
        return True
    return bool(re.search(r"(?<![\w$])error\s*:", args_text))


def scan(root="."):
    """Every subscribe call under `root` with no error handler: [{file, line}], file joined onto `root`."""
    findings = []
    for path in find_source_files(root):
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as handle:
                text = handle.read()
        except OSError:
            continue
        for offset, args_text in find_calls(text, ".subscribe("):
            if call_has_error_handler(args_text):
                continue
            line = text[:offset].count(chr(10)) + 1
            findings.append({"file": path, "line": line})
    return findings


def _demo():
    """Self-check: the call finder, the error-handler rule and a scan of a small tree."""
    import tempfile

    assert find_calls("a.subscribe(x => f(x)); b.subscribe({ next: n, error: e })", ".subscribe(") == [
        (1, "x => f(x)"), (25, "{ next: n, error: e }")]
    assert find_calls("a.subscribe(open", ".subscribe(") == [(1, "ope")], "an unbalanced call reads to the end"
    assert call_has_error_handler("") and call_has_error_handler("next, err => log(err)")
    assert call_has_error_handler("{ next: n,\n  error: (e) => log(e) }")
    assert not call_has_error_handler("v => f(v, 2)"), "a comma inside the callback is no second argument"
    assert not call_has_error_handler("{ next: n, myerror: e }") and not call_has_error_handler("{ $error: e }")
    with tempfile.TemporaryDirectory() as root:
        files = {
            "app/feed.ts": "load() {\n  this.http.get(u).subscribe(r => this.rows = r);\n  this.x$.subscribe({ error: e => log(e) });\n}\n",
            "app/view.tsx": "s.subscribe(\n  v => show(v)\n);\n",
            "app/feed.spec.ts": "s.subscribe(v => v);\n",
            "app/feed.js": "s.subscribe(v => v);\n",
            "node_modules/x/y.ts": "s.subscribe(v => v);\n",
            ".hidden/z.ts": "s.subscribe(v => v);\n",
        }
        for rel, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
            with open(os.path.join(root, rel), "w", encoding="utf-8") as handle:
                handle.write(text)
        found = sorted((os.path.relpath(f["file"], root).replace(os.sep, "/"), f["line"]) for f in scan(root))
        assert found == [("app/feed.ts", 2), ("app/view.tsx", 1)], found
    print("unhandled_subscribe self-check: all assertions passed")


if __name__ == "__main__":
    if "--selfcheck" in sys.argv:
        _demo()
    else:
        print(json.dumps(scan(sys.argv[1] if len(sys.argv) > 1 else ".")))
