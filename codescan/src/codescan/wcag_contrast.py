"""The wcag-contrast check: CSS rules whose text colour on their background is below WCAG AA's 4.5:1. ratifyr's
`_WCAG_CONTRAST_CHECK_SCRIPT` (agent/src/repo_scan.py), moved here unchanged in behaviour as a stdlib-only
module (the tool runs it as `python -I <this file> .`, with no package around it).

A regex/text heuristic, not a CSS parser: a rule with both `color` and `background(-color)` whose values are
hex colours or `var(--x)` references to `:root` hex values (from any .css/.scss file in the tree) is judged;
anything else is skipped. Prints a JSON list of {file, line, selector, ratio} (core.parse_wcag_contrast).

CLI: `python -I wcag_contrast.py DIR` scans DIR; `--selfcheck` runs the self-check.
"""
import json
import os
import re
import sys

MIN_CONTRAST = 4.5
EXCLUDE_DIRS = {
    "node_modules", ".git", "dist", "build", "out", ".next", ".nuxt", ".angular",
    "bin", "obj", "coverage", "agent-work", ".ai-dev-workflow", "vendor",
}


def srgb_to_linear(c):
    """One 0-255 sRGB channel as linear light (WCAG 2's formula)."""
    c = c / 255.0
    return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4


def relative_luminance(rgb):
    """WCAG 2's relative luminance of an (r, g, b) tuple."""
    r, g, b = rgb
    return 0.2126 * srgb_to_linear(r) + 0.7152 * srgb_to_linear(g) + 0.0722 * srgb_to_linear(b)


def contrast_ratio(rgb1, rgb2):
    """WCAG 2's contrast ratio of two colours, 1 to 21."""
    l1, l2 = relative_luminance(rgb1), relative_luminance(rgb2)
    lighter, darker = max(l1, l2), min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


def parse_hex(value):
    """A #rrggbb or #rgb colour as an (r, g, b) tuple; None for anything else."""
    value = value.strip()
    m = re.match(r"^#([0-9a-fA-F]{6})$", value)
    if m:
        h = m.group(1)
        return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))
    m = re.match(r"^#([0-9a-fA-F]{3})$", value)
    if m:
        h = m.group(1)
        return tuple(int(c * 2, 16) for c in h)
    return None


def collect_root_vars(text, variables):
    """Adds every custom property declared in a `:root { ... }` block of `text` to `variables`."""
    for block in re.finditer(r":root\s*\{([^}]*)\}", text, re.DOTALL):
        for decl in re.finditer(r"--([a-zA-Z0-9_-]+)\s*:\s*([^;]+);", block.group(1)):
            variables[decl.group(1)] = decl.group(2).strip()


def resolve_color(value, variables, depth=0):
    """A colour value (hex, or var(--x[, fallback]) through `variables`, at most 4 deep) as (r, g, b), or None."""
    if depth > 4:
        return None
    value = value.strip()
    m = re.match(r"^var\(\s*--([a-zA-Z0-9_-]+)\s*(?:,\s*(.+))?\)$", value)
    if m:
        referenced = variables.get(m.group(1))
        if referenced is not None:
            return resolve_color(referenced, variables, depth + 1)
        fallback = m.group(2)
        return resolve_color(fallback, variables, depth + 1) if fallback else None
    return parse_hex(value)


def find_source_files(root, suffixes):
    """Every file under `root` ending in one of `suffixes`, outside EXCLUDE_DIRS and dot-directories."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS and not d.startswith(".")]
        for name in filenames:
            if name.endswith(suffixes):
                yield os.path.join(dirpath, name)


def scan(root="."):
    """The rules under `root` below MIN_CONTRAST: [{file, line, selector, ratio}], file joined onto `root`."""
    paths = list(find_source_files(root, (".css", ".scss")))
    texts = {}
    variables = {}
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as handle:
                texts[path] = handle.read()
        except OSError:
            continue
    for text in texts.values():
        collect_root_vars(text, variables)

    findings = []
    for path, text in texts.items():
        for block in re.finditer(r"([^{}]+)\{([^{}]*)\}", text):
            selector = block.group(1).strip()
            body = block.group(2)
            color_m = re.search(r"(?<![-\w])color\s*:\s*([^;]+);", body)
            bg_m = re.search(r"background(?:-color)?\s*:\s*([^;]+);", body)
            if not color_m or not bg_m:
                continue
            color_rgb = resolve_color(color_m.group(1), variables)
            bg_rgb = resolve_color(bg_m.group(1), variables)
            if color_rgb is None or bg_rgb is None:
                continue
            ratio = contrast_ratio(color_rgb, bg_rgb)
            if ratio < MIN_CONTRAST:
                line = text[: block.start()].count(chr(10)) + 1
                findings.append({
                    "file": path,
                    "line": line,
                    "selector": selector,
                    "ratio": round(ratio, 2),
                })
    return findings


def _demo():
    """Self-check: the colour maths, var() resolution and a scan of a small tree."""
    import tempfile

    assert round(contrast_ratio((255, 255, 255), (0, 0, 0)), 2) == 21.0
    assert parse_hex("#fff") == (255, 255, 255) and parse_hex(" #0a0B0c ") == (10, 11, 12)
    assert parse_hex("red") is None and parse_hex("#12345") is None
    variables = {"fg": "#000", "alias": "var(--fg)", "loop": "var(--loop)"}
    assert resolve_color("var(--alias)", variables) == (0, 0, 0)
    assert resolve_color("var(--nope, #fff)", variables) == (255, 255, 255)
    assert resolve_color("var(--nope)", variables) is None and resolve_color("var(--loop)", variables) is None
    with tempfile.TemporaryDirectory() as root:
        files = {
            "theme.css": ":root { --gold: #c9a227; --ink: #111; }\n",
            "a.css": ".ok { color: #000; background: #fff; }\n.btn--gold {\n  color: #ffffff;\n  background: var(--gold);\n}\n",
            "b.scss": ".dim { color: #777777; background-color: #fff; }\n.dark { color: var(--ink); background: var(--gold); }\n",
            "c.css": ".grey { color: #777; }\n.img { color: #fff; background: url(x.png); }\n",
            "node_modules/x.css": ".n { color: #fff; background: #fff; }\n",
            ".cache/y.css": ".h { color: #fff; background: #fff; }\n",
        }
        for rel, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(root, rel)) or root, exist_ok=True)
            with open(os.path.join(root, rel), "w", encoding="utf-8") as handle:
                handle.write(text)
        found = sorted((os.path.relpath(f["file"], root).replace(os.sep, "/"), f["line"], f["selector"], f["ratio"])
                       for f in scan(root))
        # A rule's line is where its match starts, just after the previous rule's `}` (ratifyr's script does
        # the same; the finding key carries the selector, never the line).
        assert found == [("a.css", 1, ".btn--gold", 2.42), ("b.scss", 1, ".dim", 4.48)], found
        cwd = os.getcwd()
        os.chdir(root)
        try:
            here = scan()
            assert here and all(f["file"].startswith(os.path.join(".", "")) for f in here), "./path, as ratifyr's script"
        finally:
            os.chdir(cwd)
    print("wcag_contrast self-check: all assertions passed")


if __name__ == "__main__":
    if "--selfcheck" in sys.argv:
        _demo()
    else:
        print(json.dumps(scan(sys.argv[1] if len(sys.argv) > 1 else ".")))
