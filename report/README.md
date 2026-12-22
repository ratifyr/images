# ratifyr-report

The report page, badges and shared helpers of ratifyr's scanners. codescan's Code Health report, appscan's
report and ratifyr's Metrics Report build on this package, so they share one look (the Bancroftway page,
the circular score gauges, the "Fix these first" table) and one set of rules for untrusted text. None of
them keeps a copy.

| module | what it holds |
|---|---|
| `page.py`, `templates/` | the page shell, CSS and CSP, header and footer, gauges and score bar, category views and evidence blocks, the Jinja environment (`environment(*loaders)` adds a scanner's own templates) |
| `scores.py` | the generic scoring parts: `Row`, `Category`, `row`, `blend`, `score_category`, `category` |
| `badges.py` | badges as shields.io endpoint JSON and as SVG (for private repositories): `status_badge`, `score_badge`, `svg_badge`, `write_badges` |
| `report_text.py`, `redaction.py` | cleaning, clipping and secret redaction of untrusted text |
| `sarif.py`, `severity.py` | SARIF 2.1.0 output, severity names and ranks |
| `settings.py` | a scanner's settings table, read live from the environment or a bound view: `Table`, `csv_set` |
| `cli.py` | the command lines' output helpers: `write_out`, `write_outputs`, `progress_line`, `manifest_date` |
| `mcp_stdio.py` | the MCP servers' shared parts (needs `mcp`): `cap_findings`, `serve_stdio` |
| `smoke.py` | the MCP smokes' stdio client and check runner: `StdioClient`, `run_checks`, `source_path` |

Each module with logic has an assert-based self-check: `PYTHONPATH=src python -m ratifyr_report.page` (and
`.scores`, `.badges`, `.report_text`, `.redaction`, `.sarif`, `.settings`, `.cli`, `.mcp_stdio`, `.smoke`). The
images repo's `quality.yml` runs them under coverage with codescan's.

## How it is installed

- **In the images:** the codescan Dockerfile copies `src/ratifyr_report` into the image's venv beside
  `codescan`.
- **In ratifyr:** a uv git dependency at the same images commit as `ratifyr-codescan`
  (`subdirectory = "report"`). ratifyr's CI checks that the installed bytes equal the ones in the pinned
  images.
- **Elsewhere:** `uv pip install "ratifyr-report @ git+https://github.com/ratifyr/images@<commit>#subdirectory=report"`.

A change here is released with codescan: bump `pyproject.toml` here and codescan's version (see
[docs/MAINTAINING.md](../docs/MAINTAINING.md)).

## Brand

`src/ratifyr_report/brand/` holds the Bancroftway lockups the page shows and the mark the badges show. They
are not under the MIT License: see `brand/NOTICE` and [TRADEMARKS.md](../TRADEMARKS.md). Without them the page
and the badges render unbranded, under the scanner's plain name.
