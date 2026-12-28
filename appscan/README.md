# ratifyr appscan

**Using an AI assistant?** See [MCP.md](MCP.md): ratifyr appscan as a tool for Claude Code, GitHub Copilot,
Cursor and others. **In CI?** See [CI.md](CI.md): GitHub Actions, GitLab CI and Azure Pipelines.

ratifyr appscan checks a web app while it runs. Start your app, point appscan at its URL, and it tells you:

| check | tool | what it finds |
|---|---|---|
| `routes_signed_out` | curl | pages and API routes that answer without sign-in when they should not (a route that sends the visitor to sign in, to the identity provider or to the app's own sign-in pages, is protected) |
| `routes` | curl | routes that are broken: a 5xx error, no answer, a redirect loop |
| `lighthouse` | Lighthouse | accessibility and performance scores, and the accessibility problems behind them |
| `ui` | Playwright and Chromium | pages that break on a phone or tablet: content wider than the screen, clipped text, tap targets on top of each other |
| `zap` | OWASP ZAP | security problems: missing security headers, injection, cross-site scripting and more |

The checks run in this order. ZAP comes last, so its active scan never writes to the app before the browser
checks measure it.

It is free for any project; you do not need ratifyr. The result is one JSON document, with SARIF for GitHub
code scanning, a Markdown summary, an HTML report page and six badges made from it.

## The image

`ghcr.io/ratifyr/appscan` (also `ratifyr/appscan` on Docker Hub), about 2 GB. It holds OWASP ZAP on its own
Java runtime, Lighthouse and Playwright on Node.js, Playwright's build of Chromium's headless shell, and
appscan itself (Python). Everything lives under `/opt/ratifyr/appscan/`, license texts under `/licenses/`, it
runs as uid 10001, and no tool reports usage to anyone (ZAP runs with `-silent`).

```
appscan scan (--target URL … | --targets FILE | --input FILE|-) [--checks a,b] [--active] [--allow-remote]
             [--header 'Name: value'] [--storage-state FILE] [--routes FILE]
             [--format json|sarif|md|html] [--out FILE] [--sarif FILE] [--md FILE] [--badges DIR]
             [--score-floor N] [--progress]
appscan launch APPFILE [--profile dev|prod] [--port-base N] [--out DIR]
appscan schema input|app | check-app APPFILE | badge RESULT --dir DIR
appscan tools | version | selftest | smoke | mcp [--allow-host H]…
```

## Scan an app that is already running

On Linux, `--network host` lets the scanner reach your app at `localhost`:

```
docker run --rm --network host ghcr.io/ratifyr/appscan scan --target http://localhost:3000 --format md
```

With Docker Desktop (Windows, macOS), leave out `--network host` and use `host.docker.internal`, the name
Docker Desktop gives your computer inside a container:

```
docker run --rm ghcr.io/ratifyr/appscan scan --target http://host.docker.internal:3000 --format md
```

The first `--target` is the web app; any more are its APIs. `--checks zap,lighthouse` runs some checks only.
`--progress` writes one JSON line per finished check to stderr. A full scan takes a few minutes; ZAP alone
may take up to 15.

**Signed in.** `--header 'Authorization: Bearer …'` or `--header 'Cookie: …'` scans the API signed in, and
`--storage-state state.json` (a Playwright storage state) does the same for the browser checks. The values
never appear in any output. Without them, every check runs signed out, and the browser checks (Lighthouse
and the UI probe) open only the pages that need no sign-in: those in `anonymous`, and, when no identity
provider is given, those with no `access`.

**Remote apps.** ZAP attacks what it scans, so appscan refuses a target that is not this machine unless you
pass `--allow-remote`. ZAP then only watches (a passive scan) unless you also pass `--active`. Attack only an
app you own, never a production system.

## The input document

For more than URLs, pass one JSON document with `--input FILE` (or `-` for stdin). `appscan schema input`
prints its schema. Every key but `schema_version` and `targets` is optional:

```json
{
  "schema_version": 1,
  "targets": [{"name": "web", "url": "http://localhost:3000", "tier": "ui"},
              {"name": "api", "url": "http://localhost:5000", "tier": "api"}],
  "routes": [{"path": "/orders/[id]", "access": "signed_in"}, {"path": "/reports", "credential": "reader"},
             {"path": "/about", "credential": null}, {"path": "/api/orders", "method": "POST", "tier": "api"}],
  "anonymous": ["/", "/about"],
  "exclude": ["/admin/**", "/logout"],
  "credentials": [{"name": "admin", "tier": "ui", "storage_state": {"cookies": [], "origins": []}},
                  {"name": "reader", "tier": "ui", "storage_state": {"cookies": [], "origins": []}},
                  {"name": "service", "tier": "api", "bearer": "…"}],
  "checks": ["routes_signed_out", "routes", "lighthouse", "ui", "zap"],
  "settings": {"deadline_seconds": 2400,
               "lighthouse": {"a11y_min": 90, "perf_min": 0},
               "zap": {"budget_seconds": 900, "minutes": {"spider": 2, "passive_wait": 1, "active": 3}},
               "overrides": {"E2E_ROUTES_MAX": 20, "AUTH_GATE_MAX_PROBES": 400}}
}
```

- `routes`: the app's routes as the framework writes them (`/orders/[id]`, `/orders/{id}`, `/orders/:id`);
  appscan fills in the parameters. `access` says who may open a route.
- `anonymous`: the routes anyone may open signed out. Every other route must refuse a signed-out request.
  A path here marks a route as public. The home page `/` is also scanned as a page when it is listed here
  and no route names it; any other path is scanned only when `routes` names it.
- `exclude`: paths the scan never requests, such as a sign-out link or an admin page. Each is an exact path,
  or a prefix ending in `/*` or `/**`. A path holds only letters, digits and `. _ ~ -`; it matches in any
  case, raw or percent-encoded, and applies to both of ZAP's passes (signed out and signed in).
- `credentials`: how to sign in, as a `cookie`, a `bearer` token or a Playwright `storage_state`, any number per
  tier (`ui` or `api`), each with a `name` unique on its tier. The first of a tier is its default: the route
  check and ZAP send it. Lighthouse and the UI probe open each page with its route's `credential` (a name on
  the route's tier; `null` opens it signed out), or with the tier's default when the route names none. The
  values never appear in any output.
- `settings`: score floors and time limits. `deadline_seconds` (default 2400) caps the whole scan; ZAP stops
  after `budget_seconds` (default 900). `overrides` sets any other appscan setting by its name (the names in
  `settings.py`, read as their environment variable would be), for this scan only; the named fields above
  win over an override of the same setting.

`--routes FILE` adds `routes`, `anonymous` and `exclude` from a file to any scan, such as your `appscan.json`.

## The start file: appscan.json

`appscan.json`, at the top of your repository, says how to build and start your app for a scan.
`appscan check-app appscan.json` checks it; `appscan schema app` prints its schema. A full example, a
Next.js web app on a .NET API:

```json
{
  "$schema": "https://raw.githubusercontent.com/ratifyr/images/main/appscan/src/appscan/schema/app-1.json",
  "processes": {
    "api": {
      "cwd": "apps/api", "tier": "api",
      "build": {"prod": "dotnet publish -c Release -o {out}"},
      "start": {"dev": "dotnet run", "prod": "cd {out} && dotnet Api.dll"},
      "port_env": "ASPNETCORE_URLS", "port_format": "http://127.0.0.1:{port}",
      "env": {"WEB_ORIGIN": "{origin:web}"},
      "ready": {"path": "/health", "status": 200}
    },
    "web": {
      "cwd": "apps/web", "tier": "ui", "primary": true, "framework": "next",
      "build": {"prod": "npm ci && npm run build"},
      "start": {"dev": "npm run dev", "prod": "npx next start -p {port}"},
      "port_env": "PORT",
      "env": {"API_BASE_URL": "{url:api}"},
      "depends_on": ["api"]
    }
  },
  "config": [{"name": "AzureAd__ClientId", "required_at_startup": true, "placeholder_ok": true}],
  "routes": [{"path": "/orders/[id]", "access": "signed_in"}],
  "anonymous": ["/"],
  "exclude": ["/signout"]
}
```

- `processes`: each part of the app. `cwd` is its folder from the top of the repository, `tier` is `ui` or
  `api`, `start.prod` starts it (`start.dev` with `--profile dev`), `build` builds it first.
- In a command or an `env` value, `{port}` is the process's port, `{out}` its build folder, `{url:api}` the
  URL another server calls the process named `api` at (`http://127.0.0.1:<port>`), and `{origin:web}` the
  origin a browser opens `web` at (`http://localhost:<port>`): use it where the app compares an origin, such
  as a CORS origin or `AUTH_URL`. `port_env` names the variable the process reads its port from
  (`port_format` shapes the value).
- `env` names are variable names (letters, digits and `_`, not a digit first).
- `depends_on` starts another process first. `ready` is the path (and status) that means "started"; without
  it, any answer at `/` will do. `primary` marks the target scanned first.
- `framework` names what the process is built with. `next` (Next.js) turns on ZAP's Next.js defaults for
  that target: what the framework itself causes (no CSP on its `/_next/` files and favicon, which an app
  cannot set; no anti-CSRF token in a Server Action form, which Next.js protects by origin) is reported as
  filtered, not as the app's.
- `prod_via` is for a web app that has no server of its own in production: the built files are served by
  another process, such as an API that serves them from its own origin (an Angular or Blazor app). Give the
  process a `start.dev` and no `start.prod` or `build.prod`, and name the serving process, whose production
  build builds the web app too: `"prod_via": "api"`. The prod profile then starts only the API and scans the
  web app at the API's port; `{url:web}` and `{origin:web}` name that port. The dev profile starts the web
  app on its own port, as usual.
- An app on the scanner's own machine (`localhost`, `127.0.0.1`, or `host.docker.internal` from a container)
  runs without HTTPS, so ZAP's "HTTP only site" alert is reported as filtered there. A remote target, such as a
  staging URL, keeps it.
- `config` names settings the app needs at startup. They come from the environment, never from this file;
  `placeholder_ok` lets the app start with a placeholder when the environment has none:
  `https://appscan-placeholder.invalid/`, which an app can parse as a URL and which never resolves.

## Launch

The image has none of your app's tools (no Node.js for your app, no .NET), so the app runs on your machine
or CI runner, not in the image. `appscan launch` prints a shell script that builds and starts it (on Linux,
where `--network host` lets the scanner reach the app at `127.0.0.1`):

```
docker run --rm --network none -v "$PWD:/src:ro" -w /src ghcr.io/ratifyr/appscan launch appscan.json > launch.sh
sh launch.sh
docker run --rm --network host -v "$PWD:/src:ro" -w /src ghcr.io/ratifyr/appscan \
  scan --targets .appscan/targets.json --routes appscan.json --format md
sh .appscan/stop.sh
```

The script runs from the top of the repository. It builds each process, starts each one in the background on
its own port (3100, 3101, … ; `--port-base` changes that), waits up to 180 seconds for each to answer
(`APPSCAN_READY_SECONDS`), then writes `.appscan/targets.json` for `scan --targets` and `.appscan/stop.sh`.
A `ui` process is scanned at its browser origin (`http://localhost:<port>`), an `api` process at
`http://127.0.0.1:<port>`. Each process runs in a process group of its own (`setsid`, where the runner has it),
so `stop.sh` stops everything it started. Logs go to `.appscan/logs`. `APPSCAN_STATE` and `APPSCAN_OUT` move the state and build folders.

## Reports

`--format` picks what `--out` (or stdout) gets: `json` (the full result), `sarif` (for GitHub code scanning),
`md` (a short summary) or `html` (one self-contained report page you can open or share). `--sarif` and `--md`
write those too, beside the main output:

```
docker run --rm --network host ghcr.io/ratifyr/appscan scan --target http://localhost:3000 --format html > appscan-report.html
```

## Badges

`--badges DIR` (or `appscan badge result.json --dir DIR` later) writes six badges, each as shields.io endpoint
JSON and as SVG: `appscan` (passed, or how many findings block), `app-scan` (the App Scan score, 0-100),
`dast`, `accessibility`, `performance` and `routes` (each leg of the score). Publish the JSON where shields.io
can read it (a `badges` branch, GitHub Pages) and show it with
`https://img.shields.io/endpoint?url=<raw URL of the JSON>`. In a private repository shields.io cannot read
your files: commit the `.svg` files instead, and GitHub shows them as images. Badges always say
"self-reported".

## Exit codes

| code | meaning |
|---|---|
| `0` | nothing blocks (and the score is at or above `--score-floor`, when given) |
| `1` | a blocking finding, or a score under `--score-floor` (or no score at all, with a floor) |
| `2` | a check failed or ran out of time, so the result is incomplete; or the input was refused |

## Network notes

- **Linux:** `--network host` shares your machine's network with the scanner, so `localhost` is your app.
- **Docker Desktop (Windows, macOS):** `--network host` does not reach your machine by default. Use
  `http://host.docker.internal:<port>` as the URL instead. If the scan still cannot reach the app, make the
  app listen on all addresses (`0.0.0.0`), not only on `127.0.0.1`.
- **The MCP server scans signed out.** Its tools take no cookies or tokens, and a session is rarely usable
  there anyway: with Docker Desktop the app is `host.docker.internal` to the scanner, and cookies your browser
  got for `localhost` are not sent to that name. For a signed-in scan, use `appscan scan` with `--header` or
  `--storage-state` on Linux, or in CI.

## Files

| file | what it holds |
|---|---|
| `scan.py`, `input.py`, `settings.py` | the scan: the input document, the checks, the result, the exit code |
| `probe.py`, `routes.py` | the signed-out probe and the route check; route syntax and the URLs probed |
| `zap.py`, `zap_plan.py`, `zap_report.py` | ZAP: its automation plan, its run, its report |
| `lighthouse.py`, `ui_probe.py`, `js/` | Lighthouse and the UI probe, and the Node.js scripts they run |
| `app.py`, `launch.py` | the start file and the launch script |
| `report.py`, `rows.py`, `evidence.py` | Markdown, SARIF, the HTML page, the badges and the App Scan score (with the shared [`ratifyr-report`](../report/README.md) package) |
| `mcp_server.py`, `runner.py`, `__main__.py` | the MCP server, running programs, the command line |

Each module's `python -m appscan.<module>` is its self-check (from `appscan/`, with `PYTHONPATH`
`src:../report/src`). `appscan selftest` checks the image's tools; `appscan smoke` scans the smoke apps in
`smoke/` and checks the MCP server (`python -m appscan.smoke_mcp` runs the MCP part from a checkout).

The code is MIT-licensed; the ratifyr and Bancroftway names and logos are not ([TRADEMARKS.md](../TRADEMARKS.md)).
