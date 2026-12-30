# ratifyr images

[![bases](https://github.com/ratifyr/images/actions/workflows/bases.yml/badge.svg)](https://github.com/ratifyr/images/actions/workflows/bases.yml)
[![daily rebuild](https://github.com/ratifyr/images/actions/workflows/daily-rebuild.yml/badge.svg)](https://github.com/ratifyr/images/actions/workflows/daily-rebuild.yml)
[![CodeQL](https://github.com/ratifyr/images/actions/workflows/codeql.yml/badge.svg)](https://github.com/ratifyr/images/security/code-scanning)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/ratifyr/images/badge)](https://scorecard.dev/viewer/?uri=github.com/ratifyr/images)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/19042/badge)](https://www.bestpractices.dev/projects/19042)
[![drift](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fdrift.json)](https://github.com/ratifyr/images/actions/workflows/drift.yml)
[![Code Health](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fhealth.json)](https://github.com/ratifyr/images/actions/workflows/quality.yml)
[![security](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fsecurity.json)](https://github.com/ratifyr/images/actions/workflows/quality.yml)
[![maintainability](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fmaintainability.json)](https://github.com/ratifyr/images/actions/workflows/quality.yml)
[![complexity](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fcomplexity.json)](https://github.com/ratifyr/images/actions/workflows/quality.yml)
[![duplication](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fduplication.json)](https://github.com/ratifyr/images/actions/workflows/quality.yml)
[![coverage](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fcoverage.json)](https://github.com/ratifyr/images/actions/workflows/quality.yml)
[![imagescan scanbase](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fbadge-scanbase.json)](https://github.com/ratifyr/images/actions/workflows/daily-rebuild.yml)
[![imagescan codescan](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fbadge-codescan.json)](https://github.com/ratifyr/images/actions/workflows/daily-rebuild.yml)
[![imagescan imagescan](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fbadge-imagescan.json)](https://github.com/ratifyr/images/actions/workflows/daily-rebuild.yml)
[![imagescan toolchain](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fbadge-toolchain.json)](https://github.com/ratifyr/images/actions/workflows/daily-rebuild.yml)
[![imagescan appscan](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fbadge-appscan.json)](https://github.com/ratifyr/images/actions/workflows/daily-rebuild.yml)
[![imagescan base](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fbadge-base.json)](https://github.com/ratifyr/images/actions/workflows/bases.yml)
[![imagescan base-python](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fbadge-base-python.json)](https://github.com/ratifyr/images/actions/workflows/bases.yml)
[![imagescan base-node](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fratifyr%2Fimages%2Fbadges%2Fbadges%2Fbadge-base-node.json)](https://github.com/ratifyr/images/actions/workflows/bases.yml)
[![License: MIT](https://img.shields.io/github/license/ratifyr/images)](LICENSE)

Free, ready-made Docker images for checking and building code. **Anyone can use them, for any project,
at no cost. You do not need ratifyr.** They are MIT-licensed, rebuilt automatically (the scanners every day,
with the newest security data), signed, and scanned before every release.

We built them for [ratifyr](https://github.com/ratifyr/ratifyr), our AI software delivery platform: it writes
the specification, the plan, the tests and the code, checks and scores the result, and people approve
each step before it merges. If you like these images, take a look.

## The images

| Image | What it is | How ratifyr uses it | How you can use it |
|---|---|---|---|
| **ratifyr codescan** | 12 code scanners in one box, with a score and a report | Checks every change ratifyr's AI writes | Scan your own code, from your AI assistant, the command line or GitHub |
| **ratifyr appscan** | Checks a running web app: OWASP ZAP, Lighthouse, a phone-screen check and open routes, with a score and a report | Checks every app ratifyr's AI builds, while it runs | Check your own app, from your AI assistant, the command line or CI |
| **ratifyr imagescan** | Checks a finished Docker image before you ship it | Checks every ratifyr release image | Check your own images |
| **scanbase** | trivy, syft, grype and cosign with their databases | The shared core of codescan and imagescan | Run those tools offline, with fresh data |
| **toolchain** | A build machine: .NET, Node.js, Python, git and more | Where ratifyr's AI writes and tests code | A ready build image for CI or a dev container |
| **base**, **base-python**, **base-node** | Tiny, locked-down starting points for app images (no shell, no package manager, not root) | ratifyr's own app images start from them | Start your own Python or Node.js app images from them |

Every image is at `ghcr.io/ratifyr/<image>` (for example `ghcr.io/ratifyr/codescan`) and on Docker Hub as
`ratifyr/<image>`.

## ratifyr codescan

Checks your code for security holes, leaked passwords, risky libraries and messy code. It runs on your
computer, with no internet, and never changes your files.

### In your AI assistant

ratifyr codescan works inside Claude Code, GitHub Copilot, Cursor and other AI assistants. It gives your
assistant two tools: **scan** finds the problems and says how to fix each one, and **report** makes a page
you can open or share. After a scan, your assistant has what it needs to fix each problem. Things you can ask:

| Step | Ask your assistant |
|---|---|
| scan | "Scan my code with ratifyr codescan and fix the problems." |
| scan | "Use ratifyr codescan to scan only web/src." |
| scan | "Check this project for leaked passwords or keys." |
| scan | "Which libraries in this project have known security holes?" |
| fix | "Fix the critical and high security problems from the scan, worst first." |
| fix | "Move the leaked key into an environment variable and tell me what to rotate." |
| fix | "Upgrade the libraries that have a fix, then scan again." |
| fix | "Simplify the three most complex functions, one at a time, without changing what they do." |
| fix | "If a finding looks wrong, tell me why instead of fixing it." |
| scan | "Scan again to check the fixes worked." |
| report | "Make a ratifyr codescan report." |
| report | "Make a ratifyr codescan report for web/src only." |
| report | "Make a ratifyr codescan report and tell me the three things to fix first." |

With Docker Desktop running, in your project folder:

```
docker pull ghcr.io/ratifyr/codescan
claude mcp add --scope project ratifyr-codescan -- docker run -i --rm --network none -v .://src:ro ghcr.io/ratifyr/codescan mcp
```

Using Claude Code inside VS Code? Reload the window afterwards (Ctrl+Shift+P, then "Developer: Reload
Window") so it picks up the new tool.

Setup for every app: [codescan/MCP.md](codescan/MCP.md). It is listed in the official
[MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=io.github.ratifyr/codescan).

### On the command line or in GitHub

```
docker run --rm --network none -v .://src:ro ghcr.io/ratifyr/codescan scan --format html > codescan-report.html
```

`--format` can also be `json`, `sarif` or `md`. For GitHub, add the step
`uses: ratifyr/images/codescan@main`. Details: [codescan/README.md](codescan/README.md).

### The scanners

| Tool | What it looks for |
|---|---|
| semgrep | Risky code patterns, such as injection, in many languages |
| bandit | Security problems in Python code |
| eslint-security | Security problems in JavaScript and TypeScript code |
| gitleaks | Passwords, keys and tokens left in the code |
| trivy | Libraries with known security holes, secrets, risky Dockerfile settings |
| osv-scanner | Libraries with known security holes (npm, PyPI, NuGet), from Google's OSV database |
| checkov | Risky settings in infrastructure files: Dockerfile, Terraform, Kubernetes, GitHub Actions |
| lizard | Functions that are too complicated |
| jscpd | Copy-pasted code |
| interrogate | Python code without documentation |
| scc | Lines of code per language (sizes the score) |
| syft | A list of every package the project uses |

## ratifyr appscan

Checks your web app while it runs: pages and API routes that open without sign-in, security problems,
accessibility and speed, and pages that break on a phone. It checks only your own computer unless you allow
another address.

### In your AI assistant

Start your app, then ask your assistant. It gets six tools: **scan** runs every check, **lighthouse**,
**zap**, **probe_routes** and **ui_probe** run one each, and **report** gives the last result.

| Step | Ask your assistant |
|---|---|
| scan | "My app is running on port 3000. Scan it with ratifyr appscan and fix the problems." |
| scan | "Use ratifyr appscan to check which routes open without sign-in." |
| scan | "Run Lighthouse from ratifyr appscan on the /pricing page and fix the accessibility problems." |
| fix | "Fix the blocking findings from the scan, worst first, then scan again." |
| report | "Give me the ratifyr appscan report." |

With Docker Desktop running (Windows, macOS), in your project folder:

```
docker pull ghcr.io/ratifyr/appscan
claude mcp add --scope project ratifyr-appscan -- docker run -i --rm ghcr.io/ratifyr/appscan mcp
```

Your app is then at `http://host.docker.internal:<port>` for appscan. On Linux, add `--network host` after
`--rm`, and the app is at `localhost`. Setup for every app: [appscan/MCP.md](appscan/MCP.md).

### On the command line or in CI

```
docker run --rm --network host ghcr.io/ratifyr/appscan scan --target http://localhost:3000 --format html > appscan-report.html
```

(Docker Desktop: leave out `--network host` and use `http://host.docker.internal:3000`.) `--format` can also
be `json`, `sarif` or `md`. In GitHub, `uses: ratifyr/images/appscan@main` can start your app from an
`appscan.json` file, scan it and stop it. Details: [appscan/README.md](appscan/README.md) and
[appscan/CI.md](appscan/CI.md).

| Tool | What it looks for |
|---|---|
| OWASP ZAP | Security problems: missing security headers, injection, cross-site scripting |
| Lighthouse | Accessibility and speed |
| Playwright and Chromium | Pages wider than a phone screen, clipped text, buttons too close together |
| route probes (curl) | Routes that open without sign-in, and routes that fail |

## ratifyr imagescan

Checks a Docker image before you release it, against a policy file you write: size, security holes,
best practices and Dockerfile mistakes. It answers pass or fail, with a report.

| Tool | What it checks |
|---|---|
| size check | The image is within its size budget |
| trivy | Known security holes, secrets and risky settings inside the image |
| dockle | Container best practices, such as not running as root |
| hadolint | Mistakes in the Dockerfile |
| syft | Writes the list of every package in the image |

Usage and the policy file: [docs/MAINTAINING.md](docs/MAINTAINING.md#imagescan-a-release-images-checks-under-one-policy-file).

## Safe to use

- **Fresh data:** the scanners carry their security databases inside the image, rebuilt every day.
- **Checked before release:** every image passes its own security scan; no known fixable high or critical
  problem ships.
- **Signed:** verify any image with cosign or `gh attestation verify` (commands in
  [docs/MAINTAINING.md](docs/MAINTAINING.md#publishing)).
- **No tracking:** every tool's telemetry and update checks are off.

## More

- How the images are built, tested and published: [docs/MAINTAINING.md](docs/MAINTAINING.md)
- Security reports: [SECURITY.md](SECURITY.md). Contributing: [CONTRIBUTING.md](CONTRIBUTING.md)
- The code is MIT-licensed. The ratifyr and Bancroftway names and logos are not:
  [TRADEMARKS.md](TRADEMARKS.md)
