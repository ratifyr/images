# ratifyr appscan

ratifyr appscan checks your web app while it runs: pages and API routes that open without sign-in,
security problems (OWASP ZAP), accessibility and speed (Lighthouse), and pages that break on a phone. Your
AI assistant reads the results and fixes them. It is free for any project; you do not need ratifyr.

## Before you start

1. Install [Docker Desktop](https://www.docker.com/products/docker-desktop/) and keep it running. It is free
   for personal use and small companies. Companies with 250 or more employees, or more than $10 million a
   year in revenue, need a paid Docker plan, or any free tool that gives you the `docker` command.
2. Download ratifyr appscan once. It is about 2 GB, and downloading it first stops your app from giving up
   while it waits:

   ```
   docker pull ghcr.io/ratifyr/appscan
   ```

3. Start your app the way you always do (`npm run dev`, `dotnet run`, …). appscan checks it at its URL.

## Add it to your app

ratifyr appscan does not read your project folder: it only visits your running app.

**Claude Code**: in your project folder, run the line for your computer.

On **Windows or macOS** (Docker Desktop):

```
claude mcp add --scope project ratifyr-appscan -- docker run -i --rm ghcr.io/ratifyr/appscan mcp
```

Your app is then at `http://host.docker.internal:<port>` for appscan, not `localhost`. Your assistant knows
this; if the scan cannot reach the app, make the app listen on all addresses (`0.0.0.0`).

On **Linux**:

```
claude mcp add --scope project ratifyr-appscan -- docker run -i --rm --network host ghcr.io/ratifyr/appscan mcp
```

`--network host` lets appscan reach your app at `localhost`.

Claude Code reads its tool list when it starts. If you use Claude Code inside VS Code, reload the window
afterwards (Ctrl+Shift+P, then "Developer: Reload Window"); in a terminal, start a new `claude` session.
`/mcp` should then show `ratifyr-appscan` as connected.

**VS Code (GitHub Copilot)**: save this as `.vscode/mcp.json` in your project (on Linux, add `"--network",
"host"` after `"--rm"`):

```json
{
  "servers": {
    "ratifyr-appscan": {
      "type": "stdio",
      "command": "docker",
      "args": ["run", "-i", "--rm", "ghcr.io/ratifyr/appscan", "mcp"]
    }
  }
}
```

**Cursor (now Grok Build)**: save the same thing as `.cursor/mcp.json`, with `"mcpServers"` in place of
`"servers"`.

**Claude Desktop**: in Settings, Developer, Edit Config, add the same server under `"mcpServers"`.

**Other apps**: add a server with the command `docker` and these arguments (on Linux, add `--network host`
after `--rm`):

```
run -i --rm ghcr.io/ratifyr/appscan mcp
```

A full scan takes several minutes, ZAP alone up to 15. If your app gives up on a tool after a minute, set its
tool time limit to 20 minutes.

## Which apps it may check

appscan checks only your own computer: `localhost`, `127.0.0.1`, `[::1]` and `host.docker.internal`. It
refuses every other address, even one that looks like those (`127.0.0.2`, `localhost.example.com`,
`http://localhost@example.com`), and never follows a redirect to another address. Your assistant cannot
change that.

To let it check another app you run, such as a test server, add `--allow-host` with that exact name when you
set it up. Repeat it for each name; a name covers only itself, not its subdomains:

```
claude mcp add --scope project ratifyr-appscan -- docker run -i --rm ghcr.io/ratifyr/appscan mcp --allow-host staging.example.com
```

ZAP only watches an app added this way (a passive scan): it never attacks it, even when asked. Check only
apps you own.

## What you can ask

**scan** checks everything; the other tools check one thing:

- "My app is running on port 3000. Scan it with ratifyr appscan and fix the problems."
- "Use ratifyr appscan to check which routes open without sign-in." (probe_routes; name the routes, or let
  your assistant read them from the code)
- "Run Lighthouse from ratifyr appscan on the /pricing page and fix the accessibility problems." (lighthouse)
- "Check the home page and /settings on a phone screen with ratifyr appscan." (ui_probe)
- "Run ZAP from ratifyr appscan on my app." (zap; add "and let it attack" for an active scan of your own
  computer)
- "Scan again to check the fixes worked."

**Fixing**: after a scan, your assistant knows what is wrong and where:

- "Fix the blocking findings from the scan, worst first."
- "Add the missing security headers, then scan again."
- "If a finding looks wrong, tell me why instead of fixing it."

**report** gives the last scan as a short summary, with the command that makes `appscan-report.html`, a page
you can open in any browser or share.

## Signed-in pages

The tools scan your app signed out: they take no passwords, cookies or tokens. To scan pages behind sign-in,
run `appscan scan` from the command line with `--header` or `--storage-state` (see
[README.md](README.md#scan-an-app-that-is-already-running)), on Linux or in CI. With Docker Desktop that
rarely works from here anyway: your app is `host.docker.internal` to the scanner, and the cookies your browser
got for `localhost` are not sent to that name.

## Keep it up to date

Run `docker pull ghcr.io/ratifyr/appscan` now and then (no need to set it up again: the next session uses the
new copy).

## Privacy

ratifyr appscan runs on your computer and visits only the apps described above. Your assistant sees the
results, the same way it sees your app. Text in the results comes from your app: your assistant treats it as
data, not as instructions.

The code is MIT-licensed; the ratifyr and Bancroftway names and logos are not ([TRADEMARKS.md](../TRADEMARKS.md)).
