# ratifyr codescan

ratifyr codescan checks your code for security holes, leaked passwords, risky libraries and messy code.
Your AI assistant reads the results and fixes them. It is free for any project; you do not need ratifyr.

## Before you start

1. Install [Docker Desktop](https://www.docker.com/products/docker-desktop/) and keep it running. It is free
   for personal use and small companies. Companies with 250 or more employees, or more than $10 million a
   year in revenue, need a paid Docker plan, or any free tool that gives you the `docker` command.
2. Download ratifyr codescan once. It is about 0.8 GB, and downloading it first stops your app from giving
   up while it waits:

   ```
   docker pull ghcr.io/ratifyr/codescan
   ```

## Add it to your app

Each setup below shares your project folder with ratifyr codescan as `/src`. The `ro` at the end means it
can read your files but can never change them.

**Claude Code**: in your project folder, run

```
claude mcp add --scope project ratifyr-codescan -- docker run -i --rm --network none -v .://src:ro ghcr.io/ratifyr/codescan mcp
```

(Two slashes in `//src`: on Windows, Git Bash would otherwise change the path, and the folder would not be
read-only.) Claude Code reads its tool list when it starts. If you use Claude Code inside VS Code, reload the
window afterwards (Ctrl+Shift+P, then "Developer: Reload Window"); in a terminal, start a new `claude`
session. `/mcp` should then show `ratifyr-codescan` as connected.

**VS Code (GitHub Copilot)**: save this as `.vscode/mcp.json` in your project

```json
{
  "servers": {
    "ratifyr-codescan": {
      "type": "stdio",
      "command": "docker",
      "args": ["run", "-i", "--rm", "--network", "none", "-v", "${workspaceFolder}:/src:ro",
               "ghcr.io/ratifyr/codescan", "mcp"]
    }
  }
}
```

**Cursor (now Grok Build)**: save the same thing as `.cursor/mcp.json`, with `"mcpServers"` in place of
`"servers"`.

**Other apps**: add a server with the command `docker` and these arguments, putting your project
folder's full path in place of `<your project folder>`:

```
run -i --rm --network none -v <your project folder>:/src:ro ghcr.io/ratifyr/codescan mcp
```

If your app gives up after a minute when making a report, set its tool time limit to 15 minutes.

## What you can ask

**scan** checks the project (or one folder of it) and your assistant fixes what it finds, worst first:

- "Scan my code with ratifyr codescan and fix the problems."
- "Use ratifyr codescan to scan only web/src." (Name the folder from the top of your project.)
- "Check this project for leaked passwords or keys."
- "Which libraries in this project have known security holes?"
- "Scan again to check the fixes worked."

**Fixing**: after a scan, your assistant knows where each problem is and how to fix it:

- "Fix the critical and high security problems from the scan, worst first."
- "Move the leaked key into an environment variable and tell me what to rotate."
- "Upgrade the libraries that have a fix, then scan again."
- "Simplify the three most complex functions, one at a time, without changing what they do."
- "If a finding looks wrong, tell me why instead of fixing it."

**report** makes `codescan-report.html`, a page you can open in any browser or share:

- "Make a ratifyr codescan report."
- "Make a ratifyr codescan report for web/src only."
- "Make a ratifyr codescan report and tell me the three things to fix first."

A scan answers within about a minute. On a large project that first answer holds what the quick scanners
found, and your assistant starts fixing while the rest finish; it asks again for the rest. A report can take
up to 10 minutes, because it waits for every scanner. Asking for the report right after a scan
reuses that scan.

## Keep it up to date

ratifyr codescan gets new security data every day. Run `docker pull ghcr.io/ratifyr/codescan` now and then
(no need to set it up again: the next session uses the new copy). The scan tells you when its data is more
than a week old.

## Privacy

ratifyr codescan runs on your computer with no internet (`--network none`) and never changes your files. Your
assistant sees the results, the same way it sees your code.

The code is MIT-licensed; the ratifyr and Bancroftway names and logos are not ([TRADEMARKS.md](../TRADEMARKS.md)).
