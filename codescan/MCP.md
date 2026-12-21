# ratifyr codescan

codescan checks your code for security holes, leaked passwords, risky libraries and messy code. Your AI
assistant reads the results and fixes them.

## Before you start

1. Install [Docker Desktop](https://www.docker.com/products/docker-desktop/) and keep it running. It is free
   for personal use and small companies. Companies with 250 or more employees, or more than $10 million a
   year in revenue, need a paid Docker plan, or any free tool that gives you the `docker` command.
2. Download codescan once. It is about 0.8 GB, and downloading it first stops your app from giving
   up while it waits:

   ```
   docker pull ghcr.io/ratifyr/codescan
   ```

## Add it to your app

Each setup below shares your project folder with codescan as `/src`. The `ro` at the end means codescan
can read your files but can never change them.

**Claude Code**: in your project folder, run

```
claude mcp add --scope project codescan -- docker run -i --rm --network none -v .://src:ro ghcr.io/ratifyr/codescan mcp
```

(Two slashes in `//src`: on Windows, Git Bash would otherwise change the path, and the folder would not be
read-only.)

**VS Code (GitHub Copilot)**: save this as `.vscode/mcp.json` in your project

```json
{
  "servers": {
    "codescan": {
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

If your app gives up after a minute, set its tool time limit to 15 minutes.

## What you can ask

- "Scan my code and fix the problems." codescan checks the project (a few minutes) and your assistant
  fixes what it finds, worst first.
- "Make a codescan report." Your assistant saves `codescan-report.html`, a page you can open in any
  browser or share.

## Keep it up to date

codescan gets new security data every day. Run `docker pull ghcr.io/ratifyr/codescan` now and then;
codescan tells you when its data is more than a week old.

## Privacy

codescan runs on your computer with no internet (`--network none`) and never changes your files. Your
assistant sees the results, the same way it sees your code.

The code is MIT-licensed; the ratifyr and Bancroftway names and logos are not ([TRADEMARKS.md](../TRADEMARKS.md)).
