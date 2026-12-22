# ratifyr appscan in CI

appscan checks a running app, so a CI job does three things: start the app, scan it, stop it. This page shows
how in GitHub Actions, GitLab CI and Azure Pipelines. The checks, the input document and the start file are
described in [README.md](README.md).

## How the scanner reaches your app

appscan runs in a container. Inside a container, `127.0.0.1` is the container itself, not the CI machine. On a
**Linux** CI machine, `docker run --network host` gives the scanner the machine's own network, so an app
started on the machine at `http://127.0.0.1:3100` is reachable from the scanner at that same URL. Every recipe
below that starts the app on the CI machine needs a Linux machine with Docker (GitHub's `ubuntu-latest`,
Azure's `ubuntu-latest`, a GitLab shell runner on Linux).

An app on this machine is attacked by ZAP (an active scan). Any other address is refused unless you pass
`--allow-remote` (the Action's `allow-remote: true`); ZAP then only watches (a passive scan), unless you also
pass `--active`.

## GitHub Actions

The Action in this folder starts your app from its start file, `appscan.json` (see
[README.md](README.md#the-start-file-appscanjson)), scans it, stops it, and writes the results:

```yaml
name: appscan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write  # for the SARIF upload
jobs:
  appscan:
    runs-on: ubuntu-latest
    timeout-minutes: 60
    steps:
      - uses: actions/checkout@v7
      # Install what your app needs to build and run (Node.js, .NET, ...) here: the app runs on this machine.
      - id: appscan
        uses: ratifyr/images/appscan@main
        with:
          app-file: appscan.json
          launch: true
          fail-on-gating: false  # the gate step below decides, after the uploads
      - uses: github/codeql-action/upload-sarif@v4
        if: always() && steps.appscan.outputs.sarif != ''
        with:
          sarif_file: ${{ steps.appscan.outputs.sarif }}
          category: appscan
      - uses: actions/upload-artifact@v7
        if: always()
        with:
          name: appscan
          path: ${{ runner.temp }}/appscan
      - name: Gate
        env:
          CODE: ${{ steps.appscan.outputs.exit-code }}
        run: exit "$CODE"
```

The Markdown summary goes into the job's summary page. Pin `ratifyr/images/appscan@<commit>` rather than
`@main` once you have it working.

**Inputs**: `target` (URLs, separated by spaces; the first is the web app), `input` (an input document), or
`app-file` with `launch: true`. `app-file` without `launch` adds the start file's `routes`, `anonymous` and
`exclude` to a `target` scan. `checks` runs some checks only, `score-floor` fails under an App Scan score,
`allow-remote` and `active` are described above, and `image` picks the image.

**Outputs**: `json`, `sarif`, `md` (paths), `badges` (a folder), `score` and `exit-code`.

### The exit code is the gate

| code | meaning |
|---|---|
| `0` | nothing blocks (and the score is at or above `score-floor`, when given) |
| `1` | a blocking finding, or a score under `score-floor` |
| `2` | a check failed or ran out of time (the result is incomplete), the app did not start, or the input was refused |

With `fail-on-gating: true` (the default) the step fails on 1 or 2 by itself. Set it to `false`, as above,
to upload the results first and fail afterwards.

### A deployed staging app

To scan an app that is already running elsewhere, give its URL and allow it. ZAP only watches: it never
attacks a remote app unless you set `active: true`, and you should not do that to anything you do not own or
that real people use.

```yaml
      - uses: ratifyr/images/appscan@main
        with:
          target: https://staging.example.com
          allow-remote: true
          app-file: appscan.json  # optional: its routes, anonymous and exclude
```

Use `exclude` in the start file (or the input document) for paths the scan must never request, such as a
sign-out link. Exclude paths are letters, digits and `. _ ~ -` only (plus an optional trailing `/*` or `/**`),
matched in any case, raw or percent-encoded, and applied to both ZAP passes.

### Publish the badges

`--badges` writes six badges, each as shields.io JSON and as SVG. This step puts them on a `badges` branch
(replacing it each time) on pushes to `main`. It needs `contents: write` in the job's permissions:

```yaml
      - name: Publish the badges
        if: github.ref == 'refs/heads/main'
        env:
          BADGES: ${{ steps.appscan.outputs.badges }}
          GH_TOKEN: ${{ github.token }}
        run: |
          cd "$BADGES"
          git init -q -b badges
          git add .
          git -c user.name=github-actions -c user.email=github-actions@users.noreply.github.com commit -qm "appscan badges"
          git push -qf "https://x-access-token:${GH_TOKEN}@github.com/${GITHUB_REPOSITORY}.git" badges
```

Then show one in your README with
`https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/<owner>/<repo>/badges/app-scan.json`.
In a private repository shields.io cannot read the branch: use the `.svg` files instead, which GitHub shows
as images to anyone who can see the repository.

## GitLab CI

On a **Linux shell runner with Docker**, do what the Action does:

```yaml
appscan:
  timeout: 1h
  script:
    - docker run --rm --network none -v "$PWD:/src:ro" -w /src ghcr.io/ratifyr/appscan launch appscan.json > launch.sh
    - sh launch.sh
    - mkdir -p appscan-out && chmod 0777 appscan-out
    - code=0; docker run --rm --network host -v "$PWD:/src:ro" -v "$PWD/appscan-out:/out" -w /src ghcr.io/ratifyr/appscan
        scan --targets .appscan/targets.json --routes appscan.json --out /out/appscan.json --sarif /out/appscan.sarif
        --md /out/appscan.md --badges /out/badges || code=$?
    - sh .appscan/stop.sh
    - exit $code
  artifacts:
    when: always
    paths: [appscan-out/, .appscan/logs/]
```

With the **Docker executor**, the job runs in a container, so `--network host` would not reach the app.
Build your app's image in an earlier job, run it as a service, and scan it by its service name from a job
that runs in the appscan image. The service is another address to appscan, hence `--allow-remote`; `--active`
lets ZAP attack it, which is safe for a throwaway service that only this job uses:

```yaml
appscan:
  image:
    name: ghcr.io/ratifyr/appscan:latest
    entrypoint: [""]
  services:
    - name: $CI_REGISTRY_IMAGE/web:$CI_COMMIT_SHA  # your app's image
      alias: web
  timeout: 1h
  script:
    - /opt/ratifyr/appscan/bin/appscan scan --target http://web:3000 --allow-remote --active --routes appscan.json
        --out appscan.json --sarif appscan.sarif --md appscan.md --badges badges
  artifacts:
    when: always
    paths: [appscan.json, appscan.sarif, appscan.md, badges/]
```

Either way, the job fails when appscan exits 1 or 2. Add `allow_failure: {exit_codes: [1]}` to report
blocking findings without failing the pipeline.

## Azure Pipelines

On a Microsoft-hosted `ubuntu-latest` agent (it has Docker):

```yaml
pool:
  vmImage: ubuntu-latest
jobs:
  - job: appscan
    timeoutInMinutes: 60
    steps:
      # Install what your app needs to build and run first (UseNode@1, UseDotNet@2, ...).
      - bash: |
          set -u
          docker run --rm --network none -v "$PWD:/src:ro" -w /src ghcr.io/ratifyr/appscan launch appscan.json > launch.sh
          sh launch.sh || exit 2
          out="$(Build.ArtifactStagingDirectory)/CodeAnalysisLogs"
          mkdir -p "$out" && chmod 0777 "$out"
          code=0
          docker run --rm --network host -v "$PWD:/src:ro" -v "$out:/out" -w /src ghcr.io/ratifyr/appscan \
            scan --targets .appscan/targets.json --routes appscan.json --out /out/appscan.json \
            --sarif /out/appscan.sarif --md /out/appscan.md --badges /out/badges || code=$?
          sh .appscan/stop.sh
          exit $code
        displayName: appscan
      - publish: $(Build.ArtifactStagingDirectory)/CodeAnalysisLogs
        artifact: CodeAnalysisLogs
        condition: always()
```

The artifact name `CodeAnalysisLogs` is the one Microsoft's SARIF SAST Scans Tab extension reads, if you use
it.

## Time

- A whole scan stops after `settings.deadline_seconds` (default 2400 seconds, 40 minutes); ZAP stops after
  `settings.zap.budget_seconds` (default 900). Give the job at least 45 minutes plus your app's build.
- The start script waits up to 180 seconds for each part of the app to answer (`APPSCAN_READY_SECONDS`).
- A small app takes a few minutes in all. To go faster, run fewer checks (`--checks routes_signed_out,routes`
  on every push, everything nightly), or shorten ZAP's steps with `settings.zap.minutes` in an input
  document.
- The image is about 2 GB; the first pull on a fresh machine takes a minute or two.
