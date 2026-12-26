"""The route probes: the batch HTTP prober, the signed-out probe and the production route check (moved from
ratifyr's gates/prod_routes.py, gates/auth_gate.py and e2e_nodes' production route check).

`probe_batch` sends many HTTP probes, one curl per probe, each an argument list (no shell): `-q` stays curl's
first argument (it alone stops curl reading a .curlrc), and curl prints one `status final_url content_type` line. A
credential, when given, is a header FILE in a 0700 temp directory (`-H @file`), so its value is in no
process's argv. The whole batch shares ONE budget (AIDW_ROUTE_PROBE_BATCH_SECONDS): an app that hangs every
route costs that budget, the answers before it ran out survive, and a probe it cut off reads 0.

Every process runs through a `Runner` (appscan.runner.local in a scan, a stand-in in the self-checks), so
this module never starts a process itself.

Signed-out probe (`check_auth`), classification is allowlist-of-proof, not blocklist:
  * protected route/API: PASS only on 401/403, or a redirect chain that leaves the app for an external
    identity provider. 2xx served locally = VIOLATION. 404/405 = INCONCLUSIVE, reported but non-blocking.
  * any route: a 5xx, no answer, or a redirect chain that ended locally (a loop) = ERROR.
  * allowlisted anonymous route: PASS on locally-served 2xx; a redirect to the IdP is a VIOLATION.
  * the auth plumbing (routes.AUTH_PLUMBING_ROUTES) is never probed.
  * SPA dev servers serve 200 + index.html for EVERY path: detected via a catch-all probe that answers an HTML
    200, after which an HTML 200 on the UI origin is NOT-APPLICABLE and only API routes carry the verdict. Any
    other 2xx there (an API handler's JSON behind the SPA fallback) is still a VIOLATION.
A pass needs evidence: at least one route proven protected, and every probe sent. Probes over the cap
(AUTH_GATE_MAX_PROBES) leave an otherwise clean check incomplete (`probe_error`, not measured), never passed.

Production route check (`check_prod_routes`, `verdicts`): generic rules, no framework knowledge:
  * error -- a 5xx, no answer (0), or a redirect chain that ended on a local 3xx (a loop) on ANY tier. Blocks.
  * missing -- a 404 on EVERY booted tier for a literal, GET-able access-rule route, judged only when every
    tier booted for production. Blocks.
  * absent -- any other route that 404s on every checked tier. Shown, never blocks.
  * not_found -- a 404 on one tier when another served the route.
  * ok -- everything else (2xx, a chain that left for the IdP, 401/403, 405 -- the route exists).

`python -m appscan.probe`.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import time
from collections.abc import Mapping, Sequence
from typing import Any, NamedTuple, Protocol
from urllib.parse import quote, urlsplit, urlunsplit

from ratifyr_report import redaction

from . import settings
from .routes import canonical_route, concrete_paths, is_plumbing, matches_patterns, probe_url, split_method, unprobeable
from .zap_plan import CREDENTIAL_HEADERS, is_local_host


class Ran(NamedTuple):
    """What a process left: its exit code and its output."""

    returncode: int
    stdout: str
    stderr: str


# A process its runner killed at its timeout exits with this code, as under coreutils' `timeout`.
TIMED_OUT = 124


class Runner(Protocol):
    """Runs one program -- an argument list, never a shell -- with optional stdin bytes and extra environment
    variables, kills it at `timeout` seconds (exit TIMED_OUT), and returns what it left. Raises OSError when
    the program cannot start."""

    def __call__(self, argv: Sequence[str], *, stdin: bytes | None = None, timeout: float | None = None,
                 env: Mapping[str, str] | None = None) -> Ran:
        """Run `argv`."""
        ...


# Code floors that the AUTH_GATE_MAX_PROBES and AUTH_GATE_CURL_TIMEOUT_SECONDS settings can only raise. Without
# them a cap of 1 let one 401 "verify" an app whose other routes answer signed out, and a 1-second curl turned a
# slow open route (a dev server compiling on first hit) into an "inconclusive" that never fails.
AUTH_GATE_MIN_PROBES = 40
AUTH_GATE_MIN_CURL_TIMEOUT_SECONDS = 15

# No real app serves this; a 200 for it means the server answers 200 for EVERYTHING (an SPA shell).
_CATCHALL_PROBE_PATH = "/__aidw_auth_probe__/no-such-route"

# Production route verdicts that block.
BLOCKING = ("error", "missing")
# The one seed source whose route must exist: a literal, GET-able access rule.
MUST_EXIST = frozenset({"rule"})
# Seed sources, strongest first: a route keeps its first.
SEED_SOURCES = ("launch", "api", "rule", "rule_write", "param", "spec")


def _encoded(url: str) -> str:
    """The URL with spaces and control characters percent-encoded (existing escapes kept), so one probe is
    always exactly one curl argument."""
    return quote(url, safe=":/?#[]@!$&'()*+,;=%~")


def _curl(method: str, url: str, *, timeout: int, header_file: str | None, ca_bundle: str | None) -> list[str]:
    """One probe's curl: `-q` first, redirects followed (at most 5), the CA and the credential header file when
    given, `-X` for any method but GET, and only `status final_url content_type` printed (the URL is encoded, so
    it holds no space; the content type may)."""
    return ["curl", "-q", "-s", "-L", "--max-redirs", "5", *(["--cacert", ca_bundle] if ca_bundle else []),
            *(["-H", f"@{header_file}"] if header_file else []), "--max-time", str(timeout),
            *([] if method == "GET" else ["-X", method]), "-o", "/dev/null",
            "-w", "%{http_code} %{url_effective} %{content_type}", "--url", url]


# One probe's answer: (status, final_url, content_type); content_type is "" when the response named none.
Answer = tuple[int, str, str]


def _answer(stdout: str, url: str) -> Answer:
    """(status, final_url, content_type) from curl's one line; 0 with the probe's own URL when it printed none."""
    parts = (stdout or "").strip().split(None, 2)
    try:
        status = int(parts[0]) if parts else 0
    except ValueError:
        status = 0
    return status, parts[1].strip() if len(parts) > 1 else url, parts[2].strip() if len(parts) > 2 else ""


def _is_html(content_type: str) -> bool:
    """Whether a response's Content-Type is an HTML page (parameters such as charset ignored)."""
    return content_type.split(";", 1)[0].strip().lower() == "text/html"


def _run(run: Runner, probes: list[tuple[str, str]], *, timeout: int, header_file: str | None,
         ca_bundle: str | None) -> list[Answer]:
    """(status, final_url, content_type) per probe, in order, one curl each, all within ONE budget
    (AIDW_ROUTE_PROBE_BATCH_SECONDS): a curl still running when it ends is killed, and a probe it never
    reached reads 0 with its own URL. Raises RuntimeError when curl cannot start: the batch never ran."""
    end = time.monotonic() + settings.AIDW_ROUTE_PROBE_BATCH_SECONDS
    out: list[Answer] = []
    for method, url in probes:
        left = end - time.monotonic()
        if left <= 0:
            out.append((0, url, ""))
            continue
        try:
            ran = run(_curl(method, url, timeout=timeout, header_file=header_file, ca_bundle=ca_bundle), timeout=left)
        except OSError as exc:
            raise RuntimeError(f"the route probe batch did not run: {exc}") from exc
        out.append(_answer(ran.stdout, url))
    return out


def probe_batch(run: Runner, probes: list[tuple[str, str]], *, timeout: int, header_file: str | None = None,
                ca_bundle: str | None = None, retry: bool = False) -> list[Answer]:
    """(status, final_url, content_type) for each (method, url) probe, in order, following redirects; 0 = no
    answer. One
    budget; with `retry`, ONE re-probe of the unanswered ones under a second budget (a development server
    compiling a page on its first hit answers the second time -- a production server compiles nothing, so its
    check never retries). Raises RuntimeError when curl cannot start -- a platform fault, never an app's
    unanswered routes; callers record it as a check that could not run."""
    if not probes:
        return []
    probes = [(method.upper(), _encoded(url)) for method, url in probes]
    out = _run(run, probes, timeout=timeout, header_file=header_file, ca_bundle=ca_bundle)
    again = [i for i, (status, _, _) in enumerate(out) if status == 0] if retry else []
    if again:
        retried = _run(run, [probes[i] for i in again], timeout=timeout, header_file=header_file, ca_bundle=ca_bundle)
        for i, answer in zip(again, retried):
            out[i] = answer
    return out


# ---- the signed-out probe ----

def _left_app(final_url: str, idp_port: int | None) -> bool:
    """True when a redirect chain ended somewhere OTHER than the app: an external host (the real IdP), or a
    LOCAL host on the fake IdP's port (keyed on the port: a host-only check would read the local IdP's login
    page as 'the app answered 200')."""
    if not final_url:
        return False
    parts = urlsplit(final_url)
    final_host = (parts.hostname or "").lower()
    if final_host and not is_local_host(final_host):
        return True
    return idp_port is not None and parts.port == idp_port


# The app's own pages that send a visitor on to sign in, for the auth libraries the stacks use (Auth.js,
# Microsoft.Identity.Web's UI, Blazor's RemoteAuthenticatorView). Narrower than the plumbing on purpose: a chain
# that ends on sign-out, a session or a config endpoint was not sent to sign in.
_SIGN_IN_PAGES = ("/signin", "/signin/error", "/api/auth/signin", "/api/auth/signin/*", "/api/auth/error",
                  "/MicrosoftIdentity/Account/SignIn", "/MicrosoftIdentity/Account/SignIn/*",
                  "/authentication/login", "/authentication/login-failed")


def _sent_to_sign_in(final_url: str, idp_port: int | None) -> bool:
    """True when a redirect chain left for the IdP (_left_app) or ended on one of the app's own sign-in pages,
    whatever that page answered: what sign-in does next needs the IdP, which a scan without one (CI) cannot
    reach."""
    if _left_app(final_url, idp_port):
        return True
    return final_url != "" and matches_patterns(urlsplit(final_url).path, _SIGN_IN_PAGES)


def classify_response(status: int, final_url: str, *, allowlisted: bool, spa_shell: bool = False,
                      idp_port: int | None = None) -> str:
    """Pure verdict for one probed route: 'protected' | 'anonymous_ok' | 'violation' | 'error' | 'inconclusive'
    | 'not_applicable'. `final_url` is curl's %{url_effective} after -L.

    'error': a 5xx, no answer (0), or a redirect chain that ended locally on a 3xx (-L follows redirects, so a
    3xx here means --max-redirs ran out: a loop). A signed-out request must be rejected by auth before the
    route's handler runs, and a public route never crashes -- so this is a defect on any route.

    A chain that ends on the app's own sign-in page (`/signin`, `/signin/error`, ...) was sent to sign in, as one
    that left for the IdP was (_sent_to_sign_in)."""
    sent_to_sign_in = _sent_to_sign_in(final_url, idp_port)
    errored = status == 0 or status >= 500 or (300 <= status < 400 and not sent_to_sign_in)

    if allowlisted:
        if sent_to_sign_in:
            return "violation"  # the route must be reachable WITHOUT sign-in
        if errored:
            return "error"
        return "anonymous_ok" if 200 <= status < 300 else "inconclusive"

    if sent_to_sign_in:
        return "protected"  # redirect chain left for the IdP or ended on sign-in -- what enforcement looks like
    if status in (401, 403):
        return "protected"
    if errored:
        return "error"
    if 200 <= status < 300:
        return "not_applicable" if spa_shell else "violation"
    # 404/405: routing or method answered before auth could -- reported, never a pass.
    return "inconclusive"


def _auth_probes(base: str, routes: list[str], api_routes: list[str], service_urls: list[str],
                 anonymous_routes: list[str]) -> list[tuple[str, str, str, bool, str]]:
    """Every probe check_auth sends, API routes first, before the probe cap applies: (label, url, method,
    allowlisted, origin). Pure."""
    page_routes = [r for r in routes if isinstance(r, str) and r.startswith("/") and not is_plumbing(r)]
    api_paths = [
        r for r in api_routes
        if isinstance(r, str) and split_method(r)[1].startswith("/") and not is_plumbing(split_method(r)[1])
    ]
    # API probes go to the UI base AND every service: a Next.js route handler lives on the UI port, a
    # Blazor-style absolute API base lives on its service. Deduped.
    api_bases = list(dict.fromkeys([base, *service_urls]))
    probes: list[tuple[str, str, str, bool, str]] = []
    # API probes FIRST: on an SPA shell every page verdict is not_applicable, so the APIs carry the whole verdict
    # -- they must never be the ones truncated by the probe cap.
    for raw in api_paths:
        method, path = split_method(raw)
        for api_base in api_bases:
            probes.append((raw, f"{api_base}{path}", method, matches_patterns(path, anonymous_routes), "api"))
    for route in page_routes:
        probes.append((route, f"{base}{route}", "GET", matches_patterns(route, anonymous_routes), "ui"))
    return probes


def route_failure(status: int, final_url: str) -> str:
    """How a route that errored failed, as the feedback and the findings name it: no answer, a redirect loop
    (named as the sign-in page's own loop when it cycles there: the app's sign-in fails and its error page
    signs in again, which no request of this route can show differently), or its 5xx. Pure."""
    if status == 0:
        return "answered nothing"
    if 300 <= status < 400:
        path = urlsplit(final_url).path if final_url else ""
        if path and matches_patterns(path, _SIGN_IN_PAGES):
            return (f"ended in a redirect loop on the sign-in page {path} (a failed sign-in must land on a page "
                    "that shows the error, never on one that signs in again)")
        return "ended in a redirect loop"
    return f"answered {status}"


def _violation_line(v: dict[str, Any]) -> str:
    """One violation, as the feedback names it. Pure."""
    if v["verdict"] == "error":
        answer = route_failure(v["status"], v.get("final_url") or "")
        return (f"{v['route']} {answer} signed out (it must be rejected by auth before its handler runs, "
                "and a public route must never error)")
    if v["allowlisted"]:
        return f"{v['route']} is on the anonymous allowlist but redirected to sign-in ({v['final_url']})"
    return f"{v['route']} answered {v['status']} unauthenticated (must demand sign-in)"


def _probe_verdicts(probes: list[tuple[str, str, str, bool, str]], answers: list[Answer], base: str,
                    spa_shell: bool, idp_port: int | None) -> list[dict[str, Any]]:
    """One verdict row per probe, in probe order. The SPA-shell excuse covers an HTML answer on the UI origin
    only: a service is never an SPA shell, and a non-HTML 2xx on the UI origin (an API handler behind the SPA
    fallback) is a real unprotected endpoint."""
    verdicts: list[dict[str, Any]] = []
    for (label, url, method, allowlisted, origin), (status, final_url, content_type) in zip(probes, answers):
        shell = spa_shell and url.startswith(base + "/") and _is_html(content_type)
        verdict = classify_response(status, final_url, allowlisted=allowlisted, spa_shell=shell, idp_port=idp_port)
        verdicts.append({
            "route": label, "url": url, "method": method, "status": status, "final_url": final_url,
            "allowlisted": allowlisted, "verdict": verdict, "origin": origin,
        })
    return verdicts


def _pass_feedback(probed: int, spa_shell: bool, inconclusive: int) -> str:
    """The feedback line of a passing check: the probe count, plus the SPA-shell and inconclusive notes that
    apply."""
    feedback = f"auth enforcement verified on {probed} probe(s)"
    if spa_shell:
        feedback += " (SPA shell detected -- page-route 200s not applicable, APIs carried the verdict)"
    if inconclusive:
        feedback += f"; {inconclusive} inconclusive (404/405/5xx before auth) -- reported, not blocking"
    return feedback


def _auth_feedback(verdicts: list[dict[str, Any]], spa_shell: bool) -> tuple[bool, str]:
    """(passed, feedback) for the signed-out probe's verdicts: violations and errors fail; a pass needs at least
    one route proven protected."""
    violations = [v for v in verdicts if v["verdict"] in ("violation", "error")]
    inconclusive = [v for v in verdicts if v["verdict"] == "inconclusive"]
    if violations:
        lines = "; ".join(_violation_line(v) for v in violations[:8])
        return False, (
            f"authentication enforcement check failed on {len(violations)} route(s): {lines}. "
            "Every non-allowlisted route and API endpoint must answer 401/403 or redirect to "
            "the identity provider for unauthenticated requests, before any handler work; allowlisted "
            "anonymous routes must stay reachable. Enforce centrally (fallback authorization policy / "
            "proxy / route guard), with no test sign-in path and no environment-conditional auth."
        )
    if not any(v["verdict"] == "protected" for v in verdicts):
        return False, (
            f"authentication enforcement could not be verified: no route was proven protected ({len(verdicts)} "
            f"probe(s), {len(inconclusive)} inconclusive). A protected page or API endpoint must answer 401/403 "
            "or redirect to the identity provider when requested signed out -- make sure the app's protected "
            "routes exist and are named in the launch report's routes and api_routes."
        )
    return True, _pass_feedback(len(verdicts), spa_shell, len(inconclusive))


def check_auth(run: Runner, scan_id: str, *, base: str, routes: list[str], api_routes: list[str],
               service_urls: list[str], anonymous_routes: list[str], idp_port: int | None = None,
               ca_bundle: str | None = None) -> dict[str, Any]:
    """The signed-out probe's record (ratifyr's `auth_check`, without run_id and lap): every page route on
    `base` and every API route on `base` and each service, catch-all first, in ONE batch, retried once for
    the unanswered (a development boot). {spa_shell, probed, dropped_over_cap, anonymous_routes, verdicts,
    passed, feedback}. A probe that could not run (a platform fault) is `probe_error: True` with the reason,
    masked: never a crash. So is a clean probe that left routes over the cap unsent (incomplete, not measured);
    a violation or error among the probes sent still fails it."""
    base = base.rstrip("/")
    try:
        probes = _auth_probes(base, routes, api_routes, service_urls, anonymous_routes)
        max_probes = max(settings.AUTH_GATE_MAX_PROBES, AUTH_GATE_MIN_PROBES)  # read live, floored
        dropped = max(0, len(probes) - max_probes)
        probes = probes[:max_probes]
        timeout = max(settings.AUTH_GATE_CURL_TIMEOUT_SECONDS, AUTH_GATE_MIN_CURL_TIMEOUT_SECONDS)
        answers = probe_batch(run, [("GET", f"{base}{_CATCHALL_PROBE_PATH}")] + [(m, u) for _, u, m, _, _ in probes],
                              timeout=timeout, ca_bundle=ca_bundle, retry=True)
    except Exception as exc:  # noqa: BLE001 -- a probe fault is a measurement gap, never a crash
        return {
            "spa_shell": False, "probed": 0, "dropped_over_cap": 0, "anonymous_routes": list(anonymous_routes or []),
            "verdicts": [], "passed": False, "probe_error": True,
            "feedback": "the signed-out probe could not run: " + redaction.mask_known(str(exc), redaction.secrets_for(scan_id)),
        }
    catchall_status, catchall_final, catchall_type = answers[0]
    # A catch-all HTML 200 answered locally = SPA shell. A catch-all sent to sign in (the IdP, or the app's own
    # sign-in page) is server-side auth over everything, and a non-HTML catch-all 200 is no page shell -- NOT an
    # SPA shell.
    spa_shell = (200 <= catchall_status < 300 and not _sent_to_sign_in(catchall_final, idp_port)
                 and _is_html(catchall_type))
    verdicts = _probe_verdicts(probes, answers[1:], base, spa_shell, idp_port)
    passed, feedback = _auth_feedback(verdicts, spa_shell)
    record = {"spa_shell": spa_shell, "probed": len(verdicts), "dropped_over_cap": dropped,
              "anonymous_routes": anonymous_routes, "verdicts": verdicts, "passed": passed, "feedback": feedback}
    if passed and dropped:
        record.update(passed=False, probe_error=True, feedback=(
            f"the signed-out probe is incomplete: {dropped} of {len(verdicts) + dropped} probe(s) fell over the "
            f"{max_probes} cap (AIDW_AUTH_GATE_MAX_PROBES) and were not sent; raise the cap to measure every route"))
    return record


# ---- the production route check ----

def cookie_header_for_app(storage_state_json: str) -> str:
    """The local app-origin cookies from a Playwright storageState file as one `Cookie:` header value
    (`name=value; ...`). Pure; "" when the file names none for the loopback origin."""
    try:
        data = json.loads(storage_state_json)
    except (ValueError, TypeError):
        return ""
    pairs = [
        f"{c['name']}={c.get('value', '')}"
        for c in (data.get("cookies") or [])
        if c.get("name") and str(c.get("domain") or "").lstrip(".") in ("localhost", "127.0.0.1")
    ]
    return "; ".join(pairs)


def seed_rows(*, launch_routes: list[str], api_routes: list[str], spec_routes: list[str],
              rules: list[dict[str, Any]]) -> list[dict[str, str]]:
    """The known routes as [{path, source}], each concrete path once with its strongest source (SEED_SOURCES
    order), the auth plumbing never. `source` is what the route check may assume: launch (the app's own route
    list), api (its API routes, method dropped -- a GET on a POST-only route answers 405, which proves it
    exists), rule (a literal GET-able access rule), rule_write (a rule for a non-GET method: a GET on it may 404
    by design), param (a sample id filled into any parameterized route -- `/notes/{id}` -> `/notes/1`, which may
    not exist), spec (a route mined from a test suite, whose data the tests created). Pure."""
    found: dict[str, str] = {}

    def add(route: Any, source: str) -> None:
        """Adds a route's concrete paths (skipping plumbing), keeping the strongest source per path; a
        parameterised route, or one written with a concrete id, counts as a sample."""
        sample = "{" in canonical_route(route) or any(s.isdigit() for s in str(route).split("?")[0].split("/"))
        for path in concrete_paths(route):
            if is_plumbing(path):
                continue
            mine = "param" if sample else source
            held = found.get(path)
            if held is None or SEED_SOURCES.index(mine) < SEED_SOURCES.index(held):
                found[path] = mine

    for route in launch_routes:
        add(route, "launch")
    for raw in api_routes:
        add(split_method(str(raw))[1], "api")
    for rule in rules:
        if isinstance(rule, dict) and not unprobeable(rule):
            # Only a GET-able rule (no method, '*' or GET) must answer a GET.
            method = str(rule.get("method") or "*").upper()
            add(rule.get("route_as_written") or rule.get("route"), "rule" if method in ("*", "GET") else "rule_write")
    for route in spec_routes:
        add(route, "spec")
    order = {path: i for i, path in enumerate(found)}
    return [{"path": p, "source": s} for p, s in sorted(found.items(), key=lambda kv: (SEED_SOURCES.index(kv[1]), order[kv[0]]))]


def _errored(status: int) -> bool:
    """Whether a probe status counts as an error: no answer (0), a server error (5xx) or a redirect that was not
    followed through (3xx)."""
    return status == 0 or status >= 500 or 300 <= status < 400


def verdicts(rows: list[dict[str, Any]], *, judge_missing: bool = True) -> list[dict[str, Any]]:
    """Each probed row ({origin, tier, path, source, status, final}) with its `verdict` (module docstring). A
    route 404ing on every checked tier is `missing` only for a MUST_EXIST source and only with `judge_missing`
    (every tier booted for production); else `absent`. Pure."""
    status_by_path: dict[str, list[int]] = {}
    for r in rows:
        status_by_path.setdefault(str(r.get("path")), []).append(int(r.get("status") or 0))
    out = []
    for r in rows:
        status = int(r.get("status") or 0)
        if _errored(status):
            verdict = "error"
        elif status == 404:
            everywhere = all(s == 404 for s in status_by_path[str(r.get("path"))])
            if not everywhere:
                verdict = "not_found"
            else:
                verdict = "missing" if judge_missing and r.get("source") in MUST_EXIST else "absent"
        else:
            verdict = "ok"
        out.append({**r, "verdict": verdict})
    return out


def signed_out(row: Mapping[str, Any]) -> bool:
    """Whether a route check row was requested without a credential (a stored row without `signed_in`, from
    before appscan 1.2.2, was requested signed in). Pure."""
    return row.get("signed_in") is False


def feedback(blocking: list[dict[str, Any]], limit: int, logs: list[str]) -> str:
    """The fixer's text for the blocking rows: each route once (a `missing` one across all its tiers) and how it
    failed, the first `limit` named and the rest counted, then `logs` (the failing tiers' log tails). Whether the
    routes were requested signed in or out comes from the rows; when both, each signed-out one is marked. Pure."""
    items: list[str] = []
    missing: set[str] = set()
    outs = sum(signed_out(r) for r in blocking)
    mixed = 0 < outs < len(blocking)
    asked = ("signed out (the scan was given no credential)" if blocking and outs == len(blocking)
             else "signed in as the widest test persona" + (" where the scan had a credential" if mixed else ""))
    for r in blocking:
        if r["verdict"] == "missing":
            if r["path"] not in missing:
                missing.add(r["path"])
                items.append(f"{r['path']} answered 404 on every tier (the plan's access rules say it exists)")
            continue
        how = route_failure(int(r.get("status") or 0), str(r.get("final") or ""))
        mark = " (requested signed out)" if mixed and signed_out(r) else ""
        items.append(f"{r['path']} on the {r['tier']} tier ({r['origin']}){mark} {how}")
    shown = "; ".join(items[:limit]) + (f"; and {len(items) - limit} more" if len(items) > limit else "")
    return (
        f"the app built for production failed on {len(items)} route(s), requested {asked}: {shown}. Every route the app serves must work in the production build: no 5xx, no hang, no "
        "redirect loop, and no 404 for a route the plan's access rules name. The production boot starts with an "
        "empty store, so a request for a record that does not exist must answer 404, never a 5xx. Reproduce it "
        "against the production build and its start command, check production-only configuration (values the "
        "build or the server reads at startup, base paths, output settings), and fix the app -- never "
        "special-case these requests." + "".join(f"\n{log}" for log in logs)
    )


def unchecked_tiers(tiers: list[dict[str, Any]]) -> list[str]:
    """The tiers that booted for development (no production recipe), by path: the route check does not check
    them. Pure."""
    return [str(t.get("path") or ".") for t in tiers or [] if t.get("boot") != "production"]


def _write_header(home: str, index: int, credential: dict[str, Any] | None) -> str | None:
    """The target's credential as a curl header file (owner-only, in the 0700 `home`), or None when it has
    none."""
    if not credential:
        return None
    header_file = os.path.join(home, f"h{index}")
    line = f"{CREDENTIAL_HEADERS[credential['kind']]}: {credential['header_value']}\n"
    fd = os.open(header_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(line)
    return header_file


def _probe_prod_routes(run: Runner, targets: list[dict[str, Any]], pairs: list[tuple[int, dict[str, str]]], *,
                       home: str, timeout: int, ca_bundle: str | None) -> dict[tuple[int, str], Answer]:
    """{(target index, path): (status, final url, content type)} for every (target, seed) pair, one batch per
    target."""
    answers: dict[tuple[int, str], Answer] = {}
    for index, target in enumerate(targets):
        mine = [seed for i, seed in pairs if i == index]
        if not mine:
            continue
        header_file = _write_header(home, index, target.get("credential"))
        got = probe_batch(run, [("GET", probe_url(target["base_url"], s["path"])) for s in mine],
                          timeout=timeout, header_file=header_file, ca_bundle=ca_bundle)
        answers.update({(index, s["path"]): answer for s, answer in zip(mine, got)})
    return answers


def _prod_route_rows(scan_id: str, targets: list[dict[str, Any]], pairs: list[tuple[int, dict[str, str]]],
                     answers: dict[tuple[int, str], Answer]) -> list[dict[str, Any]]:
    """One row per probed pair, the final URL masked and stripped of its query and fragment, and whether it was
    requested with its target's credential (signed_in)."""
    rows = []
    for index, seed in pairs:
        status, final, _ = answers[(index, seed["path"])]
        parts = urlsplit(final)
        rows.append({
            "origin": targets[index]["base_url"], "tier": targets[index]["tier"], "path": seed["path"],
            "source": seed["source"], "status": status, "signed_in": bool(targets[index].get("credential")),
            "final": redaction.mask_known(urlunsplit((parts.scheme, parts.netloc, parts.path, "", "")),
                                          redaction.secrets_for(scan_id)),
        })
    return rows


def check_prod_routes(run: Runner, scan_id: str, *, targets: list[dict[str, Any]], target_error: str,
                      seeds: list[dict[str, str]], ca_bundle: str | None, unchecked: list[str]) -> dict[str, Any]:
    """Request every seed on every target and return the record (ratifyr's `prod_routes`, without run_id and
    lap): {status: complete|failed, boot, rows: [{origin, tier, path, source, status, final, signed_in, verdict}],
    probed, over_cap, passed, unchecked_tiers, reason}; a row's signed_in: whether its target had a credential. `targets` are [{base_url, tier, credential}], the credential
    {kind: bearer|cookie, header_value} or None, every value already registered for masking under `scan_id`.
    `unchecked` names the tiers that booted for development: while there is one, no route reads `missing`. A
    check that cannot run records why."""
    def record(status: str, rows: list[dict[str, Any]] | None = None, *, probed: int = 0, over_cap: int = 0,
               reason: str = "") -> dict[str, Any]:
        """The record: status, rows, counts, whether it passed, and the tiers it could not check."""
        rows = rows or []
        return {
            "status": status, "boot": "production", "rows": rows, "probed": probed, "over_cap": over_cap,
            "passed": status == "complete" and not any(r["verdict"] in BLOCKING for r in rows),
            "unchecked_tiers": unchecked, "reason": reason,
        }

    if not targets:
        return record("failed", reason=target_error or "no production boot to scan")
    # Route-major: each route on every tier before the next, so a cap never checks one tier only.
    pairs = [(index, seed) for seed in seeds for index in range(len(targets))]
    cap = settings.AIDW_PROD_ROUTE_CHECK_MAX_PROBES
    over_cap, pairs = max(0, len(pairs) - cap), pairs[:cap]
    timeout = max(settings.AUTH_GATE_CURL_TIMEOUT_SECONDS, AUTH_GATE_MIN_CURL_TIMEOUT_SECONDS)
    home = tempfile.mkdtemp(prefix="appscan-routes-")  # 0700: its header files carry the credential
    try:
        answers = _probe_prod_routes(run, targets, pairs, home=home, timeout=timeout, ca_bundle=ca_bundle)
    except Exception as exc:  # noqa: BLE001 -- a probe fault is a measurement gap, never a crash
        return record("failed", reason="the production route check could not run: "
                      + redaction.mask_known(str(exc), redaction.secrets_for(scan_id)))
    finally:
        shutil.rmtree(home, ignore_errors=True)
    rows = verdicts(_prod_route_rows(scan_id, targets, pairs, answers), judge_missing=not unchecked)
    return record("complete", rows, probed=len(pairs), over_cap=over_cap)


# ---- self-check ----

def _arg(argv: Sequence[str], flag: str, default: str = "") -> str:
    """The value after `flag` in a curl argv, or `default` when the flag is absent."""
    return argv[list(argv).index(flag) + 1] if flag in argv else default


class _Batch:
    """A Runner stand-in for curl: answers each probe from `answer(method, url)` ("status final", or None for
    no output, as when curl was killed), or cannot start at all when `dead`. Records each call, and the
    header file's text while it exists."""

    def __init__(self, answer: Any, *, dead: bool = False) -> None:
        """Keeps the (method, url) -> "status final" | None answer function."""
        self.answer, self.dead = answer, dead
        self.calls: list[dict[str, Any]] = []
        self.headers: list[str] = []

    def __call__(self, argv: Sequence[str], *, stdin: bytes | None = None, timeout: float | None = None,
                 env: Mapping[str, str] | None = None) -> Ran:
        """Records the call and answers it."""
        if self.dead:
            raise FileNotFoundError("curl")
        self.calls.append({"argv": list(argv), "stdin": stdin, "timeout": timeout, "url": _arg(argv, "--url")})
        if "-H" in argv:
            with open(_arg(argv, "-H")[1:], encoding="utf-8") as handle:
                self.headers.append(handle.read())
        said = self.answer(_arg(argv, "-X", "GET"), _arg(argv, "--url"))
        return Ran(0 if said else TIMED_OUT, said or "", "")


def _demo_probe_batch() -> None:
    """probe_batch: one curl per probe (an argv, no shell), one `status final` back each, in order; a probe
    with no answer reads 0; unanswered probes are re-probed once with `retry`; one budget for the batch."""
    queues = {
        "GET http://127.0.0.1:3000/": ["200 http://127.0.0.1:3000/ text/html; charset=utf-8"],
        "POST http://127.0.0.1:5000/api/notes": ["401 http://127.0.0.1:5000/api/notes"],
        "GET http://127.0.0.1:3000/slow": ["000 http://127.0.0.1:3000/slow", "200 http://127.0.0.1:3000/slow"],
        "GET http://127.0.0.1:3000/a%20b": ["404 http://127.0.0.1:3000/a%20b"],
    }
    batch = _Batch(lambda m, u: (queues.get(f"{m} {u}") or [None]).pop(0))  # type: ignore[list-item]
    got = probe_batch(batch, [("GET", "http://127.0.0.1:3000/"), ("POST", "http://127.0.0.1:5000/api/notes"),
                              ("GET", "http://127.0.0.1:3000/slow"), ("GET", "http://127.0.0.1:3000/a b"),
                              ("GET", "http://127.0.0.1:3000/gone")],
                      timeout=15, ca_bundle="/home/u/ca b.pem", retry=True)
    assert got == [(200, "http://127.0.0.1:3000/", "text/html; charset=utf-8"), (401, "http://127.0.0.1:5000/api/notes", ""),
                   (200, "http://127.0.0.1:3000/slow", ""), (404, "http://127.0.0.1:3000/a%20b", ""),
                   (0, "http://127.0.0.1:3000/gone", "")], got
    assert [c["url"] for c in batch.calls[5:]] == ["http://127.0.0.1:3000/slow", "http://127.0.0.1:3000/gone"], "the retry"
    first = batch.calls[0]["argv"]
    assert first[:2] == ["curl", "-q"] and first[-2:] == ["--url", "http://127.0.0.1:3000/"], "-q is curl's FIRST argument"
    assert _arg(first, "--max-time") == "15" and _arg(first, "--cacert") == "/home/u/ca b.pem" and "-H" not in first, first
    assert _arg(first, "-w") == "%{http_code} %{url_effective} %{content_type}" and "-X" not in first and _arg(first, "--max-redirs") == "5"
    assert _arg(batch.calls[1]["argv"], "-X") == "POST"
    assert all(0 < (c["timeout"] or 0) <= settings.AIDW_ROUTE_PROBE_BATCH_SECONDS for c in batch.calls), "the budget bounds each"
    _demo_probe_budget()


def _demo_probe_budget() -> None:
    """One budget for the batch (a probe past it reads 0, never run); no retry without `retry`; a curl that
    cannot start raises; an empty batch runs nothing; an unreadable answer reads 0; which hosts are local."""
    from unittest import mock

    clock = [0.0]

    def slow(argv: Sequence[str], **_kw: Any) -> Ran:
        """A curl that takes 200 s of the batch's budget and then answers 200."""
        slow.timeouts.append(_kw.get("timeout"))  # type: ignore[attr-defined]
        clock[0] += 200
        return Ran(0, f"200 {_arg(argv, '--url')}", "")
    slow.timeouts = []  # type: ignore[attr-defined]
    with mock.patch.object(time, "monotonic", lambda: clock[0]), \
            mock.patch.dict(os.environ, {"AIDW_ROUTE_PROBE_BATCH_SECONDS": "300"}):
        cut = probe_batch(slow, [("GET", "http://h/a"), ("GET", "http://h/b"), ("GET", "http://h/c")], timeout=15)
    assert cut == [(200, "http://h/a", ""), (200, "http://h/b", ""), (0, "http://h/c", "")], "past the budget: 0, never run"
    assert slow.timeouts == [300, 100], slow.timeouts  # type: ignore[attr-defined]
    once = _Batch(lambda _m, _u: None)
    assert probe_batch(once, [("GET", "http://127.0.0.1:3000/gone")], timeout=15) == [(0, "http://127.0.0.1:3000/gone", "")]
    assert len(once.calls) == 1, "without retry (a production server): one curl"
    try:
        probe_batch(_Batch(None, dead=True), [("GET", "http://127.0.0.1:3000/")], timeout=15)
        raise AssertionError("a batch whose curl cannot start must raise")
    except RuntimeError:
        pass
    assert probe_batch(_Batch(None), [], timeout=15) == [], "empty batch: no curl"
    _demo_local_hosts()


def _demo_local_hosts() -> None:
    """An unreadable answer reads 0; loopback names are local, host.docker.internal and look-alikes are not."""
    assert _answer("garbage", "http://u") == (0, "http://u", "") and _answer("", "http://u") == (0, "http://u", "")
    assert _answer("200 http://u/x application/json; charset=utf-8", "http://u") == (200, "http://u/x", "application/json; charset=utf-8")
    assert _is_html("text/html") and _is_html(" Text/HTML ; charset=utf-8") and not _is_html("application/json") and not _is_html("")
    assert is_local_host("127.0.0.2") and is_local_host("::1") and is_local_host("localhost")
    assert not is_local_host("host.docker.internal") and not is_local_host("10.0.0.1") and not is_local_host("localhost.evil.com")


def _demo_classifier() -> None:
    """classify_response's verdicts, and a fake IdP on a local port."""
    assert classify_response(401, "http://127.0.0.1:3000/x", allowlisted=False) == "protected"
    assert classify_response(403, "http://localhost:3000/x", allowlisted=False) == "protected"
    assert classify_response(200, "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?...", allowlisted=False) == "protected"
    assert classify_response(405, "http://127.0.0.1:5000/api/orders", allowlisted=False) == "inconclusive"
    assert classify_response(404, "http://127.0.0.1:5000/api/nope", allowlisted=False) == "inconclusive"
    assert classify_response(500, "http://127.0.0.1:5000/api/boom", allowlisted=False) == "error"
    assert classify_response(503, "http://127.0.0.1:3000/x", allowlisted=False) == "error"
    assert classify_response(0, "", allowlisted=False) == "error"
    assert classify_response(302, "http://127.0.0.1:3000/loop", allowlisted=False) == "error"
    assert classify_response(500, "http://127.0.0.1:3000/health", allowlisted=True) == "error"
    assert classify_response(0, "", allowlisted=True) == "error"
    assert classify_response(404, "http://127.0.0.1:3000/health", allowlisted=True) == "inconclusive"
    assert classify_response(200, "http://127.0.0.1:3000/expenses", allowlisted=False) == "violation"
    assert classify_response(200, "http://127.0.0.1:5173/expenses", allowlisted=False, spa_shell=True) == "not_applicable"
    assert classify_response(200, "http://127.0.0.1:3000/health", allowlisted=True) == "anonymous_ok"
    assert classify_response(200, "https://login.microsoftonline.com/...", allowlisted=True) == "violation"
    assert classify_response(200, "http://0.0.0.0:3000/x", allowlisted=False) == "violation", "0.0.0.0 is the app"
    assert classify_response(200, "http://localhost:9400/aidw/v2.0/authorize?x=1", allowlisted=False, idp_port=9400) == "protected"
    assert classify_response(200, "http://127.0.0.1:9400/aidw/v2.0/authorize", allowlisted=True, idp_port=9400) == "violation"
    assert classify_response(200, "http://127.0.0.1:3000/expenses", allowlisted=False, idp_port=9400) == "violation"
    # Ended on the app's own sign-in (no IdP to leave for, as in CI): sent to sign in, whatever it answered.
    for status, final in ((200, "http://127.0.0.1:3000/signin/error?error=Configuration"),
                          (307, "http://127.0.0.1:3000/signin?error=Configuration"),  # an error page that signs in again
                          (500, "http://localhost:3000/api/auth/signin/microsoft-entra-id")):
        assert classify_response(status, final, allowlisted=False) == "protected", (status, final)
        assert classify_response(status, final, allowlisted=True) == "violation", (status, final)
    assert classify_response(200, "http://127.0.0.1:3000/signing", allowlisted=False) == "violation", "not sign-in"
    for final in ("http://127.0.0.1:3000/api/auth/session", "http://127.0.0.1:3000/logout", "http://127.0.0.1:3000/auth-config"):
        assert classify_response(200, final, allowlisted=False) == "violation", ("plumbing, not sign-in", final)
    assert _left_app("http://localhost:9400/x", 9400) and not _left_app("http://localhost:3000/x", 9400)


def _demo_check_auth_exec() -> None:
    """The catch-all first, then every route, the CA bundle passed through, each URL one argument; an SPA shell;
    the plumbing never probed."""
    every = _Batch(lambda _m, _u: "401 http://127.0.0.1:3000/x")
    odd = ("/docs/python3", "/api/npx", "/files/tmp/x", "/x?p=/tmp/y")
    check_auth(every, "t", base="http://localhost:3000", routes=list(odd), api_routes=[], service_urls=[],
               anonymous_routes=[], ca_bundle="/home/u/ca b.pem")
    urls = [c["url"] for c in every.calls]
    assert urls == [f"http://localhost:3000{p}" for p in (_CATCHALL_PROBE_PATH, *odd)], urls
    assert all(_arg(c["argv"], "--cacert") == "/home/u/ca b.pem" for c in every.calls)
    del every.calls[:]
    check_auth(every, "t", base="http://localhost:3000/", routes=["/"], api_routes=[], service_urls=[], anonymous_routes=[])
    assert "--cacert" not in every.calls[-1]["argv"]
    assert every.calls[1]["url"] == "http://localhost:3000/", "a trailing slash on base"
    spa = check_auth(_Batch(lambda _m, _u: "200 http://127.0.0.1:3000/ text/html; charset=utf-8"), "t", base="http://localhost:3000",
                     routes=["/", "/signin"], api_routes=["/api/orders"], service_urls=["http://127.0.0.1:5000"],
                     anonymous_routes=[], ca_bundle="/b.pem")
    by_url = {v["url"]: v["verdict"] for v in spa["verdicts"]}
    assert spa["spa_shell"] and not spa["passed"], spa
    assert by_url == {"http://localhost:3000/api/orders": "not_applicable", "http://127.0.0.1:5000/api/orders": "violation",
                      "http://localhost:3000/": "not_applicable"}, by_url
    assert {v["url"]: v["origin"] for v in spa["verdicts"]} == {
        "http://localhost:3000/api/orders": "api", "http://127.0.0.1:5000/api/orders": "api", "http://localhost:3000/": "ui"}
    assert "AIDW_" not in spa["feedback"]
    _demo_check_auth_spa_api()


def _demo_check_auth_spa_api() -> None:
    """Behind an SPA shell, only an HTML 200 on the UI origin is excused: an API handler's JSON 200 there is a
    violation (no service needed to catch it), and a catch-all that answers JSON is no SPA shell."""
    def mixed(_method: str, url: str) -> str:
        """The SPA fallback's HTML for every page; JSON from the API handler on the same origin."""
        kind = "application/json" if "/api/" in url else "text/html; charset=utf-8"
        return f"200 {url} {kind}"
    same_origin = check_auth(_Batch(mixed), "t", base="http://localhost:3000", routes=["/orders"],
                             api_routes=["/api/orders"], service_urls=[], anonymous_routes=[])
    by_url = {v["url"]: v["verdict"] for v in same_origin["verdicts"]}
    assert same_origin["spa_shell"] and not same_origin["passed"], same_origin
    assert by_url == {"http://localhost:3000/api/orders": "violation", "http://localhost:3000/orders": "not_applicable"}, by_url
    assert "/api/orders answered 200 unauthenticated" in same_origin["feedback"]
    json_catchall = check_auth(_Batch(lambda _m, u: f"200 {u} application/json"), "t", base="http://localhost:3000",
                               routes=["/orders"], api_routes=[], service_urls=[], anonymous_routes=[])
    assert not json_catchall["spa_shell"] and json_catchall["verdicts"][0]["verdict"] == "violation", json_catchall
    # Server-side auth with no IdP (CI): the catch-all ends on the app's sign-in page as an HTML 200, so no SPA
    # shell, and a page that answers 200 itself is a violation, never excused as the shell.
    def to_sign_in(_method: str, url: str) -> str:
        """/admin answers itself; everything else lands on /signin/error as an HTML 200."""
        final = url if url.endswith("/admin") else "http://localhost:3000/signin/error?error=Configuration"
        return f"200 {final} text/html"
    signed = check_auth(_Batch(to_sign_in), "t", base="http://localhost:3000", routes=["/orders", "/admin"],
                        api_routes=[], service_urls=[], anonymous_routes=[])
    by_url = {v["url"]: v["verdict"] for v in signed["verdicts"]}
    assert not signed["spa_shell"], signed
    assert by_url == {"http://localhost:3000/orders": "protected", "http://localhost:3000/admin": "violation"}, by_url


def _demo_check_auth_plumbing() -> None:
    """Auth plumbing is excluded from probing, not allowlisted; a declared anonymous route that redirects to the
    IdP is still a violation; a case variant of the plumbing is never probed either."""
    answers = {
        _CATCHALL_PROBE_PATH: "404 http://127.0.0.1:3000" + _CATCHALL_PROBE_PATH,
        "/public": "200 https://localhost:9400/t/oauth2/v2.0/authorize?client_id=x",
        "/orders": "200 https://localhost:9400/t/oauth2/v2.0/authorize?client_id=x",
    }
    probed: list[str] = []

    def scripted(_method: str, url: str) -> str:
        """Answers a probe from the per-path table, recording the path probed."""
        path = urlsplit(url).path
        probed.append(path)
        return answers[path]

    plumbed = check_auth(_Batch(scripted), "t", base="http://localhost:3000",
                         routes=["/signin", "/SignIn", "/public", "/orders"],
                         api_routes=["/api/auth-config", "GET /api/auth/session", "POST /api/auth"], service_urls=[],
                         anonymous_routes=["/public"], idp_port=9400)
    by_route = {v["route"]: v["verdict"] for v in plumbed["verdicts"]}
    assert set(probed) == {_CATCHALL_PROBE_PATH, "/public", "/orders"}, probed
    assert by_route == {"/public": "violation", "/orders": "protected"}, by_route
    assert not plumbed["passed"] and "/public" in plumbed["feedback"] and "/signin" not in plumbed["feedback"]
    assert plumbed["anonymous_routes"] == ["/public"]


def _demo_check(answer: str, run: Any = None) -> dict[str, Any]:
    """check_auth over two protected routes with every probe answered the same way."""
    return check_auth(run or _Batch(lambda _m, _u: answer), "t", base="http://localhost:3000",
                      routes=["/orders", "/admin"], api_routes=[], service_urls=[], anonymous_routes=[])


def _demo_check_auth_evidence() -> None:
    """A pass needs a route proven protected; an error fails; the development boot retries once."""
    lost = _demo_check("404 http://127.0.0.1:3000/x")
    assert not lost["passed"] and "no route was proven protected" in lost["feedback"]
    shell = _demo_check("200 http://127.0.0.1:3000/ text/html")
    assert shell["spa_shell"] and not shell["passed"] and "no route was proven protected" in shell["feedback"]
    guarded = _demo_check("401 http://127.0.0.1:3000/x")
    assert guarded["passed"] and guarded["feedback"] == "auth enforcement verified on 2 probe(s)", guarded["feedback"]
    crashed = _demo_check("500 http://127.0.0.1:3000/x")
    assert not crashed["passed"] and "/orders answered 500 signed out" in crashed["feedback"]
    assert "before its handler runs" in crashed["feedback"]
    assert "/orders ended in a redirect loop signed out" in _demo_check("302 http://127.0.0.1:3000/x")["feedback"]
    twice = _Batch(lambda _m, _u: "000 http://127.0.0.1:3000/x")
    _demo_check("", twice)
    assert len(twice.calls) == 6, "every probe (the catch-all and two routes), then one retry of each unanswered"
    _demo_check_auth_caps()
    _demo_check_auth_dead()


def _demo_check_auth_caps() -> None:
    """The cap and timeout have code floors; the default cap probes a large app whole; probes over a lower cap
    leave a clean check incomplete, never passed, while a violation among the probes sent still fails it."""
    from unittest import mock

    floored_run = _Batch(lambda _m, _u: "401 http://127.0.0.1:3000/x")
    with mock.patch.dict(os.environ, {"AIDW_AUTH_GATE_MAX_PROBES": "1", "AIDW_AUTH_GATE_CURL_TIMEOUT_SECONDS": "1"}):
        floored = _demo_check("", floored_run)
    assert floored["passed"] and floored["dropped_over_cap"] == 0 and floored["probed"] == 2, floored
    assert _arg(floored_run.calls[-1]["argv"], "--max-time") == "15"
    many = check_auth(_Batch(lambda _m, _u: "401 http://127.0.0.1:3000/x"), "t", base="http://localhost:3000",
                      routes=[f"/p{i}" for i in range(120)], api_routes=[], service_urls=[], anonymous_routes=[])
    assert (many["probed"], many["dropped_over_cap"]) == (120, 0)
    with mock.patch.dict(os.environ, {"AIDW_AUTH_GATE_MAX_PROBES": "41"}):
        capped = check_auth(_Batch(lambda _m, _u: "401 http://127.0.0.1:3000/x"), "t", base="http://localhost:3000",
                            routes=[f"/p{i}" for i in range(50)], api_routes=[], service_urls=[], anonymous_routes=[])
        opened = check_auth(_Batch(lambda _m, u: f"200 {u} application/json" if u.endswith("/p3") else "401 http://127.0.0.1:3000/x"),
                            "t", base="http://localhost:3000", routes=[f"/p{i}" for i in range(50)], api_routes=[],
                            service_urls=[], anonymous_routes=[])
    assert (capped["probed"], capped["dropped_over_cap"]) == (41, 9) and capped["probe_error"] and not capped["passed"], capped
    assert "incomplete: 9 of 50 probe(s) fell over the 41 cap" in capped["feedback"], capped["feedback"]
    assert not opened["passed"] and not opened.get("probe_error") and opened["dropped_over_cap"] == 9, opened


def _demo_check_auth_dead() -> None:
    """A probe that could not run is recorded as such, its error masked."""
    redaction.register_secrets("t-dead", "SECRET-VALUE-1")

    def dead(argv: Sequence[str], **_kw: Any) -> Ran:
        """A runner whose program never started, with a secret in its error."""
        raise OSError("exec failed near SECRET-VALUE-1")
    try:
        gone = check_auth(dead, "t-dead", base="http://localhost:3000", routes=["/"], api_routes=[], service_urls=[],
                          anonymous_routes=["/x"])
    finally:
        redaction.forget_secrets("t-dead")
    assert gone["probe_error"] and not gone["passed"] and gone["verdicts"] == [] and gone["anonymous_routes"] == ["/x"]
    assert "could not run" in gone["feedback"] and "SECRET-VALUE-1" not in gone["feedback"], gone["feedback"]


def _demo_verdicts() -> None:
    """The production verdicts, judge_missing, and the feedback text."""
    def row(origin: str, tier: str, path: str, source: str, status: int) -> dict[str, Any]:
        """One probed route row with an empty final URL."""
        return {"origin": origin, "tier": tier, "path": path, "source": source, "status": status, "final": ""}

    ui, api = "http://127.0.0.1:3000", "http://127.0.0.1:5000"
    judged = verdicts([
        row(ui, "ui", "/", "launch", 200), row(api, "api", "/", "launch", 404),
        row(ui, "ui", "/admin", "launch", 404), row(api, "api", "/admin", "launch", 404),
        row(ui, "ui", "/boom", "spec", 500), row(api, "api", "/boom", "spec", 404),
        row(ui, "ui", "/notes/1", "param", 404), row(api, "api", "/notes/1", "param", 404),
        row(ui, "ui", "/n/abc", "spec", 404), row(api, "api", "/n/abc", "spec", 404),
        row(ui, "ui", "/api/notes", "api", 405), row(api, "api", "/api/notes", "api", 401),
        row(ui, "ui", "/hang", "rule", 0), row(api, "api", "/hang", "rule", 404),
        row(ui, "ui", "/loop", "launch", 302), row(api, "api", "/loop", "launch", 404),
        row(ui, "ui", "/rules", "rule", 404), row(api, "api", "/rules", "rule", 404),
    ])
    by = {(r["origin"], r["path"]): r["verdict"] for r in judged}
    assert by[(ui, "/")] == "ok" and by[(api, "/")] == "not_found", by
    assert by[(ui, "/admin")] == by[(api, "/admin")] == "absent", "only a literal access rule must exist"
    assert by[(ui, "/boom")] == "error" and by[(api, "/boom")] == "not_found", by
    assert by[(ui, "/notes/1")] == by[(api, "/notes/1")] == "absent" and by[(ui, "/n/abc")] == "absent"
    assert by[(ui, "/api/notes")] == by[(api, "/api/notes")] == "ok", "405/401 prove the route exists"
    assert by[(ui, "/hang")] == "error" and by[(ui, "/loop")] == "error" and by[(ui, "/rules")] == "missing", by
    partial = {(r["origin"], r["path"]): r["verdict"] for r in verdicts(
        [row(api, "api", "/rules", "rule", 404), row(api, "api", "/boom", "spec", 503)], judge_missing=False)}
    assert partial == {(api, "/rules"): "absent", (api, "/boom"): "error"}, partial
    _demo_feedback(judged)


def _demo_feedback(judged: list[dict[str, Any]]) -> None:
    """The feedback text: one line per blocking route, the cap's "more", the logs at the end."""
    text = feedback([r for r in judged if r["verdict"] in BLOCKING], 5, ["log of x:\nboom"])
    assert "/rules answered 404 on every tier" in text and text.count("/rules") == 1, text
    assert "/boom on the ui tier (http://127.0.0.1:3000) answered 500" in text, text
    assert "/hang on the ui tier (http://127.0.0.1:3000) answered nothing" in text, text
    assert "more" not in text and "/admin" not in text and text.endswith("\nlog of x:\nboom"), text
    assert "; and 2 more." in feedback([r for r in judged if r["verdict"] in BLOCKING], 2, [])
    assert "redirect loop" in feedback([r for r in judged if r["path"] == "/loop" and r["verdict"] == "error"], 5, [])
    assert "requested signed in as the widest test persona" in text, text
    loop = [{"origin": "http://localhost:3101", "tier": "ui", "path": "/notes", "status": 307, "verdict": "error",
             "final": "http://localhost:3101/signin", "signed_in": False}]
    out = feedback(loop, 5, [])
    assert "requested signed out (the scan was given no credential): /notes on the ui tier" in out, out
    assert "ended in a redirect loop on the sign-in page /signin (a failed sign-in must land" in out, out
    both = feedback([*loop, {**loop[0], "tier": "api", "status": 500, "signed_in": True}], 5, [])
    assert "requested signed in as the widest test persona where the scan had a credential" in both, both
    assert "/notes on the ui tier (http://localhost:3101) (requested signed out) ended in" in both, both
    assert "(http://localhost:3101) answered 500" in both, "a signed-in row is not marked"
    assert route_failure(302, "http://127.0.0.1:3000/loop") == "ended in a redirect loop"
    assert route_failure(0, "") == "answered nothing" and route_failure(503, "") == "answered 503"


def _demo_seeds() -> list[dict[str, str]]:
    """The known routes: each once, its strongest source first, the auth plumbing never."""
    seeds = seed_rows(launch_routes=["/", "/notes"], api_routes=["POST /api/notes", "/api/notes/{id}"],
                      spec_routes=["/notes", "/notes/abc", "/signin"],
                      rules=[{"route": "/admin"}, {"route": "/notes/{}"}, {"route": "/api/auth/*"}])
    assert seeds == [
        {"path": "/", "source": "launch"}, {"path": "/notes", "source": "launch"},
        {"path": "/api/notes", "source": "api"}, {"path": "/admin", "source": "rule"},
        {"path": "/api/notes/1", "source": "param"}, {"path": "/notes/1", "source": "param"},
        {"path": "/notes/abc", "source": "spec"},
    ], seeds
    assert seed_rows(launch_routes=["/api/orders/1"], api_routes=["DELETE /api/orders/2"], spec_routes=[],
                     rules=[{"route": "/notes", "method": "POST"}, {"route": "/reports", "method": "*"},
                            {"route": "/admin", "method": "GET"}]) == [
        {"path": "/reports", "source": "rule"}, {"path": "/admin", "source": "rule"}, {"path": "/notes", "source": "rule_write"},
        {"path": "/api/orders/1", "source": "param"}, {"path": "/api/orders/2", "source": "param"},
    ]
    assert cookie_header_for_app(json.dumps({"cookies": [
        {"name": "a", "value": "1", "domain": ".localhost"}, {"name": "b", "value": "2", "domain": "example.com"},
        {"name": "c", "value": "3", "domain": "127.0.0.1"}]})) == "a=1; c=3"
    assert cookie_header_for_app("not json") == "" and cookie_header_for_app(json.dumps({})) == ""
    return seeds


_PROD_ANSWERS = {
    3100: {"/": "200 http://127.0.0.1:3100/", "/notes": "200 http://127.0.0.1:3100/notes",
           "/api/notes": "405 http://127.0.0.1:3100/api/notes", "/admin": "404 http://127.0.0.1:3100/admin",
           "/api/notes/1": "404 http://127.0.0.1:3100/api/notes/1", "/notes/1": "404 http://127.0.0.1:3100/notes/1",
           "/notes/abc": "500 http://127.0.0.1:3100/notes/abc"},
    3101: {"/": "404 http://127.0.0.1:3101/", "/notes": "404 http://127.0.0.1:3101/notes",
           "/api/notes": "200 http://127.0.0.1:3101/api/notes?x=secret", "/admin": "404 http://127.0.0.1:3101/admin",
           "/api/notes/1": "404 http://127.0.0.1:3101/api/notes/1", "/notes/1": "404 http://127.0.0.1:3101/notes/sess-ROUTES-abc",
           "/notes/abc": "404 http://127.0.0.1:3101/notes/abc"},
}


def _prod_batch() -> _Batch:
    """A Runner stand-in answering each production probe from _PROD_ANSWERS by port and path."""
    return _Batch(lambda _m, u: _PROD_ANSWERS[urlsplit(u).port or 0][urlsplit(u).path])


def _demo_prod_routes(seeds: list[dict[str, str]]) -> list[dict[str, Any]]:
    """The route check over every tier, signed in through header files in a 0700 temp dir that is removed;
    the final URLs keep origin and path only, masked. Returns the targets."""
    cookie, token = "session=sess-ROUTES-abc", "Bearer ROUTES-TOKEN-xyz"
    redaction.register_secrets("t-routes", cookie, "sess-ROUTES-abc", token, "ROUTES-TOKEN-xyz")
    targets = [{"base_url": "http://127.0.0.1:3101", "tier": "api", "credential": {"kind": "bearer", "header_value": token}},
               {"base_url": "http://127.0.0.1:3100", "tier": "ui", "credential": {"kind": "cookie", "header_value": cookie}}]
    run = _prod_batch()
    made: list[str] = []
    real = tempfile.mkdtemp

    def mkdtemp(**kw: Any) -> str:
        """tempfile.mkdtemp, remembering the directory it made."""
        made.append(real(**kw))
        return made[-1]
    from unittest import mock
    try:
        with mock.patch.object(tempfile, "mkdtemp", mkdtemp):
            pr = check_prod_routes(run, "t-routes", targets=targets, target_error="", seeds=seeds,
                                   ca_bundle="/home/u/ca.pem", unchecked=[])
    finally:
        redaction.forget_secrets("t-routes")
    assert (pr["status"], pr["boot"], pr["probed"], pr["over_cap"], pr["unchecked_tiers"]) == ("complete", "production", 14, 0, []), pr
    verdict = {(r["tier"], r["path"]): r["verdict"] for r in pr["rows"]}
    assert verdict[("ui", "/")] == "ok" and verdict[("api", "/")] == "not_found", verdict
    assert verdict[("ui", "/admin")] == verdict[("api", "/admin")] == "missing", "a rule route 404ing on every tier"
    assert verdict[("ui", "/notes/abc")] == "error" and verdict[("ui", "/notes/1")] == "absent", verdict
    assert all(r["final"].split("?")[0] == r["final"] for r in pr["rows"]), "finals keep origin + path only"
    assert "http://127.0.0.1:3101/notes/<redacted>" in {r["final"] for r in pr["rows"]}, "finals are masked"
    assert not pr["passed"], pr
    assert len(run.calls) == 14 and all("-H" in c["argv"] for c in run.calls), run.calls
    assert set(run.headers) == {f"Authorization: {token}\n", f"Cookie: {cookie}\n"}, run.headers
    assert not any("ROUTES" in " ".join(c["argv"]) for c in run.calls), "no credential in argv"
    assert made and not os.path.exists(made[0]), "the header directory is removed"
    return targets


def _demo_prod_limits(seeds: list[dict[str, str]], targets: list[dict[str, Any]]) -> None:
    """Over the cap: counted, never probed. With an unchecked development tier a rule route is absent, never a
    blocker. A check that could not run is recorded as such."""
    from unittest import mock

    bare = [{**t, "credential": None} for t in targets]
    with mock.patch.dict(os.environ, {"AIDW_PROD_ROUTE_CHECK_MAX_PROBES": "3"}):
        cap = check_prod_routes(_prod_batch(), "t", targets=bare, target_error="", seeds=seeds, ca_bundle=None, unchecked=[])
    assert (cap["probed"], cap["over_cap"]) == (3, 11), cap
    tiers = [{"path": "apps/api", "boot": "production"}, {"path": "apps/web", "boot": "development"}]
    dev = check_prod_routes(_prod_batch(), "t", targets=[t for t in bare if t["tier"] == "api"], target_error="",
                            seeds=[{"path": "/admin", "source": "rule"}], ca_bundle=None, unchecked=unchecked_tiers(tiers))
    assert [r["verdict"] for r in dev["rows"]] == ["absent"] and dev["passed"] and dev["unchecked_tiers"] == ["apps/web"], dev
    with mock.patch(f"{__name__}._write_header", side_effect=OSError("disk full")):
        no_header = check_prod_routes(_prod_batch(), "t", targets=targets, target_error="", seeds=seeds, ca_bundle=None, unchecked=[])
    assert no_header["status"] == "failed" and "disk full" in no_header["reason"] and not no_header["passed"], no_header
    none = check_prod_routes(_prod_batch(), "t", targets=[], target_error="no production boot to scan (failed)",
                             seeds=seeds, ca_bundle=None, unchecked=[])
    assert none["status"] == "failed" and "no production boot" in none["reason"], none
    broken = check_prod_routes(_Batch(None, dead=True), "t", targets=bare, target_error="", seeds=seeds,
                               ca_bundle=None, unchecked=[])
    assert broken["status"] == "failed" and "could not run" in broken["reason"], broken


def _demo() -> None:
    """Self-check: the batch prober, the signed-out probe, the production route check."""
    _demo_probe_batch()
    _demo_classifier()
    _demo_check_auth_exec()
    _demo_check_auth_plumbing()
    _demo_check_auth_evidence()
    _demo_verdicts()
    seeds = _demo_seeds()
    targets = _demo_prod_routes(seeds)
    _demo_prod_limits(seeds, targets)
    print("probe self-check: ok")


if __name__ == "__main__":
    _demo()
