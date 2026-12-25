"""ZAP Automation Framework plan builder (ZAP design 2026-10-24 §3, plan Task 3). Pure: platform data
in, a plan dict out. The caller writes it as JSON (YAML is a superset; ZAP parses it) and runs it.

The shapes are the spikes' proven ones (docs/superpowers/spikes/2026-10-18-zap-dast-spike.md Q5/Q7,
2026-10-24-zap-auth-spike.md Q1-Q4):
- Two passes in one plan: an anonymous pass over every target, then a `replacer` job and a signed-in
  pass over the targets that carry a credential. Each pass has its own context, because the spider
  crawls every URL of its context. The signed-in context excludes the platform's auth plumbing
  routes (P18), so the spider never signs itself out.
- Credentials (P12): ONE replacer job, one rule per site, each rule's `url` regex anchored to that
  site's full origin, port included. ZAP_AUTH_HEADER* matches the hostname only and leaks across
  ports. The replacer does not expand ${VAR}, so the value sits in the plan in plain text: never log
  the plan, never put it in an exception, and keep the file private and per run.
- `progressToStdout` is off (the replacer echoes its value there), and the only report is
  `traditional-json` (`-plus` records request headers, credential included).
- Safe methods only (spike Q5): GET-only seeds and spider, the three method-switching rules off, and
  the httpsender sink that re-points any other method at a closed loopback port.
- Admin filters (P7) become global `alertFilter` entries with newRisk "False Positive", before any
  request is sent.

Moved from ratifyr's agent/src/zap_plan.py; its settings come from appscan.settings. Self-check:
`python -m appscan.zap_plan`.
"""

from __future__ import annotations

import ipaddress
import os
import re
from typing import Any, Iterable, Literal, TypedDict
from urllib.parse import urlsplit

from . import settings


class ZapCredential(TypedDict):
    """How a ZAP pass authenticates: the kind (bearer token or cookie) and the whole header value it
    sends."""
    kind: Literal["bearer", "cookie"]
    header_value: str  # the whole header value: "Bearer <token>", or "<name>=<value>" for a cookie


class ZapTarget(TypedDict):
    """One origin ZAP scans: its base URL and the credential for the signed-in pass, or None for anonymous
    only."""
    base_url: str
    credential: ZapCredential | None


CREDENTIAL_HEADERS = {"bearer": "Authorization", "cookie": "Cookie"}
_DEFAULT_PORTS = {"http": 80, "https": 443}
_ANONYMOUS, _SIGNED_IN = "aidw-anonymous", "aidw-signed-in"
REPORT_TEMPLATE = "traditional-json"  # ZAP appends ".json" to reportFile
# Plan 2026-11-02 rev 4 B. The report written after the anonymous pass (`<name>-anonymous.json`, only
# when a signed-in pass follows): failOnError stops the plan at a job error and the budget can kill it,
# but neither unwrites a file, so the anonymous pass's alerts survive a signed-in pass that never
# finished. The site-tree export (`<name>-sites.yaml`, exim's export job) is the plan's LAST job, so its
# failure can never stop a report being written.
ANONYMOUS_REPORT_SUFFIX = "-anonymous"
SITES_SUFFIX = "-sites.yaml"

# Spike Q5: the release rules that switch a GET URL to POST. (40026 DOM XSS is gone with selenium, P16.)
_METHOD_SWITCHING_RULES = (
    (20018, "Remote Code Execution - CVE-2012-1823"),
    (40045, "Spring4Shell"),
    (40048, "Remote Code Execution (React2Shell)"),
)

# Spike Q5/Q4: any method but GET/HEAD/OPTIONS is re-pointed at a closed loopback port, so it never
# reaches the app, whichever initiator sent it. Keep the sink a closed port: the replacer runs first,
# so a blocked request already carries the credential.
_SAFE_METHODS_JS = """
var SAFE = ['GET', 'HEAD', 'OPTIONS'];
var URI = Java.type('org.apache.commons.httpclient.URI');
function sendingRequest(msg, initiator, helper) {
  var h = msg.getRequestHeader();
  var m = String(h.getMethod()).toUpperCase();
  if (SAFE.indexOf(m) < 0) {
    print('aidw-safe-methods: blocked ' + m + ' ' + h.getURI() + ' initiator=' + initiator);
    h.setURI(new URI('http://127.0.0.1:9/aidw-blocked', true));
  }
}
function responseReceived(msg, initiator, helper) {}
"""

# P7 grammar: an exact path, or a prefix ending in /**. Segments are URL-unreserved characters only,
# so a filter's own path holds no encoded character and no dot segment.
_FILTER_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._~-]+)+(?:/\*\*)?")
# Regex pieces, plain Java-compatible syntax (ZAP matches them with Pattern.matches):
_SLASH = "(?:/|%2[Ff])"  # an alert URL's path separator, raw or percent-encoded
_SEGMENT_CHAR = "(?:[^/?#%]|%(?!2[Ff]))"  # inside one segment: never a separator
_DOT_SEGMENT = r"(?:\.|%2[Ee]){1,2}(?:/|%2[Ff]|[;?#]|$)"  # . or .., raw or encoded (`..;` too)
_ANY_ORIGIN = "[A-Za-z][A-Za-z0-9+.-]*://[^/?#]+"
_QUERY_OR_FRAGMENT = "(?:[?#].*)?"


def filter_pattern_problem(path: object) -> str | None:
    """None when `path` is a legal alert-filter path (P7), else the user-facing reason. Never raises."""
    if not isinstance(path, str) or not path.strip():
        return "an alert filter needs a URL path, such as /api/health or /api/**"
    if path in ("/", "/**"):
        return f"{path!r} would filter the alert on every page of the app: name a path or a prefix such as /api/**"
    if not path.startswith("/"):
        return f"filter path {path!r} must start with '/'"
    if "*" in path.removesuffix("/**"):
        return f"filter path {path!r} may use '*' only as a trailing '/**' prefix, such as /api/**"
    if any(segment in (".", "..") for segment in path.split("/")):
        return f"filter path {path!r} may not contain '.' or '..' segments"
    if not _FILTER_PATH_RE.fullmatch(path):
        return (
            f"filter path {path!r} is not allowed: use an exact path (/api/health) or a prefix ending "
            "in /** (/api/**), with only letters, digits, '.', '_', '~' and '-' between the slashes"
        )
    return None


def filter_regex(path: str, origin_rx: str = _ANY_ORIGIN) -> str:
    """The anchored regex ZAP's alertFilter matches against an alert's whole URL, for a P7 path.

    `origin_rx` is the origin-matching prefix: the default matches any origin; pass `_origin_prefix`
    to scope the filter to one origin. The path exactly, or with anything under it for `/**` (so
    `/api/**` matches `/api` and `/api/x`, never `/apiary`); a `/` may arrive as `%2F`; any query or
    fragment. Under a prefix, a `.` or `..` segment (raw or `%2e`) never matches, so `/api/../admin`
    and `/api%2F..%2Fadmin` stay unfiltered. ValueError on a path filter_pattern_problem rejects."""
    problem = filter_pattern_problem(path)
    if problem:
        raise ValueError(problem)
    prefix = path.endswith("/**")
    body = _SLASH.join(re.escape(segment) for segment in path.removesuffix("/**").split("/"))
    under = f"(?:{_SLASH}(?!{_DOT_SEGMENT}){_SEGMENT_CHAR}*)*" if prefix else ""
    return f"^{origin_rx}{body}{under}{_QUERY_OR_FRAGMENT}$"


def usable_filters(filters: Iterable[dict]) -> list[tuple[int, str]]:
    """(rule id, filter_regex) for each admin filter (`{rule_id, path, reason}`) whose rule id is an
    ASCII decimal and whose path passes P7. A malformed row is dropped, so its alert still blocks.
    Shared by build_plan and zap_report.parse_report."""
    usable: list[tuple[int, str]] = []
    for row in filters or ():
        if not isinstance(row, dict):
            continue
        rule = str(row.get("rule_id", "")).strip()
        if rule.isascii() and rule.isdecimal() and filter_pattern_problem(row.get("path")) is None:
            usable.append((int(rule), filter_regex(row["path"])))
    return usable


# Findings a framework's own architecture makes either unfixable in app code or a structural false
# positive. Shipped as default alert filters (design 2026-10-24 §5: a default filter only where the
# framework provably makes the alert benign), scoped as narrowly as the finding allows so a real
# occurrence anywhere else still blocks. Not operator-tunable: these are facts about the framework.
_CSP_NOT_SET, _ANTI_CSRF, _CLICKJACKING = 10038, 10202, 10020
_HTTP_ONLY_SITE = 10106


def default_filters(targets: Iterable[dict]) -> list[dict]:
    """Platform default `alertFilter` entries for the booted targets, applied before any admin
    filter. Each is scoped to the ORIGIN of the one target that warrants it -- never other tiers
    or origins, so the .NET API (not Next, token-based CSRF) is still checked for the Next findings
    -- and built with the SAME hardened, dot-segment-safe path grammar as operator filters (no
    hand-written `.*` a traversal could escape). A target on this machine (localhost, loopback, the Docker
    host) gets "HTTP only site"; a target whose optional `framework` id is `next` gets the Next defaults."""
    out: list[dict] = []
    seen: set[tuple[int, str]] = set()
    for target in targets or ():
        origin = _origin((target or {}).get("base_url"))
        if origin is None:
            continue
        entries = []
        # An app on the scanner's own machine is a test boot, served over plain HTTP because it has no
        # certificate there: "HTTP only site" says nothing about how it is deployed. A remote target (a
        # staging URL) keeps the alert.
        if is_this_machine(urlsplit(origin).hostname or ""):
            entries.append((_HTTP_ONLY_SITE, _origin_regex(origin)))
        if str((target or {}).get("framework") or "").strip().lower() == "next":
            entries += _next_entries(origin)
        for rule, url in entries:
            if (rule, url) not in seen:
                seen.add((rule, url))
                out.append({"ruleId": rule, "newRisk": "False Positive", "url": url, "urlRegex": True})
    return out


def _next_entries(origin: str) -> list[tuple[int, str]]:
    """The Next.js default filters for one Next origin: (rule id, URL regex) pairs."""
    origin_rx = _origin_prefix(origin)
    # The auth-gated root's anonymous 307-redirect FP (10038/10020 on `/`) is deliberately NOT
    # filtered here. A global filter keyed on (rule, root-url) also suppressed a GENUINE
    # missing-header finding on the signed-in 200 root -- the same URL, the same deduped alert,
    # with no status-code dimension to tell them apart. build_plan instead keeps the bare root
    # out of the anonymous pass (dropped from its seeds, excluded from its context), so the
    # unauthenticated redirect is never fetched and the FP never fires, while the signed-in pass
    # still scans -- and blocks on -- a real header gap on the authenticated 200 root.
    return [
        # Next serves /_next/* (static chunks, the image optimizer) and the favicon through a
        # handler that runs BEFORE middleware and ignores next.config `headers()` scoped to
        # _next, so an app cannot set a CSP on those responses at all (verified live 2026-10-26:
        # manifest rule baked, regex matched, header never applied; middleware never ran). A CSP
        # on a non-document asset is not security-meaningful regardless. Asset paths + favicon on
        # THIS origin only -- a real document served without a CSP still trips 10038 elsewhere.
        (_CSP_NOT_SET, filter_regex("/_next/**", origin_rx)),
        (_CSP_NOT_SET, filter_regex("/favicon.ico", origin_rx)),
        # Next Server Actions reject any cross-origin POST (a mandatory Origin/Host check on
        # every action), so ZAP's "no anti-CSRF token field in the form" heuristic is a
        # structural false positive: there is no token field because the protection is not
        # token-based. This Next origin ONLY -- the .NET API tier must still be checked.
        (_ANTI_CSRF, _origin_regex(origin)),
    ]


_UNRESERVED_SEGMENT = re.compile(r"[A-Za-z0-9._~-]+")  # RFC 3986 unreserved: nothing a URL must encode


def _encoded(char: str) -> str:
    """One unreserved character as a regex: raw, or percent-encoded in either case of a letter (a server that
    decodes `%41dmin` reads `/Admin`)."""
    codes = sorted({f"%{ord(c):02X}" for c in (char.lower(), char.upper())})
    return f"(?:{re.escape(char)}|{'|'.join(codes)})"


def _path_regex(path: str) -> str:
    """A URL path as a regex body: each '/' raw or %2F, each unreserved character raw or percent-encoded in
    either case, anything else as itself."""
    return "".join(_SLASH if c == "/" else _encoded(c) if _UNRESERVED_SEGMENT.fullmatch(c) else re.escape(c)
                   for c in path)


def _exclude_regex(path: object, base: str = "") -> str:
    """One excluded path (an exact path, or a `/*` or `/**` prefix, route_model's grammar) as a context
    exclusion: that path below `base` (a target's base path, as '/app'; '' at the root) and everything under
    it, any case, each character raw or percent-encoded. A segment must be unreserved characters only, so the
    path and the URL ZAP sees (always encoded) cannot differ: input.load validates with this very function, so
    what passes is what ZAP enforces."""
    stem = path.removesuffix("/**").removesuffix("/*") if isinstance(path, str) else ""
    segments = stem.rstrip("/").split("/")[1:]
    if not stem.startswith("/") or not segments or not all(_UNRESERVED_SEGMENT.fullmatch(s) for s in segments):
        raise ValueError(f"exclude path {path!r} must be a path below '/' of letters, digits and . _ ~ - "
                         "only, optionally ending in /* or /**")
    body = _path_regex(base + "/" + "/".join(segments))
    return f"^{_ANY_ORIGIN}(?i:{body})(?:(?:/|%2[Ff]|[;?#]).*)?$"


def _bases(targets: Iterable[ZapTarget]) -> list[str]:
    """The base paths the targets sit at ('' for the root, always first; '/app' for http://h/app/): a route
    path, and so an excluded one, is below its target's base."""
    found = {urlsplit(str(t.get("base_url") or "")).path.rstrip("/") for t in targets}
    return [""] + sorted(found - {""})


def is_local_host(host: str) -> bool:
    """Whether `host` (a URL's hostname: lowercased, no brackets) is this machine: localhost, or a loopback
    or unspecified address."""
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback or address.is_unspecified


THIS_MACHINE = frozenset({"host.docker.internal"})  # besides loopback: the Docker host, from a container


def is_this_machine(host: str) -> bool:
    """Whether a URL's host is this machine (or, from a container, the Docker host)."""
    return is_local_host(host) or host in THIS_MACHINE


def _origin(url: object) -> str | None:
    """`scheme://host[:port]`, canonical: userinfo dropped, scheme and host lowercased, a default port
    (:80 for http, :443 for https) dropped. None for anything that isn't an http(s) URL."""
    if not isinstance(url, str):
        return None
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return None
    scheme, host = parts.scheme.lower(), parts.hostname  # hostname: lowercased, no userinfo
    if scheme not in _DEFAULT_PORTS or not host:
        return None
    host = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host}" + (f":{port}" if port not in (None, _DEFAULT_PORTS[scheme]) else "")


def _origin_prefix(origin: str) -> str:
    """The origin-matching prefix of an anchored URL regex (case-insensitive, with an optional
    spelled-out default port), without anchors or a trailing path matcher -- usable as
    filter_regex's `origin_rx`. The port can't be a prefix of a longer one (P12), and an origin on
    its default port also matches a URL that spells that port out."""
    parts = urlsplit(origin)
    spelled_default = "" if parts.port else f"(?::{_DEFAULT_PORTS[parts.scheme]})?"
    return f"(?i:{re.escape(origin)}){spelled_default}"


def _origin_regex(origin: str) -> str:
    """Full match on this origin only, any case."""
    return f"^{_origin_prefix(origin)}(?:[/?#].*)?$"


def _is_root(url: str) -> bool:
    """True if `url` is an origin's bare root -- empty or `/` path, no query or fragment."""
    parts = urlsplit(url)
    return parts.path in ("", "/") and not parts.query and not parts.fragment


def _context(name: str, origins: list[str], exclude: list[str] = ()) -> dict:
    """A ZAP context named name covering the given origins (one path regex each), minus any excluded path
    regexes."""
    context = {"name": name, "urls": origins, "includePaths": [_origin_regex(o) for o in origins]}
    if exclude:
        context["excludePaths"] = list(exclude)
    return context


def _pass_jobs(context: str, seeds: list[str], safe_methods_only: bool, active_scan: bool = True) -> list[dict]:
    """One scan pass's jobs in context: a requestor for the seed URLs, the spider, a passive-scan wait and
    (unless not `active_scan`) the active scan, each bounded by its setting; safe_methods_only turns off form
    posting and the method-switching rules."""
    jobs: list[dict] = []
    if seeds:
        jobs.append({"type": "requestor", "requests": [{"url": url, "method": "GET"} for url in seeds]})
    spider: dict = {"context": context, "maxDuration": settings.AIDW_ZAP_SPIDER_MINUTES}
    active: dict = {"context": context, "maxScanDurationInMins": settings.AIDW_ZAP_ACTIVE_MINUTES}
    if safe_methods_only:
        spider["postForm"] = False
        active["policyDefinition"] = {
            "rules": [{"id": rule, "name": name, "threshold": "Off"} for rule, name in _METHOD_SWITCHING_RULES]
        }
    jobs.append({"type": "spider", "parameters": spider})
    jobs.append({"type": "passiveScan-wait", "parameters": {"maxDuration": settings.AIDW_ZAP_PASSIVE_WAIT_MINUTES}})
    if active_scan:
        jobs.append({"type": "activeScan", "parameters": active})
    return jobs


def _checked_credential(index: int, credential: object) -> ZapCredential | None:
    """The credential, or ValueError. No message carries the value."""
    if not credential:
        return None
    if not isinstance(credential, dict) or credential.get("kind") not in CREDENTIAL_HEADERS:
        raise ValueError(f"ZAP target {index} has an unknown credential kind")
    value = credential.get("header_value")
    if not isinstance(value, str) or not value.strip() or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError(f"ZAP target {index} has an empty credential or one holding a control character")
    return credential  # type: ignore[return-value]


def build_plan(
    targets: list[ZapTarget],
    seeds: list[str],
    filters: list[dict],
    safe_methods_only: bool,
    report_dir: str,
    report_name: str,
    exclude_paths: list[str],
    active: bool = True,
    user_exclude: Iterable[str] = (),
) -> dict:
    """The AF plan for one scan.
    - `active` False leaves the active scan out of both passes (a passive scan: spider and passive rules).
    - `seeds` are absolute GET URLs; one outside every target's origin is dropped.
    - `filters` are admin rows (`{rule_id, path, reason}`); a malformed one is dropped (usable_filters).
    - `exclude_paths` are the platform's auth plumbing routes (P18), kept out of the signed-in pass.
    - `user_exclude` are the caller's paths the scan never requests: kept out of BOTH passes, at the root and
      below each target's base path.
    - The report lands at `<report_dir>/<report_name>.json`; with a signed-in pass, the anonymous
      pass's report first at `<report_name>-anonymous.json`; the site tree last at `<report_name>-sites.yaml`.

    The plan carries every credential's value in plain text (P12): never log it. No exception
    raised here carries a value or a target URL (a base URL could hold userinfo)."""
    credentials = _origin_credentials(targets)
    if not credentials:
        raise ValueError("a ZAP plan needs at least one target")
    every = list(credentials)
    signed_in = [origin for origin, credential in credentials.items() if credential]
    never = [_exclude_regex(path, base) for path in user_exclude for base in _bases(targets)]
    exclude = [_exclude_regex(path) for path in exclude_paths] + never
    # Keep each auth-gated origin's bare root out of the ANONYMOUS pass: its unauthenticated response
    # is a 307 to the sign-in page, which ZAP flags 10038/10020 ("status 307, expected 200") -- a
    # false positive no app change clears. Excluded from the anonymous context (so the spider won't
    # crawl to it) and dropped from the anonymous seeds (so the requestor won't fetch it), the FP
    # never fires -- without a global alert filter that would also hide a real missing-header finding
    # on the signed-in 200 root. The signed-in context does NOT exclude the root, so that still blocks.
    anon_root_excludes = [f"^{_origin_prefix(origin)}/?(?:[?#].*)?$" for origin in signed_in]

    def seeds_in(origins: list[str]) -> list[str]:
        """The seed URLs on any of the given origins, in order, de-duplicated, none the caller excluded."""
        return list(dict.fromkeys(url for url in seeds if _origin(url) in origins
                                  and not any(re.fullmatch(rx, url) for rx in never)))

    def anon_seeds() -> list[str]:
        """The seeds for the anonymous pass: every seed except the root of an origin that also has a
        signed-in pass."""
        return [u for u in seeds_in(every) if not (_origin(u) in signed_in and _is_root(u))]

    jobs: list[dict] = []
    # Platform defaults first (framework-benign findings, scoped to the Next tier's origin), then
    # the admin's own filters.
    alert_filters = default_filters(targets) + [
        {"ruleId": rule, "newRisk": "False Positive", "url": regex, "urlRegex": True}
        for rule, regex in usable_filters(filters)
    ]
    if alert_filters:
        jobs.append({"type": "alertFilter", "alertFilters": alert_filters})
    if safe_methods_only:
        jobs.append({"type": "script", "parameters": {
            "action": "add", "type": "httpsender", "engine": "ECMAScript : Graal.js",
            "name": "aidw-safe-methods", "inline": _SAFE_METHODS_JS,
        }})
    jobs += _pass_jobs(_ANONYMOUS, anon_seeds(), safe_methods_only, active)
    if signed_in:
        jobs.append({"type": "report", "parameters": {
            "template": REPORT_TEMPLATE, "reportDir": report_dir, "reportFile": report_name + ANONYMOUS_REPORT_SUFFIX,
        }})
        jobs.append(_replacer_job(credentials, signed_in))
        jobs += _pass_jobs(_SIGNED_IN, seeds_in(signed_in), safe_methods_only, active)
    jobs.append({"type": "report", "parameters": {
        "template": REPORT_TEMPLATE, "reportDir": report_dir, "reportFile": report_name,
    }})
    jobs.append({"type": "export", "parameters": {
        "type": "yaml", "source": "sitestree", "fileName": f"{report_dir}/{report_name}{SITES_SUFFIX}",
    }})
    contexts = [_context(_ANONYMOUS, every, anon_root_excludes + never)] + (
        [_context(_SIGNED_IN, signed_in, exclude)] if signed_in else [])
    return {
        "env": {
            "contexts": contexts,
            "parameters": {"failOnError": True, "failOnWarning": False, "progressToStdout": False},
        },
        "jobs": jobs,
    }


def _origin_credentials(targets: list[ZapTarget]) -> dict[str, ZapCredential | None]:
    """Each target origin with its credential (None = anonymous only), in target order. Raises ValueError
    -- never naming a value or a URL beyond its origin -- for a non-http(s) target or a second, different
    credential for the same origin; repeating a target with the same credential, or none, is fine."""
    credentials: dict[str, ZapCredential | None] = {}
    for index, target in enumerate(targets):
        origin = _origin(target.get("base_url"))
        if origin is None:
            raise ValueError(f"ZAP target {index} is not an http(s) URL")
        credential = _checked_credential(index, target.get("credential"))
        held = credentials.get(origin)
        if credential and held and credential != held:
            raise ValueError(f"ZAP target {index} ({origin}) was given a second, different credential: one per site")
        credentials[origin] = credential or held
    return credentials


def _replacer_job(credentials: dict[str, ZapCredential | None], signed_in: list[str]) -> dict:
    """The replacer job that adds each signed-in origin's credential header to every request to it."""
    return {"type": "replacer", "parameters": {"deleteAllRules": True}, "rules": [
        {
            "description": f"aidw {credentials[origin]['kind']} for {origin}",
            "url": _origin_regex(origin),
            "matchType": "req_header",
            "matchString": CREDENTIAL_HEADERS[credentials[origin]["kind"]],
            "matchRegex": False,
            "replacementString": credentials[origin]["header_value"],
        }
        for origin in signed_in
    ]}


def _demo() -> None:
    """`python -m appscan.zap_plan`. No default value is pinned here: the caps are read through settings
    (or patched), so an operator's env override can't fail this check."""
    api: Any
    bad: Any
    bearer: Any
    contexts: Any
    cookie: Any
    csp: Any
    job: Any
    jobs: Any
    json: Any
    napi: Any
    nd: Any
    nweb: Any
    patch: Any
    plan_for: Any
    plumbing: Any
    replacer: Any
    rules: Any
    spider_now: Any
    svc: Any
    targets: Any
    types: Any
    upper: Any
    url: Any
    web: Any
    def _s01_both_passes_anonymous_over_e() -> None:
        """Self-check of a full plan over three tiers: both passes, the anonymous pass first, every job
        shape and the credential replacer."""
        nonlocal api, bearer, contexts, cookie, job, jobs, json, patch, plan_for, plumbing, replacer, spider_now, svc, targets, types, web
        import json
        from unittest.mock import patch

        web, api, svc = "http://127.0.0.1:3100", "http://127.0.0.1:3101", "http://127.0.0.1:3102"
        cookie, bearer = "aidw_session=demo-cookie-value-1", "Bearer demo-bearer-value-1"
        targets = [
            {"base_url": web + "/", "credential": {"kind": "cookie", "header_value": cookie}},
            {"base_url": api, "credential": {"kind": "bearer", "header_value": bearer}},
            {"base_url": svc, "credential": None},
        ]
        seeds = [web + "/dashboard", api + "/api/items", svc + "/health", web + "/dashboard",
                 "http://evil.example/x", "/relative", "not a url", "HTTP://127.0.0.1:3100/upper"]
        filters = [
            {"rule_id": 10038, "path": "/api/**", "reason": "API answers JSON only"},
            {"rule_id": " 10020 ", "path": "/health", "reason": "probe endpoint"},
            {"rule_id": 10021, "path": "/**", "reason": "whole app: rejected"},
            {"rule_id": "abc", "path": "/x", "reason": "bad rule id"},
            {"rule_id": "²", "path": "/x", "reason": "superscript two is a digit, not a decimal"},
            {"rule_id": "1", "path": 5, "reason": "not a string"},
            "not a row",
        ]
        plumbing = ["/api/auth", "/api/auth/*", "/signout", "/MicrosoftIdentity/*"]

        def plan_for(*, safe=False, plan_targets=targets, plan_seeds=seeds, plan_filters=filters, exclude=plumbing):
            """Builds a plan for the self-check's targets with the given overrides."""
            return build_plan(plan_targets, plan_seeds, plan_filters, safe, "/home/vscode/aidw/zap/run-1", "zap-report", exclude)

        plan = plan_for()
        json.dumps(plan)  # the caller writes it as JSON
        jobs = plan["jobs"]
        types = [job["type"] for job in jobs]

        # Both passes: anonymous over every target, then the replacer and a signed-in pass over the
        # credentialed targets only, each with its own context.
        # Plan rev 4 B: a report after the anonymous pass (a later job error or the budget can't lose its
        # alerts: failOnError stops the plan, never unwrites a file), the final report, and the site-tree
        # export LAST (its failure can never stop a report being written).
        assert types == ["alertFilter", "requestor", "spider", "passiveScan-wait", "activeScan", "report", "replacer",
                         "requestor", "spider", "passiveScan-wait", "activeScan", "report", "export"], types
        contexts = {c["name"]: c for c in plan["env"]["contexts"]}
        assert contexts[_ANONYMOUS]["urls"] == [web, api, svc] and contexts[_SIGNED_IN]["urls"] == [web, api], contexts
        assert [j["parameters"]["context"] for j in jobs if j["type"] in ("spider", "activeScan")] == [
            _ANONYMOUS, _ANONYMOUS, _SIGNED_IN, _SIGNED_IN]
        replacer = types.index("replacer")
        assert cookie not in json.dumps(jobs[:replacer]) and bearer not in json.dumps(jobs[:replacer]), "anonymous pass"
        requestors = [j["requests"] for j in jobs if j["type"] == "requestor"]
        def _s01_scope_and_reports() -> None:
            """Self-check, second half: the in-scope URLs per pass, no stdout echo, and traditional-json reports only (P12)."""
            nonlocal job, spider_now
            in_scope = [web + "/dashboard", api + "/api/items", svc + "/health", "HTTP://127.0.0.1:3100/upper"]
            assert [r["url"] for r in requestors[0]] == in_scope, requestors
            assert [r["url"] for r in requestors[1]] == [u for u in in_scope if not u.startswith(svc)], requestors
            # P12: no stdout echo, traditional-json only.
            assert plan["env"]["parameters"]["progressToStdout"] is False
            reports = [j["parameters"] for j in jobs if j["type"] == "report"]
            assert reports == [{"template": "traditional-json", "reportDir": "/home/vscode/aidw/zap/run-1",
                                "reportFile": "zap-report" + ANONYMOUS_REPORT_SUFFIX},
                               {"template": "traditional-json", "reportDir": "/home/vscode/aidw/zap/run-1",
                                "reportFile": "zap-report"}], reports
            # The export: the whole site tree (spike 2026-11-02: a `context` changes nothing), as YAML.
            assert jobs[-1] == {"type": "export", "parameters": {
                "type": "yaml", "source": "sitestree", "fileName": "/home/vscode/aidw/zap/run-1/zap-report" + SITES_SUFFIX}}, jobs[-1]
            # The caps come from the settings, read live (compared with settings, never a pinned number).
            caps = {"spider": ("maxDuration", settings.AIDW_ZAP_SPIDER_MINUTES),
                    "passiveScan-wait": ("maxDuration", settings.AIDW_ZAP_PASSIVE_WAIT_MINUTES),
                    "activeScan": ("maxScanDurationInMins", settings.AIDW_ZAP_ACTIVE_MINUTES)}
            for job in jobs:
                if job["type"] in caps:
                    key, value = caps[job["type"]]
                    assert job["parameters"][key] == value, job
            spider_now = settings.AIDW_ZAP_SPIDER_MINUTES
        return _s01_scope_and_reports()
    _s01_both_passes_anonymous_over_e()
    def _s02_p18_the_plumbing_routes_are() -> None:
        """Self-check that the plumbing routes stay excluded and that each job's time bound follows its
        live setting."""
        nonlocal bad, rules, url
        with patch.dict(os.environ, {"AIDW_ZAP_SPIDER_MINUTES": str(spider_now + 5), "AIDW_ZAP_ACTIVE_MINUTES": "9",
                                     "AIDW_ZAP_PASSIVE_WAIT_MINUTES": "4"}):
            live = plan_for()["jobs"]
            assert {j["parameters"]["maxDuration"] for j in live if j["type"] == "spider"} == {spider_now + 5}
            assert {j["parameters"]["maxDuration"] for j in live if j["type"] == "passiveScan-wait"} == {4}
            assert {j["parameters"]["maxScanDurationInMins"] for j in live if j["type"] == "activeScan"} == {9}
        assert settings.AIDW_ZAP_SPIDER_MINUTES == spider_now

        # P18: the plumbing routes are excluded from the signed-in context only. The anonymous context
        # excludes just the credentialed origins' bare roots (their unauthenticated 307 is a ZAP FP).
        anon_excl = contexts[_ANONYMOUS]["excludePaths"]
        assert len(anon_excl) == 2, anon_excl  # web and api carry credentials; svc does not
        assert all(any(re.fullmatch(rx, o) and re.fullmatch(rx, o + "/") for rx in anon_excl) for o in (web, api))
        def _s02_signed_in_plumbing_excluded() -> None:
            """Self-check, second half: every sign-in plumbing route (auth, sign-out, any case or encoding) is excluded from the signed-in pass."""
            nonlocal bad, rules, url
            assert not any(re.fullmatch(rx, svc + "/") for rx in anon_excl), "an uncredentialed origin root is still scanned"
            assert not any(re.fullmatch(rx, web + "/dashboard") for rx in anon_excl), "only the bare root, never a sub-page"
            excluded = contexts[_SIGNED_IN]["excludePaths"]
            assert len(excluded) == len(plumbing)
            for url in (web + "/api/auth", web + "/api/auth/signout", api + "/API/Auth/csrf?x=1", web + "/api%2Fauth%2Fsignout",
                        web + "/signout", web + "/signout?callbackUrl=/", web + "/SignOut/", web + "/microsoftidentity/account/signout",
                        web + "/%73ignout", web + "/SIGN%4Fut", web + "/sign%6fut/x", web + "/api%2fauth"):
                assert any(re.fullmatch(rx, url) for rx in excluded), url
            for url in (web + "/api/authors", web + "/signouts", web + "/dashboard", web + "/", web + "/x/signout",
                        web + "/%73ignouts", web + "/sign%20out"):
                assert not any(re.fullmatch(rx, url) for rx in excluded), url
            _s02_bad_paths_refused()
            assert "excludePaths" not in str(plan_for(plan_targets=[targets[2]], exclude=plumbing)["env"]), "no signed-in pass"
            _s02_user_exclusions()

            # One credential per site: each rule full-matches its own origin (port included) and nothing else.
            rules = jobs[replacer]["rules"]
            assert [(r["matchString"], r["replacementString"]) for r in rules] == [("Cookie", cookie), ("Authorization", bearer)]
        return _s02_signed_in_plumbing_excluded()

    def _s02_bad_paths_refused() -> None:
        """Self-check: an exclude path ZAP could not enforce as written is refused."""
        for path in ("/", "/*", "/**", "", "signout", "/a/*/b", None, "/a b", "/a%20b", "/a//b", "/a@b", "/é"):
            try:
                plan_for(exclude=[path])
            except ValueError:
                continue
            raise AssertionError(f"exclude path {path!r} accepted")

    def _s02_user_exclusions() -> None:
        """Self-check: the caller's own exclusions reach BOTH passes, with a credential or without, and drop
        their seeds; under a target with a base path, below that path too (where its routes are)."""
        for plan_targets in (targets, [targets[2]]):
            mine = build_plan(plan_targets, [svc + "/admin/x", svc + "/ok"], [], False, "/r", "zap-report",
                              plumbing, user_exclude=["/admin/**"])
            assert all(any(re.fullmatch(rx, svc + "/Admin/x") for rx in c["excludePaths"])
                       for c in mine["env"]["contexts"]), mine["env"]["contexts"]
            asked = [r["url"] for j in mine["jobs"] if j["type"] == "requestor" for r in j["requests"]]
            assert svc + "/ok" in asked and svc + "/admin/x" not in asked, asked
        mounted = build_plan([{"base_url": svc + "/app", "credential": None}], [svc + "/app/admin/x", svc + "/app/ok"],
                             [], False, "/r", "zap-report", [], user_exclude=["/admin/**"])
        never = mounted["env"]["contexts"][0]["excludePaths"]
        for url, out in ((svc + "/app/admin/users", True), (svc + "/APP/%61dmin", True), (svc + "/admin/x", True),
                         (svc + "/app/ok", False), (svc + "/app/administer", False)):
            assert any(re.fullmatch(rx, url) for rx in never) is out, (url, never)
        asked = [r["url"] for j in mounted["jobs"] if j["type"] == "requestor" for r in j["requests"]]
        assert asked == [svc + "/app/ok"], asked

    _s02_p18_the_plumbing_routes_are()
    def _s03_repeating_a_target_with_the() -> None:
        """Self-check that each credential's replacer rule matches only its own origin, and that malformed
        credentials are refused without echoing the value."""
        nonlocal bad, upper, url
        for rule, own in zip(rules, (web, api)):
            assert re.fullmatch(rule["url"], own) and re.fullmatch(rule["url"], own + "/a/b?c=1"), rule["url"]
            for other in (web, api, svc, own + "0", own.replace("127.0.0.1", "127.0.0.10")):
                if other != own:
                    assert not re.fullmatch(rule["url"], other + "/x"), (rule["url"], other)
        bad_credentials = (
            {"kind": "bearer", "header_value": "Bearer other-value-2"},  # a second credential for one site
            {"kind": "basic", "header_value": "x-value-3"},
            {"kind": "bearer", "header_value": "Bearer v-value-4\r\nX-Injected: 1"},
            {"kind": "cookie", "header_value": "a=value-5\x00"},
            {"kind": "cookie", "header_value": "  "},
            {"kind": "cookie", "header_value": None},
        )
        for twin in bad_credentials:
            try:
                plan_for(plan_targets=targets + [{"base_url": api, "credential": twin}], plan_seeds=[], plan_filters=[])
            except ValueError as exc:
                assert all(v not in str(exc) for v in (bearer, cookie, str(twin["header_value"])) if v and v.strip()), exc
            else:
                raise AssertionError(f"credential {twin['kind']!r} must be refused")
        def _s03_repeats_and_anonymous_only() -> None:
            """Self-check, second half: repeating a target with the same credential (or none) is no conflict, and no credential anywhere means the anonymous pass alone."""
            nonlocal bad, exc, upper, url
            # Repeating a target with the same credential, or with none, is not a conflict.
            same = plan_for(plan_targets=targets + [{"base_url": api, "credential": None}, targets[1]], plan_seeds=[])
            assert len(next(j for j in same["jobs"] if j["type"] == "replacer")["rules"]) == 2
            # No credential anywhere: the anonymous pass alone.
            anonymous = plan_for(plan_targets=[{"base_url": svc, "credential": None}], plan_seeds=[svc + "/"], plan_filters=[])
            assert [j["type"] for j in anonymous["jobs"]] == ["alertFilter", "requestor", "spider", "passiveScan-wait", "activeScan",
                                                              "report", "export"], "a local target: HTTP only site filtered"
            assert [c["name"] for c in anonymous["env"]["contexts"]] == [_ANONYMOUS]
            for bad in ([], [{"base_url": "ftp://x:1", "credential": None}], [{"base_url": "http://u:pw-secret@h:99999", "credential": None}]):
                try:
                    plan_for(plan_targets=bad)
                except ValueError as exc:
                    assert "pw-secret" not in str(exc), exc
                    continue
                raise AssertionError(f"build_plan accepted targets {bad!r}")

            # Origins are canonical, so the replacer's regex matches what ZAP sends.
            assert _origin("http://user:pw@H:1/x") == "http://h:1"
            assert _origin("HTTP://Example.COM:80/") == "http://example.com" and _origin("https://h:443/a") == "https://h"
            assert _origin("https://h:8443") == "https://h:8443" and _origin("http://[::1]:3100/") == "http://[::1]:3100"
            for bad in ("ftp://h:1", "http://h:99999", "http://", "/x", None, 7):
                assert _origin(bad) is None, bad
            plain = _origin_regex("http://example.com")
            for url in ("http://example.com", "http://example.com:80/x", "HTTP://EXAMPLE.com/x?y"):
                assert re.fullmatch(plain, url), url
            for url in ("http://example.com:8080/x", "http://example.com.evil/x", "https://example.com/x"):
                assert not re.fullmatch(plain, url), url
            upper = plan_for(plan_targets=[{"base_url": "http://User:pw@LocalHost:3100", "credential":
                                            {"kind": "bearer", "header_value": bearer}}], plan_seeds=[], plan_filters=[])
        return _s03_repeats_and_anonymous_only()
    _s03_repeating_a_target_with_the()
    def _s04_safe_methods_the_plan_has_no() -> None:
        """Self-check that a safe-methods plan sends nothing but GET."""
        nonlocal job
        rule_url = next(j for j in upper["jobs"] if j["type"] == "replacer")["rules"][0]["url"]
        assert re.fullmatch(rule_url, "http://localhost:3100/api") and "pw" not in json.dumps(upper["env"]), rule_url

        # Safe methods: the plan has no request path for anything but GET.
        safe_jobs = plan_for(safe=True)["jobs"]
        first_request = next(i for i, j in enumerate(safe_jobs) if j["type"] in ("requestor", "spider"))
        sink = [i for i, j in enumerate(safe_jobs) if j["type"] == "script"]
        assert sink and sink[0] < first_request and safe_jobs[sink[0]]["parameters"]["type"] == "httpsender"
        def _s04_safe_jobs_are_read_only() -> None:
            """Self-check, second half: the safe plan's requestors only GET, its spiders post no forms, and its active scans turn off the three unsafe rules."""
            nonlocal job
            assert "SAFE = ['GET', 'HEAD', 'OPTIONS']" in safe_jobs[sink[0]]["parameters"]["inline"]
            assert all(r["method"] == "GET" for j in safe_jobs if j["type"] == "requestor" for r in j["requests"])
            assert [j["parameters"].get("postForm") for j in safe_jobs if j["type"] == "spider"] == [False, False]
            for job in (j for j in safe_jobs if j["type"] == "activeScan"):
                off = {r["id"] for r in job["parameters"]["policyDefinition"]["rules"] if r["threshold"] == "Off"}
                assert off == {20018, 40045, 40048}, off
        return _s04_safe_jobs_are_read_only()
    _s04_safe_methods_the_plan_has_no()
    def _s05_every_valid_filter_becomes_a() -> None:
        """Self-check that every valid alert filter becomes a global alertFilter entry and malformed rows
        are dropped, never raised."""
        nonlocal bad, csp, napi, nd, nweb, url
        assert "script" not in types and all("postForm" not in j["parameters"] and "policyDefinition" not in j["parameters"]
                                             for j in jobs if j["type"] in ("spider", "activeScan"))

        # Every valid filter becomes a global alertFilter entry; malformed rows are dropped, never raised.
        entries = [e for e in jobs[0]["alertFilters"] if e["ruleId"] != _HTTP_ONLY_SITE]
        assert [e["ruleId"] for e in jobs[0]["alertFilters"]][:3] == [_HTTP_ONLY_SITE] * 3, "each local target first"
        assert [(e["ruleId"], e["newRisk"], e["urlRegex"]) for e in entries] == [
            (10038, "False Positive", True), (10020, "False Positive", True)], entries
        assert entries[0]["url"] == filter_regex("/api/**") and entries[1]["url"] == filter_regex("/health")
        assert usable_filters(None) == [] and usable_filters([{"rule_id": "١", "path": "/x"}]) == []

        # P7 grammar.
        assert filter_pattern_problem("/api/**") is None and filter_pattern_problem("/api/health") is None
        for bad in ("", "  ", "/", "/**", "/a*b", "/api/*", "/api*", "/*/x", "/a/**/b", "api/x", " /api",
                    "/api/", "//api", "/api/../x", "/./x", "/a?b", "/a#b", "/a b", "/a%2Fb", "/a%2eb", None, 5, ["/x"]):
            assert isinstance(filter_pattern_problem(bad), str), bad
            try:
                filter_regex(bad)  # type: ignore[arg-type]
            except ValueError:
                continue
            raise AssertionError(f"filter_regex accepted {bad!r}")
        def _s05_filter_regex_matching() -> None:
            """Self-check, second half: a prefix filter matches its subtree in every spelling and nothing beside it, and an exact filter matches only its path."""
            nonlocal csp, napi, nd, nweb, url
            prefix, exact = filter_regex("/api/**"), filter_regex("/health")
            for url in ("http://127.0.0.1:3100/api", "http://127.0.0.1:3101/api/", "https://h:1/api/x/y",
                        "http://h:1/api?x=1", "http://h:1/api/items?q=a/b#frag", "http://h:1/api%2Fx", "http://h:1/api%2fx%2Fy",
                        "http://h:1/api/x..y", "http://h:1/api/.well-known/z", "http://h:1/api/...", "http://h:1/api/a%20b",
                        "http://h:1/api/x?next=/../admin"):
                assert re.fullmatch(prefix, url), url
            for url in ("http://h:1/apiary", "http://h:1/apiary/x", "http://h:1/v1/api/x", "http://h:1/", "http://h:1",
                        "http://h:1/ap", "http://h:1/api.json", "http://h/api/../admin", "http://h/api%2F..%2Fadmin",
                        "http://h/api/%2e%2e/admin", "http://h/api/.%2E/admin", "http://h/api/x/../../admin",
                        "http://h/api/..;/admin", "http://h/api/./x", "http://h/api/..", "http://h/api/%2E%2E%2fadmin"):
                assert not re.fullmatch(prefix, url), url
            for url in ("http://h:1/health", "http://h:1/health?verbose=1", "http://h:1/health#x"):
                assert re.fullmatch(exact, url), url
            for url in ("http://h:1/healthz", "http://h:1/health/x", "http://h:1/health%2Fx", "http://h:1/x/health",
                        "http://h:1/health/../admin"):
                assert not re.fullmatch(exact, url), url
            assert re.fullmatch(filter_regex("/v1.2/a-b_c~d/**"), "http://h:1/v1.2%2Fa-b_c~d/e")
            assert not re.fullmatch(filter_regex("/v1.2/**"), "http://h:1/v1x2/e"), "'.' is literal"

            # Platform default filters: a Next TARGET gets 10038 (scoped to /_next/** + favicon on ITS
            # origin) and 10202 (its origin only); a non-Next tier on another origin gets none, so its own
            # 10038/10202 still block. All three are origin-anchored and dot-segment-safe. Each local target
            # also gets 10106 (HTTP only site) on its own origin.
            nweb, napi = "http://127.0.0.1:3000", "http://127.0.0.1:5080"
            nd = default_filters([{"base_url": nweb + "/", "framework": "Next"}, {"base_url": napi, "framework": "aspnet"}])
            assert [(f["ruleId"], f["urlRegex"]) for f in nd] == [
                (10106, True), (10038, True), (10038, True), (10202, True), (10106, True)], nd
            csp = [f["url"] for f in nd if f["ruleId"] == 10038]
            assert any(re.fullmatch(u, nweb + "/_next/static/chunks/a.js") for u in csp)
            assert any(re.fullmatch(u, nweb + "/_next/image?url=x") for u in csp)
            assert any(re.fullmatch(u, nweb + "/favicon.ico") for u in csp)
        return _s05_filter_regex_matching()
    _s05_every_valid_filter_becomes_a()
    def _s06_two_next_tiers_de_dup_to_one() -> None:
        """Self-check of the framework defaults: two Next tiers de-duplicate to one filter set, each
        scoped to its own origin."""
        assert not any(re.fullmatch(u, nweb + "/notes") for u in csp), "a document still fires 10038"
        assert not any(re.fullmatch(u, napi + "/_next/static/a.js") for u in csp), "other origin not filtered"
        assert not any(re.fullmatch(u, nweb + "/_next/..%2f..%2fadmin") for u in csp), "no path-traversal escape"
        csrf = next(f["url"] for f in nd if f["ruleId"] == _ANTI_CSRF)
        assert re.fullmatch(csrf, nweb + "/notes") and re.fullmatch(csrf, nweb + "/")
        assert not re.fullmatch(csrf, napi + "/items"), "10202 only on the Next origin, never the API tier"
        assert default_filters([]) == []
        # HTTP only site: every target on this machine, on its own origin only; a remote target keeps the alert.
        only = [f["url"] for f in nd if f["ruleId"] == _HTTP_ONLY_SITE]
        assert re.fullmatch(only[0], nweb + "/notes") and re.fullmatch(only[1], napi + "/items")
        assert not re.fullmatch(only[0], napi + "/") and not re.fullmatch(only[0], "http://127.0.0.1:30001/")
        for local in ("http://localhost:8080", "http://[::1]:8080", "http://0.0.0.0:8080", "http://127.0.0.2:8080"):
            assert [f["ruleId"] for f in default_filters([{"base_url": local}])] == [_HTTP_ONLY_SITE], local
        assert [f["ruleId"] for f in default_filters([{"base_url": "http://host.docker.internal:3000"}])] == [
            _HTTP_ONLY_SITE], "the Docker host, from a container: this machine"
        for remote in ("https://staging.example.com", "http://10.0.0.5:8080", "http://localhost.evil.com:8080"):
            assert default_filters([{"base_url": remote, "framework": "aspnet"}]) == [], remote
        assert [f["ruleId"] for f in default_filters([{"base_url": "https://app.example", "framework": "next"}])] == [
            10038, 10038, 10202], "a remote Next target: the Next defaults alone"
        # Two Next tiers de-dup to one set per origin; a bad base_url is skipped.
        assert len(default_filters([{"base_url": nweb, "framework": "next"}, {"base_url": nweb + "/", "framework": "next"}])) == 4
        assert default_filters([{"base_url": "ftp://x", "framework": "next"}]) == []
        # build_plan prepends them: a Next target yields the 3 default filters before any admin filter.
        nxt_jobs = build_plan([{"base_url": nweb + "/", "credential": None, "framework": "next"}], [], [], False, "/d", "r", [])["jobs"]
        assert [f["ruleId"] for j in nxt_jobs if j["type"] == "alertFilter" for f in j["alertFilters"]] == [10106, 10038, 10038, 10202]

        def _s06_auth_gated_next_root() -> None:
            """Self-check, second half: an auth-gated Next target gets the same three default filters as a public one, and build_plan keeps its bare root out of the anonymous pass."""
            # Auth-gated Next target: default_filters no longer adds the root-redirect FP filter (a global
            # one also hid the real finding on the signed-in 200 root); build_plan keeps the anonymous root
            # out of scope instead (asserted next). So an auth-gated target gets the same 3 as a public one.
            auth_t = {"base_url": nweb + "/", "credential": {"kind": "cookie", "header_value": "s=1"}, "framework": "next"}
            assert [f["ruleId"] for f in default_filters([auth_t])] == [10106, 10038, 10038, 10202], default_filters([auth_t])
            assert [f["ruleId"] for f in default_filters([{"base_url": nweb + "/", "credential": None, "framework": "next"}])] == [
                10106, 10038, 10038, 10202]

            # build_plan keeps the credentialed origin's bare root out of the ANONYMOUS pass (dropped from its
            # seeds, excluded from its context) but scans it in the signed-in pass, so a real header gap on
            # the authenticated root still blocks while the unauthenticated 307 FP is never fetched/flagged.
            ag = build_plan([auth_t], [nweb + "/", nweb + "/notes"], [], False, "/d", "r", [])
            ag_ctx = {c["name"]: c for c in ag["env"]["contexts"]}
            ag_req = [j["requests"] for j in ag["jobs"] if j["type"] == "requestor"]
            assert [r["url"] for r in ag_req[0]] == [nweb + "/notes"], ("anonymous seeds drop the bare root", ag_req[0])
            assert any(re.fullmatch(rx, nweb + "/") and re.fullmatch(rx, nweb) for rx in ag_ctx[_ANONYMOUS]["excludePaths"])
            assert not any(re.fullmatch(rx, nweb + "/notes") for rx in ag_ctx[_ANONYMOUS]["excludePaths"]), "sub-page still scanned"
            assert any(r["url"] == nweb + "/" for r in ag_req[1]), "the signed-in pass still scans the authenticated root"
            assert "excludePaths" not in ag_ctx[_SIGNED_IN], "the signed-in context does not exclude the root"
            kinds = [j["type"] for j in build_plan([auth_t], [], [], True, "/d", "r", [], active=False)["jobs"]]
            assert "activeScan" not in kinds and kinds.count("spider") == 2, ("passive: both passes, no active scan", kinds)
            assert [j["type"] for j in ag["jobs"]].count("activeScan") == 2, "active by default"
        return _s06_auth_gated_next_root()
    _s06_two_next_tiers_de_dup_to_one()
    def _s07_the_demo_targets_no_framewor() -> None:
        # The demo targets (local, no framework key) get only HTTP only site, so the filter assertions hold.
        """Self-check that local targets with no framework get only the HTTP only site default, and that the
        ZAP settings round-trip through their formatters with sane defaults."""
        assert {f["ruleId"] for j in plan_for(plan_filters=[], plan_seeds=[])["jobs"] for f in j.get("alertFilters", ())} == {
            _HTTP_ONLY_SITE}, "local targets: HTTP only site alone"

        # The ZAP settings: each a pos_int (0 refused) read from its env var at each access.
        names = sorted(n for n in settings.NAMES if n.startswith("AIDW_ZAP_"))
        assert len(names) == 11, names
        for name in names:
            with patch.dict(os.environ, {name: "0"}):
                try:
                    getattr(settings, name)
                except ValueError:
                    continue
            raise AssertionError(f"{name} accepted 0")
        # P17's guard rail: both passes' job caps fit inside the budget with start-up to spare.
        per_pass = sum(getattr(settings, f"AIDW_ZAP_{n}_MINUTES") for n in ("SPIDER", "PASSIVE_WAIT", "ACTIVE"))
        assert 2 * per_pass * 60 < settings.AIDW_ZAP_TIME_BUDGET_SECONDS, per_pass

        print("zap_plan self-check: ok")
    _s07_the_demo_targets_no_framewor()


if __name__ == "__main__":
    _demo()
