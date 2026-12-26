"""Route syntax: one canonical form for every route, the one pattern matcher, and the concrete URLs a probe
requests (moved from ratifyr's access_rules, route_model and repo_auth_settings).

Routes compare in one canonical form (`canonical_route`): lowercased, no query, and three tokens -- `{}` one
segment, `{?}` zero or one, `{**}` zero or more. A route is read as the set of paths it names
(`route_matches`). `route_as_written` keeps case and a trailing slash, for probing and display, never as a key.
`matches_patterns` is the one matcher for anonymous-allowlist and plumbing patterns (case-insensitive, after
canonicalising). `concrete_paths` turns a route into the paths a probe requests.

Pure: no I/O. `python -m appscan.routes`.
"""

from __future__ import annotations

import re
from itertools import product
from typing import Any
from urllib.parse import urlsplit, urlunsplit

SIGNED_OUT = "signed_out"
PARAM, CATCH_ALL, OPTIONAL = "{}", "{**}", "{?}"
# Bound the pattern work on an untrusted route (one route has at most 2^8 forms, the memoized recursions
# stay polynomial). Shape bounds, not operator knobs.
MAX_ROUTE_CHARS = 512
MAX_ROUTE_SEGMENTS = 32
MAX_ROUTE_WILDCARDS = 8

_TOKENS = (PARAM, OPTIONAL, CATCH_ALL)

# The pattern grammar of the anonymous allowlist and the plumbing list (ratifyr's repo_auth_settings): a
# path of plain segments and `{name}` segments, optionally ending in `/*`.
_PATTERN_RE = re.compile(r"/(?:[A-Za-z0-9._~{}-]+(?:/[A-Za-z0-9._~{}-]+)*)?(?:/\*)?")
_BRACE_SEGMENT_RE = re.compile(r"\{[^{}/]*\}")

# The path: brace groups, Express `:name?` (right after a '/', before '/' or the end) and anything but
# '?'/'#'. The rest is the query and fragment.
_PATH_RE = re.compile(r"(?:\{[^}]*\}|(?<=/):[A-Za-z0-9_]+\?(?=/|$)|[^?#])*")
_OPTIONAL_RE = re.compile(r"\{[^}*]*\?\}|:[a-z0-9_]+\?")
# One alternative per line: the four spellings of a catch-all segment.
_CATCH_ALL_RE = re.compile("|".join((
    r"\[\[?\.\.\.[^\]]+\]\]?",  # Next.js [...x] and [[...x]]
    r"\{\*\*?[^}*]+\}",  # ASP.NET {*x} and {**x}
    r"\{[^}:]+:path\}",  # FastAPI / Starlette {x:path}
    r"<path:[^>]+>",  # Flask <path:x>
)))
_STAR_RE = re.compile(r"\*[a-z0-9_]*")
_PARAM_RE = re.compile(r"\[[^\]]+\]|\{[^}]+\}|<[^>]+>|:.+")

# The auth libraries' own sign-in, callback and sign-out paths and the SPA auth-config endpoint: never probed.
# Probing them as protected would make a fixer lock the very routes sign-in needs; as anonymous, /signin (which
# correctly redirects straight to the IdP) would fail every time. Matched by `matches_patterns`, so case does
# not matter. `/api/auth` sits beside `/api/auth/*` because a catch-all is covered only in every form: Auth.js's
# `api/auth/[...nextauth]` canonicalises to `/api/auth/{**}`, whose absent form is `/api/auth`.
# `/signin/error` is the page a failed sign-in lands on (the stacks' Auth.js error page).
# ponytail: /api/auth/* is Auth.js's whole namespace -- an app could hide a real endpoint there unprobed.
AUTH_PLUMBING_ROUTES: tuple[str, ...] = (
    "/api/auth-config", "/auth-config", "/api/auth", "/api/auth/*", "/signin", "/signin/error", "/signin-oidc",
    "/signout-callback-oidc", "/authentication/*", "/logout", "/log-out", "/signout", "/sign-out",
    "/MicrosoftIdentity/*",
)

UNPROBEABLE = "unprobeable"
UNPROBEABLE_PLUMBING = "unprobeable(plumbing)"
# A segment still holding one of these after substitution can't be requested as written.
_UNPROBEABLE_CHARS = frozenset("{}[]<>:*")


def _token(segment: str, last: bool) -> str:
    """One route segment as a canonical token: a known token as is, an optional, catch-all, `*` (catch-all
    only when last) or parameter pattern as its token, else the literal."""
    if segment in _TOKENS:
        return segment
    if _OPTIONAL_RE.fullmatch(segment):
        return OPTIONAL
    if _CATCH_ALL_RE.fullmatch(segment):
        return CATCH_ALL
    if _STAR_RE.fullmatch(segment):
        return CATCH_ALL if last else PARAM
    return PARAM if _PARAM_RE.fullmatch(segment) else segment


def _segments(path: Any) -> tuple[list[str], bool]:
    """(segments, trailing slash): the path only, empty and dot segments resolved, Next.js route groups and
    parallel slots dropped, case and parameter syntax as written."""
    found = _PATH_RE.match(str(path or "")[:MAX_ROUTE_CHARS])  # cut first; the pattern matches any prefix
    text = found.group(0) if found else ""
    segments: list[str] = []
    for segment in text.split("/"):
        if segment == "..":
            segments = segments[:-1]
        elif segment not in ("", "."):
            segments.append(segment)
    segments = [s for s in segments if not (s.startswith("@") or (s.startswith("(") and s.endswith(")")))]
    return segments, text.endswith("/")


def canonical_route(path: Any) -> str:
    """The one form every route compares in: the path only, lowercased, empty and dot segments resolved,
    Next.js route groups and parallel slots dropped, and each parameter shape a token (`{}`, `{?}`, `{**}`).
    Idempotent. A '%' is never decoded."""
    segments, _ = _segments(path)
    return "/" + "/".join(_token(s.lower(), i == len(segments) - 1) for i, s in enumerate(segments))


def route_as_written(path: Any) -> str:
    """The route as written, for probing and display only, never a key: canonical_route's path, dot segments
    and dropped groups and slots, but case, parameter syntax and a trailing slash kept."""
    segments, trailing = _segments(path)
    return "/" + "/".join(segments) + ("/" if trailing and segments else "")


def _segs(route: Any) -> tuple[str, ...]:
    """A route's canonical segments (empty segments dropped)."""
    return tuple(s for s in canonical_route(route).split("/") if s)


def _normalized(segs: tuple[str, ...]) -> tuple[str, ...]:
    """Each maximal run of tokens between literals in one order that names the same paths: k `{}` then one
    `{**}` when the run holds any (at least k segments), else k `{}` then its `{?}` (k to k+q segments). Two
    spellings of one path set then align the same way in both directions."""
    out: list[str] = []
    run: list[str] = []
    for s in (*segs, None):  # None flushes the last run
        if s in _TOKENS:
            run.append(s)
            continue
        out += [PARAM] * run.count(PARAM) + ([CATCH_ALL] if CATCH_ALL in run else [OPTIONAL] * run.count(OPTIONAL))
        run = []
        if s is not None:
            out.append(s)
    return tuple(out)


def _covers(rule: tuple[str, ...], path: tuple[str, ...]) -> bool:
    """Every path `path` names (it holds no `{?}`) is one `rule` names. Both sides are normalized first; the
    walk is memoized on (rule position, path position)."""
    rule, path = _normalized(rule), _normalized(path)
    memo: dict[tuple[int, int], bool] = {}

    def go(i: int, j: int) -> bool:
        """Whether the rule from position i covers the path from position j (memoized)."""
        if (i, j) not in memo:
            if i == len(rule):
                hit = j == len(path)
            elif j == len(path):
                hit = all(s in (OPTIONAL, CATCH_ALL) for s in rule[i:])
            else:
                x, y = rule[i], path[j]
                if x == CATCH_ALL:  # takes nothing, or takes y and stays
                    hit = go(i + 1, j) or go(i, j + 1)
                elif x == OPTIONAL:  # takes nothing, or exactly one segment
                    hit = go(i + 1, j) or (y != CATCH_ALL and go(i + 1, j + 1))
                elif y == CATCH_ALL:  # one segment or a literal never covers zero-or-more
                    hit = False
                else:
                    hit = (x == PARAM or x == y) and go(i + 1, j + 1)
            memo[(i, j)] = hit
        return memo[(i, j)]
    return go(0, 0)


def route_matches(rule_route: Any, path: Any) -> bool:
    """Whether `rule_route` covers `path`: a concrete path, or another route read as the set of paths it names
    (covered only when every one is). A path-side `{?}` splits into its two cases; a path with more than
    MAX_ROUTE_WILDCARDS of them is unmatched, fail closed."""
    rule, target = _segs(rule_route), _segs(path)
    spots = [i for i, s in enumerate(target) if s == OPTIONAL]
    if len(spots) > MAX_ROUTE_WILDCARDS:
        return False
    for picks in product((False, True), repeat=len(spots)):
        one = dict(zip(spots, picks))  # True: that `{?}` is one segment; False: it is absent
        if not _covers(rule, tuple(PARAM if i in one else s for i, s in enumerate(target) if one.get(i, True))):
            return False
    return True


_CATCH_ALL_SEGMENT_RE = re.compile(r"/\{\*\*\}(?=/|$)")


def _pattern_regex(pattern: str) -> re.Pattern[str] | None:
    """An anonymous-route or plumbing pattern as a regex: `{x}` one segment, a trailing `/*` (group 1) one or
    more; None outside the pattern grammar, which matches nothing (fail closed)."""
    text = str(pattern).lower()
    if not _PATTERN_RE.fullmatch(text):
        return None
    head, tail = (text[:-2], "(/.+)") if text.endswith("/*") else (text, "")
    pieces, at = [], 0
    for found in _BRACE_SEGMENT_RE.finditer(head):
        pieces += [re.escape(head[at:found.start()]), "[^/]+"]
        at = found.end()
    return re.compile("".join(pieces) + re.escape(head[at:]) + tail)


def _pattern_forms(route: str) -> list[str]:
    """Each form a canonical route names, as patterns see it: every `{?}` absent or one segment (`{}`), every
    `{**}` absent or present; [] past MAX_ROUTE_WILDCARDS (unmatched, fail closed)."""
    segs = [s for s in route.split("/") if s]
    spots = [i for i, s in enumerate(segs) if s in (OPTIONAL, CATCH_ALL)]
    if len(spots) > MAX_ROUTE_WILDCARDS:
        return []
    forms = []
    for picks in product((False, True), repeat=len(spots)):
        keep = dict(zip(spots, picks))
        forms.append("/" + "/".join(PARAM if s == OPTIONAL else s for i, s in enumerate(segs) if keep.get(i, True)))
    return forms


def _takes(regex: re.Pattern[str], form: str) -> bool:
    """A present `{**}` (one or more segments) is taken only by a trailing `/*`, never by `{x}`."""
    found = regex.fullmatch(form)
    star = _CATCH_ALL_SEGMENT_RE.search(form)
    return found is not None and (star is None or (regex.groups > 0 and found.start(1) <= star.start()))


def matches_patterns(route: Any, patterns: Any) -> bool:
    """The one matcher for the anonymous allowlist and the auth plumbing: the route canonicalised first (so
    `/public/../admin` is `/admin`), both sides lowercased, a regex fullmatch (never fnmatch, whose `*` crosses
    '/'). A route with a `{?}` or `{**}` is covered only when every form is: `/shop/{?}` needs `/shop` and
    `/shop/*` (or `/shop/{x}`), `/docs/{**}` needs `/docs` and a trailing `/docs/*` -- `{x}` never takes a
    `{**}`."""
    text = canonical_route(route) if route else ""
    regexes = [r for r in map(_pattern_regex, patterns or ()) if r is not None]
    forms = _pattern_forms(text) if text else []
    return bool(forms) and all(any(_takes(r, form) for r in regexes) for form in forms)


def split_method(route: str) -> tuple[str, str]:
    """'POST /api/orders' -> ('POST', '/api/orders'); a bare '/path' -> ('GET', '/path'). Lets discovery
    declare non-GET endpoints (ASP.NET answers 405 from routing for a wrong-method probe, before auth ever
    runs)."""
    parts = route.split(None, 1)
    if len(parts) == 2 and parts[0].isalpha() and parts[1].startswith("/"):
        return parts[0].upper(), parts[1]
    return "GET", route


def is_plumbing(route: Any) -> bool:
    """Whether `route` is auth plumbing (sign-in callbacks and the like) that is never probed."""
    return matches_patterns(route, AUTH_PLUMBING_ROUTES)


def concrete_paths(path: Any) -> list[str]:
    """Every concrete path `path` names: each `{}` becomes `1`; each `{?}` is absent, then `1`; each `{**}` is
    absent, then `1/2`; every combination, absent first, each form judged on its own. Literal segments keep
    their case, and a trailing slash is kept. [] when the route is unprobeable: a literal segment holds one of
    `{ } [ ] < > : *`, or the route is past the shape caps (fail closed)."""
    text = route_as_written(path)
    segments = [s for s in text.split("/") if s]
    tokens = [_token(s.lower(), i == len(segments) - 1) for i, s in enumerate(segments)]
    if len(segments) > MAX_ROUTE_SEGMENTS or sum(t in (OPTIONAL, CATCH_ALL) for t in tokens) > MAX_ROUTE_WILDCARDS:
        return []
    forms: list[list[str]] = [[]]
    for segment, token in zip(segments, tokens):
        expanded = _expand_forms(forms, segment, token)
        if expanded is None:
            return []
        forms = expanded
    slash = "/" if text.endswith("/") else ""
    return list(dict.fromkeys("/" + "/".join(f) + (slash if f else "") for f in forms))


def _expand_forms(forms: list[list[str]], segment: str, token: str) -> list[list[str]] | None:
    """`forms` extended by one route segment (concrete_paths): a `{}` fills `1`, a `{?}` is absent then `1`, a
    `{**}` is absent then `1/2`, a literal is kept as written. None when the literal holds an unprobeable
    character."""
    if token == PARAM:
        return [f + ["1"] for f in forms]
    if token == OPTIONAL:
        return forms + [f + ["1"] for f in forms]
    if token == CATCH_ALL:
        return forms + [f + ["1", "2"] for f in forms]
    if _UNPROBEABLE_CHARS & set(segment):
        return None
    return [f + [segment] for f in forms]


def unprobeable(rule: dict[str, Any]) -> str | None:
    """Why an access rule isn't probed, or None: `unprobeable(plumbing)` when its route is the auth plumbing,
    `unprobeable` when it has no concrete path."""
    if is_plumbing(rule.get("route")):
        return UNPROBEABLE_PLUMBING
    if not concrete_paths(rule.get("route_as_written") or rule.get("route")):
        return UNPROBEABLE
    return None


def probe_url(base: str, path: str) -> str:
    """A concrete path on a base's origin (built with urlunsplit, no query or fragment)."""
    parts = urlsplit(base)
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def _demo_canonical() -> None:
    """canonical_route's syntax table (each row idempotent) and route_as_written."""
    table = [
        ("/Orders//New/?tab=1#top", "/orders/new"), ("/(marketing)/about", "/about"),
        ("/dashboard/@analytics/[id]", "/dashboard/{}"), ("/orders/[id]", "/orders/{}"), ("/users/:id", "/users/{}"),
        ("/api/orders/{id:int}", "/api/orders/{}"), ("/api/orders/{id}", "/api/orders/{}"),
        ("/items/<int:id>", "/items/{}"), ("/items/<id>", "/items/{}"), ("/a/*/b", "/a/{}/b"),
        ("/api/orders/{id?}", "/api/orders/{?}"), ("/api/orders/{id:int?}", "/api/orders/{?}"),
        ("/users/:id?", "/users/{?}"), ("/shop/[[...filters]]", "/shop/{**}"), ("/shop/[...slug]", "/shop/{**}"),
        ("/files/{**rest}", "/files/{**}"), ("/files/{*rest}", "/files/{**}"), ("/files/{rest:path}", "/files/{**}"),
        ("/files/<path:rest>", "/files/{**}"), ("/static/*", "/static/{**}"), ("/v2/*splat", "/v2/{**}"),
        ("/a/./b/../c", "/a/c"), ("/a/{**}/{?}/{}", "/a/{**}/{?}/{}"),
        ("/a/{id?}#x", "/a/{?}"), ("/a?b={c}", "/a"), ("orders", "/orders"), ("", "/"), (None, "/"), ("/?x=1", "/"),
        ("/(auth)", "/"), ("/Admin/[UserId]", "/admin/{}"), ("/users/:id?/edit", "/users/{?}/edit"),
        ("/users/:id?x=1", "/users/{}"), ("/../a", "/a"), ("/admin%2Fnotes", "/admin%2fnotes"),
    ]
    for raw, canon in table:
        assert canonical_route(raw) == canon, (raw, canonical_route(raw), canon)
        assert canonical_route(canon) == canon, canon
    assert canonical_route("/" + "a" * 600) == "/" + "a" * 511  # cut before the regex
    for raw, written in (
        ("/Orders/New/?tab=1#top", "/Orders/New/"), ("/(marketing)/About/", "/About/"), ("/dashboard/@analytics/[Id]", "/dashboard/[Id]"),
        ("/a/./B/../c", "/a/c"), ("/Orders//New", "/Orders/New"), ("/users/:Id?/edit?x=1", "/users/:Id?/edit"),
        ("/api/orders/{id:int?}", "/api/orders/{id:int?}"), ("orders/", "/orders/"), ("", "/"), (None, "/"), ("/", "/"),
        ("/(auth)/", "/"), ("/../A/", "/A/"), ("/admin%2Fnotes", "/admin%2Fnotes"),
    ):
        assert route_as_written(raw) == written, (raw, route_as_written(raw), written)
        assert route_as_written(written) == written and canonical_route(written) == canonical_route(raw), raw


def _demo_route_matches() -> None:
    """route_matches: concrete paths, then pattern coverage (covered only when every path the pattern names is)."""
    assert route_matches("/orders/{}", "/orders/123") and not route_matches("/orders/{}", "/orders")
    assert not route_matches("/orders/{}", "/orders/1/2") and route_matches("/orders/[id]", "/Orders/7?x=1")
    assert route_matches("/docs/{**}", "/docs") and route_matches("/docs/{**}", "/docs/a/b")
    assert route_matches("/shop/{?}", "/shop") and route_matches("/shop/{?}", "/shop/a") and not route_matches("/shop/{?}", "/shop/a/b")
    assert route_matches("/Orders", "/orders") and route_matches("/", "/") and not route_matches("/", "/x")
    assert route_matches("/a/{**}/edit", "/a/x/y/edit") and not route_matches("/a/{**}/edit", "/a/x/y")
    _demo_pattern_coverage()


def _demo_pattern_coverage() -> None:
    """A pattern covers another only when every path the other names matches it; memoized."""
    import time

    for wide, narrow in (("/orders/{**}", "/orders/{}"), ("/orders/{**}", "/orders/{?}"), ("/orders/{?}", "/orders/{}")):
        assert route_matches(wide, narrow) and not route_matches(narrow, wide), (wide, narrow)
    assert route_matches("/x/{?}", "/x/{?}") and route_matches("/a/{**}", "/a/b/{?}") and not route_matches("/a/b", "/a/{}")
    started = time.perf_counter()
    assert not route_matches("/{**}/a" * 8 + "/b", "/a" * 31)  # memoized, not C(31, 8) branches
    assert time.perf_counter() - started < 1, "route_matches must be memoized"
    for one, other in (("/{**}/{}/{**}", "/{}/{**}"), ("/{**}/{}", "/{}/{**}"), ("/{?}/{}/{?}", "/{}/{?}/{?}")):
        assert route_matches(one, other) and route_matches(other, one), (one, other)
    assert route_matches("/{**}", "/{?}" * 8) and not route_matches("/{**}", "/{?}" * 9)


def _demo_matches_patterns() -> None:
    """matches_patterns: one regex matcher for the allowlist and the plumbing."""
    for route, patterns, hit in (
        ("/Health", ["/health"], True), ("/health", ["/HEALTH"], True),  # both sides lowercased
        ("/MicrosoftIdentity/Account/SignOut", ["/microsoftidentity/*"], True),
        ("/health/live", ["/health"], False), ("/health", ["/health/*"], False),  # bare = exact; /* = under it
        ("/public/a/b", ["/public/*"], True), ("/publicity", ["/public/*"], False),
        ("/share/abc", ["/share/{token}"], True), ("/share/{}", ["/share/{token}"], True),  # {x}: one segment
        ("/share/a/b", ["/share/{token}"], False), ("/share", ["/share/{token}"], False),
        ("/t/acme/x", ["/t/{tenant}/*"], True), ("/file-7.txt", ["/file-{id}.txt"], True), ("/fileX7Ytxt", ["/file-{id}.txt"], False),
        # a {?} / {**} route is covered only when every form is -- absent and present -- and a present {**} only
        # by a trailing /* that takes it
        ("/docs/{**}", ["/docs/*"], False), ("/docs/{**}", ["/docs", "/docs/*"], True),
        ("/docs/{**}", ["/docs", "/docs/{x}"], False), ("/shop/{?}", ["/shop/*"], False),
        ("/shop/{?}", ["/shop", "/shop/*"], True), ("/shop/{?}", ["/shop", "/shop/{x}"], True),
        ("/shop/{?}", ["/shop/{x}"], False), ("/a/{**}/b", ["/a/b", "/a/{x}/*"], False),
        ("/a/b/{**}", ["/a/{x}/*"], False), ("/a/b/{**}", ["/a/{x}", "/a/{x}/*"], True),
        ("/a/{}/{?}", ["/a/*"], True), ("/{**}", ["/", "/{x}"], False), ("/{**}", ["/"], False),
        ("/docs/[[...x]]", ["/docs", "/docs/*"], True), ("/docs/[[...x]]", ["/docs/*"], False),
        ("/files/{**rest}", ["/files/*"], False), ("/files/{**rest}", ["/files", "/files/*"], True),
        # the route is canonicalised first: no traversal past a pattern, and raw parameter syntax is a token
        ("/public/../admin", ["/public/*"], False), ("/public/./a/", ["/public/*"], True), ("/a/..", ["/a/{x}"], False),
        ("/blog/[...slug]", ["/blog/{slug}"], False), ("/shop/:id?", ["/shop/{x}"], False),
        ("/orders/[id]", ["/orders/{id}"], True), ("/Public//A?x=1", ["/public/*"], True),
        # never fnmatch: '*' and '?' in a pattern outside the grammar match nothing (fail closed)
        ("/a/b", ["/a*"], False), ("/ab", ["/a?"], False), ("/x", ["*", "/*", "x"], False), ("/x", [], False), (None, ["/"], False),
    ):
        assert matches_patterns(route, patterns) == hit, (route, patterns, hit)


def _demo_probe_side() -> None:
    """concrete_paths, unprobeable, is_plumbing, probe_url and split_method."""
    assert route_as_written("/(shop)/Orders/[Id]/?x=1") == "/Orders/[Id]/"
    assert concrete_paths("/(shop)/Orders/[Id]/?x=1") == ["/Orders/1/"]
    assert concrete_paths("/Admin/Users") == ["/Admin/Users"] and concrete_paths("/") == ["/"]
    for raw, forms in (
        ("/orders/[id]", ["/orders/1"]), ("/users/:id", ["/users/1"]), ("/api/orders/{id:int}", ["/api/orders/1"]),
        ("/items/<int:id>/edit", ["/items/1/edit"]), ("/a/*/b", ["/a/1/b"]), ("/orders/{}", ["/orders/1"]),
        ("/api/orders/{id?}", ["/api/orders", "/api/orders/1"]), ("/users/:id?/edit", ["/users/edit", "/users/1/edit"]),
        ("/shop/[[...filters]]", ["/shop", "/shop/1/2"]), ("/files/{**rest}", ["/files", "/files/1/2"]),
        ("/static/*", ["/static", "/static/1/2"]), ("/docs/{**}", ["/docs", "/docs/1/2"]), ("/x/{?}", ["/x", "/x/1"]),
        ("/a/{?}/b/{**}", ["/a/b", "/a/1/b", "/a/b/1/2", "/a/1/b/1/2"]), ("/a/{?}/{?}", ["/a", "/a/1", "/a/1/1"]),
        ("/[[...all]]/", ["/", "/1/2/"]), ("/Shop/[[...f]]/", ["/Shop/", "/Shop/1/2/"]),
    ):
        assert concrete_paths(raw) == forms, (raw, concrete_paths(raw), forms)
    for odd in ("/file-{id}.txt", "/a/{/:id}", "/x:y", "/items/<int:id>.json", "/a/*b*/c", "/ab/[x]y"):
        assert concrete_paths(odd) == [], (odd, concrete_paths(odd))
    assert concrete_paths("/" + "/s" * 33) == [] and concrete_paths("/{?}" * 9) == []  # past the caps: fail closed
    assert concrete_paths("/{?}" * 8)[-1] == "/1" * 8

    def rule(route: str, written: str | None = None) -> dict[str, Any]:
        """A minimal access-rule dict for `route`, with the as-written form only when it differs."""
        out = {"route": canonical_route(route)}
        return {**out, "route_as_written": written} if written else out
    assert unprobeable(rule("/signin", "/SignIn")) == UNPROBEABLE_PLUMBING
    assert unprobeable(rule("/api/auth/[...nextauth]", "/api/auth/[...nextauth]")) == UNPROBEABLE_PLUMBING
    assert unprobeable(rule("/MicrosoftIdentity/Account/SignIn")) == UNPROBEABLE_PLUMBING  # case-blind
    assert unprobeable(rule("/files/{name}.txt", "/files/{name}.txt")) == UNPROBEABLE
    assert unprobeable(rule("/orders/[id]", "/orders/[id]")) is None and unprobeable(rule("/orders/{}")) is None
    assert unprobeable(rule("/api/{**}")) is None, "a broad rule merely overlapping the plumbing is probed"
    assert is_plumbing("/Signin") and is_plumbing("/api/auth/session") and not is_plumbing("/api/authors")
    assert is_plumbing("/api/auth") and is_plumbing("/api/auth/[...nextauth]") and is_plumbing("/authentication/{action}")
    assert not is_plumbing("/authentication/[...x]"), "no bare /authentication pattern: its absent form is probed"
    assert not is_plumbing("/signin/../admin"), "canonicalised before matching: no traversal past the plumbing"
    assert probe_url("http://localhost:3000", "/Orders/1/") == "http://localhost:3000/Orders/1/"
    assert probe_url("http://127.0.0.1:5080/ignored?q=1", "/api/x") == "http://127.0.0.1:5080/api/x"
    assert split_method("POST /api/orders") == ("POST", "/api/orders") and split_method("/x") == ("GET", "/x")
    assert split_method("delete /api/x") == ("DELETE", "/api/x") and split_method("not a route") == ("GET", "not a route")


# ratifyr's signed-out probe matched the plumbing and the anonymous allowlist with case-sensitive fnmatchcase,
# over a plumbing list without the bare `/api/auth` (and without `/signin/error`, added in appscan 1.2.1). appscan
# has one matcher (matches_patterns over the one list). Every route below gets a different verdict than
# ratifyr's signed-out probe gave it.
_OLD_PLUMBING = tuple(p for p in AUTH_PLUMBING_ROUTES if p not in ("/api/auth", "/signin/error"))
# (route, now plumbing?): was the opposite under fnmatchcase over _OLD_PLUMBING.
_PLUMBING_FLIPS = (
    ("/api/auth", True),  # the bare Auth.js base: no longer probed
    ("/Signin", True), ("/SIGNOUT", True), ("/Logout", True), ("/SignIn-OIDC", True),  # case-blind now
    ("/microsoftidentity/account/signin", True), ("/Api/Auth/session", True),
    ("/signin/", True), ("/signin?returnUrl=/x", True),  # canonicalised: trailing slash and query dropped
    ("/signin/error", True),  # a failed sign-in's own page (1.2.1)
    ("/api/auth/../admin", False),  # fnmatch's '*' crossed '..': now /admin, probed
    ("/authentication/", False), ("/MicrosoftIdentity/", False),  # fnmatch's '*' matched empty: now the bare path, probed
    ("/authentication/[...x]", False),  # a catch-all needs its absent form covered too
)
# (route, patterns, now allowlisted?): was the opposite under fnmatchcase.
_ALLOWLIST_FLIPS = (
    ("/Admin", ["/admin"], True), ("/x?y=1", ["/x"], True),  # case-blind, query dropped
    ("/share/abc", ["/share/{token}"], True),  # {x} is a segment, not literal braces
    ("/health/live", ["/health*"], False), ("/ab", ["/a?"], False), ("/x", ["/*"], False),  # glob outside the grammar
    ("/public/", ["/public/*"], False), ("/public/../admin", ["/public/*"], False),  # canonicalised first
)


def _demo_flips() -> None:
    """Every route whose plumbing or allowlist verdict differs from ratifyr's case-sensitive fnmatchcase."""
    from fnmatch import fnmatchcase

    for route, now in _PLUMBING_FLIPS:
        assert is_plumbing(route) is now, (route, now)
        assert any(fnmatchcase(route, p) for p in _OLD_PLUMBING) is not now, ("not a flip", route)
    for route, patterns, now in _ALLOWLIST_FLIPS:
        assert matches_patterns(route, patterns) is now, (route, patterns, now)
        assert any(fnmatchcase(route, p) for p in patterns) is not now, ("not a flip", route, patterns)
    # and the ones that keep their verdict
    for route in ("/api/auth/a/b", "/api/auth/", "/MicrosoftIdentity/Account/SignIn", "/authentication/{action}"):
        assert is_plumbing(route) and any(fnmatchcase(route, p) for p in _OLD_PLUMBING), route
    for route in ("/MicrosoftIdentity", "/authentication", "/api/authors", "/signin/../admin"):
        assert not is_plumbing(route) and not any(fnmatchcase(route, p) for p in _OLD_PLUMBING), route


def _demo() -> None:
    """Self-check: canonical routes, matching, the probe side and the verdict flips."""
    _demo_canonical()
    _demo_route_matches()
    _demo_matches_patterns()
    _demo_probe_side()
    _demo_flips()
    print("routes self-check: ok")


if __name__ == "__main__":
    _demo()
