"""appscan's sample app: a tiny web app (Python standard library only) that the appscan Action scans in CI
(.github/workflows/appscan-action.yml), started from appscan.json beside it. Two public pages and their CSS,
and one API route that refuses anyone signed out. It listens on 127.0.0.1 at $PORT (default 3100).

`python3 app.py`
"""

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} - appscan sample</title>
<link rel="stylesheet" href="/site.css">
</head>
<body>
<main>
<h1>{title}</h1>
<p>{text}</p>
<nav><a href="/">Home</a> <a href="/about">About</a></nav>
</main>
</body>
</html>
"""
PAGES = {
    "/": PAGE.format(title="Home", text="A tiny app for the appscan GitHub Action to scan."),
    "/about": PAGE.format(title="About", text="It has two public pages and one API route that needs sign-in."),
}
CSS = """body { margin: 0; font: 18px/1.5 system-ui, sans-serif; color: #111; background: #fff; }
main { max-width: 40rem; margin: 0 auto; padding: 1rem; }
nav a { display: inline-block; padding: 0.75rem 1rem 0.75rem 0; color: #0645ad; }
"""
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'; "
                               "frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


class Handler(BaseHTTPRequestHandler):
    """The pages, the CSS and the API; 404 for anything else."""

    server_version = "sample"
    sys_version = ""

    def end_headers(self) -> None:
        """Every answer, errors included, carries the security headers."""
        for name, value in HEADERS.items():
            self.send_header(name, value)
        super().end_headers()

    def _answer(self, status: int, kind: str, body: str) -> None:
        """One answer."""
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802 -- the standard library's name
        """GET (and HEAD)."""
        path = self.path.split("?", 1)[0]
        if path in PAGES:
            self._answer(200, "text/html; charset=utf-8", PAGES[path])
        elif path == "/site.css":
            self._answer(200, "text/css; charset=utf-8", CSS)
        elif path == "/api/me":
            self._answer(401, "application/json", json.dumps({"error": "sign in first"}))
        else:
            self._answer(404, "text/plain; charset=utf-8", "not found")

    do_HEAD = do_GET

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 -- the standard library's name
        """Quiet."""


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(os.environ.get("PORT", "3100"))), Handler).serve_forever()
