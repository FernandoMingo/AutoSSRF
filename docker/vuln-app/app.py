"""Intentionally SSRF-vulnerable lab web application (AutoSSRF lab: vuln-app).

This is NOT a real service. It exists only to give the AutoSSRF framework a
realistic Server-Side Request Forgery entry point inside the isolated Docker
lab. Every URL the client supplies is fetched server-side with no validation --
that is the whole point of the exercise. It listens on the `edge` network and
is also attached to the `internal` network, so a fetch it performs can reach
services the client cannot reach directly.

Do not run this anywhere reachable from a real network.

Endpoints
  GET  /                 landing page (crawlable links + a form)
  GET  /health           liveness probe, reports the active mode
  GET  /fetch?url=...     fetches `url` server-side (classic SSRF)
  POST /preview           form field `image_url` is fetched (SSRF)
  POST /lookup            JSON {"resource": {"endpoint": "..."}} is fetched
"""

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen

LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 8080
FETCH_TIMEOUT = 5
MAX_BODY_BYTES = 64 * 1024
# A later hardened lab config will branch on this; the default is always vulnerable.
MODE = os.environ.get("VULN_APP_MODE", "vulnerable")

LANDING_PAGE = """<!doctype html>
<html>
<head><title>Snapshot Service (lab)</title></head>
<body>
<h1>Snapshot Service</h1>
<p>Internal link/image preview tool.</p>
<ul>
  <li><a href="/fetch?url=http://example.test/">Fetch a URL</a></li>
</ul>
<form action="/preview" method="post">
  <label>Image URL
    <input type="url" name="image_url" value="http://example.test/">
  </label>
  <input type="hidden" name="size" value="thumb">
  <button type="submit">Preview</button>
</form>
<p>JSON API: POST /lookup with {"resource": {"endpoint": "http://example.test/"}}</p>
</body>
</html>
"""


def fetch_url(url):
    """The SSRF sink: fetch an arbitrary, client-supplied URL server-side.

    This performs no destination validation on purpose (the vulnerable config).
    A later hardened lab config will add allow/deny logic here, so every fetch
    is funnelled through this one function.
    """
    # Parse defensively so malformed URLs return an ordinary failure result.
    if not isinstance(url, str):
        return {"ok": False, "url": url, "error": "invalid URL (not a string)"}
    try:
        parts = urlsplit(url)
    except ValueError:
        return {"ok": False, "url": url, "error": "invalid URL"}
    if parts.scheme not in ("http", "https"):
        return {"ok": False, "url": url, "error": f"unsupported scheme: {parts.scheme or '(none)'}"}
    request = Request(url, headers={"User-Agent": "snapshot-service/1.0"})
    try:
        with urlopen(request, timeout=FETCH_TIMEOUT) as response:
            body = response.read(MAX_BODY_BYTES)
            return {
                "ok": True,
                "url": url,
                "status": response.status,
                "content_type": response.headers.get_content_type(),
                "bytes": len(body),
                "body": body.decode("utf-8", errors="replace"),
            }
    except HTTPError as exc:
        # The request still left the server, so this is a successful fetch.
        return {"ok": True, "url": url, "status": exc.code, "content_type": None, "bytes": 0, "body": ""}
    except (URLError, OSError, ValueError) as exc:
        return {"ok": False, "url": url, "error": str(exc)}


class Handler(BaseHTTPRequestHandler):
    server_version = "snapshot-service/1.0"

    def _send(self, status, body, content_type="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, indent=2)
        payload = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def do_GET(self):
        try:
            parts = urlsplit(self.path)
        except ValueError:
            self._send(400, {"error": "invalid request target"})
            return
        if parts.path == "/":
            self._send(200, LANDING_PAGE, "text/html; charset=utf-8")
        elif parts.path == "/health":
            self._send(200, {"status": "ok", "mode": MODE})
        elif parts.path == "/fetch":
            url = (parse_qs(parts.query).get("url") or [""])[0]
            if not url:
                self._send(400, {"error": "missing 'url' parameter"})
                return
            self._send(200, fetch_url(url))
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        if self.path == "/preview":
            url = (parse_qs(raw.decode("utf-8", errors="replace")).get("image_url") or [""])[0]
            if not url:
                self._send(400, {"error": "missing 'image_url' field"})
                return
            self._send(200, fetch_url(url))
        elif self.path == "/lookup":
            try:
                url = json.loads(raw or b"{}")["resource"]["endpoint"]
            except (ValueError, KeyError, TypeError):
                self._send(400, {"error": 'expected JSON {"resource": {"endpoint": "<url>"}}'})
                return
            self._send(200, fetch_url(url))
        else:
            self._send(404, {"error": "not found"})

    def log_message(self, fmt, *args):
        print(f"vuln-app {self.command} {self.path}")


def main():
    server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), Handler)
    print(f"vuln-app listening on {LISTEN_HOST}:{LISTEN_PORT} (mode={MODE})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
