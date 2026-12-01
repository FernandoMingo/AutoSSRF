"""Detect blind SSRF through user-owned out-of-band callbacks."""

import argparse
import math
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

COMMON_PARAMETERS = ("url", "uri", "target", "dest", "destination", "link", "src", "source")
MAX_RESPONSE_BYTES = 1_000_000
TIMEOUT_SECONDS = 5


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class CallbackReceiver:
    def __init__(self, host, port):
        self._events = {}
        self._lock = threading.Lock()
        receiver = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                token = urlsplit(self.path).path.rsplit("/", 1)[-1]
                with receiver._lock:
                    event = receiver._events.get(token)
                if event:
                    event.set()
                self.send_response(204)
                self.end_headers()

            def log_message(self, *_):
                pass

        self._server = ThreadingHTTPServer((host, port), Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_port
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join()

    def new_token(self):
        token = secrets.token_urlsafe(18)
        with self._lock:
            self._events[token] = threading.Event()
        return token

    def wait(self, token, seconds):
        with self._lock:
            event = self._events.pop(token)
        return event.wait(seconds)


def validate_http_url(url):
    parts = urlsplit(url)
    if (
        parts.scheme not in ("http", "https")
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
    ):
        raise ValueError("URLs must be absolute HTTP(S) URLs without credentials")
    try:
        parts.port
    except ValueError as exc:
        raise ValueError(f"Invalid URL port: {url}") from exc
    return parts


def _origin(url):
    parts = validate_http_url(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return parts.scheme, parts.hostname, port


def _get(url, opener):
    request = Request(url, headers={"User-Agent": "AutoSSRF/0.2"})
    try:
        response = opener.open(request, timeout=TIMEOUT_SECONDS)
    except HTTPError as exc:
        response = exc
    with response:
        body = response.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise ValueError("Response exceeded 1 MB")
        return response.status, body


def _callback_url(base_url, token):
    parts = validate_http_url(base_url)
    if parts.query or parts.fragment:
        raise ValueError("Callback base URL cannot contain a query or fragment")
    return f"{base_url.rstrip('/')}/hit/{token}"


def _probe(template, callback_url, callback_base_url, opener):
    if template.count("{url}") != 1:
        raise ValueError("The request template must contain exactly one {url} placeholder")
    target_url = template.replace("{url}", quote(callback_url, safe=""))
    target_parts = validate_http_url(target_url)
    if target_parts.fragment:
        raise ValueError("Target URL cannot contain a fragment")
    if _origin(target_url) == _origin(callback_base_url):
        raise ValueError("The callback and target must use different origins")
    _get(target_url, opener)


def discover_template(template, callback_base_url, receiver, wait_seconds=5):
    if not math.isfinite(wait_seconds) or wait_seconds < 0:
        raise ValueError("Wait time must be finite and non-negative")
    token = receiver.new_token()
    callback_url = _callback_url(callback_base_url, token)
    _probe(template, callback_url, callback_base_url, build_opener(NoRedirect))
    return receiver.wait(token, wait_seconds)


def discover_parameters(endpoint, parameters, callback_base_url, receiver, wait_seconds=5):
    if not math.isfinite(wait_seconds) or wait_seconds < 0:
        raise ValueError("Wait time must be finite and non-negative")
    endpoint_parts = validate_http_url(endpoint)
    if endpoint_parts.fragment:
        raise ValueError("Target endpoint cannot contain a fragment")
    if _origin(endpoint) == _origin(callback_base_url):
        raise ValueError("The callback and target must use different origins")

    names = list(dict.fromkeys(parameters))
    if not names or any(not isinstance(name, str) or not name.strip() for name in names):
        raise ValueError("At least one non-empty parameter name is required")
    if len(names) > 32:
        raise ValueError("At most 32 parameter names can be tested per run")

    opener = build_opener(NoRedirect)
    found = []
    for name in names:
        token = receiver.new_token()
        callback_url = _callback_url(callback_base_url, token)
        query = endpoint_parts.query
        candidate = f"{quote(name, safe='')}={{url}}"
        template_query = f"{query}&{candidate}" if query else candidate
        template = urlunsplit(
            (endpoint_parts.scheme, endpoint_parts.netloc, endpoint_parts.path, template_query, "")
        )
        _probe(template, callback_url, callback_base_url, opener)
        if receiver.wait(token, wait_seconds):
            found.append(name)
    return found


def main(argv=None):
    parser = argparse.ArgumentParser(description="Discover blind SSRF using OAST callbacks")
    targets = parser.add_mutually_exclusive_group(required=True)
    targets.add_argument("--template", help="GET URL containing exactly one {url} placeholder")
    targets.add_argument("--endpoint", help="GET endpoint to probe with common URL parameter names")
    parser.add_argument("--callback-base-url", required=True, help="Public base URL routed to this process")
    parser.add_argument("--listen-host", default="0.0.0.0", help="Callback listener bind address")
    parser.add_argument("--listen-port", type=int, default=8000, help="Callback listener port")
    parser.add_argument("--wait", type=float, default=5, help="Seconds to await each callback")
    parser.add_argument("--param", action="append", help="Parameter to test; repeat to add candidates")
    args = parser.parse_args(argv)

    try:
        with CallbackReceiver(args.listen_host, args.listen_port) as receiver:
            if args.template:
                confirmed = discover_template(args.template, args.callback_base_url, receiver, args.wait)
                found = ["template"] if confirmed else []
            else:
                found = discover_parameters(
                    args.endpoint,
                    args.param or COMMON_PARAMETERS,
                    args.callback_base_url,
                    receiver,
                    args.wait,
                )
    except (OSError, URLError, ValueError) as exc:
        parser.exit(2, f"autossrf: {exc}\n")

    if found:
        print(f"CONFIRMED blind SSRF callback for: {', '.join(found)}")
        return 0
    print("NOT CONFIRMED: no callback received; this does not prove the endpoint is safe")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
