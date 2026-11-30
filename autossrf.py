"""In-band SSRF discovery using a user-controlled canary response."""

import argparse
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

MAX_RESPONSE_BYTES = 1_000_000
TIMEOUT_SECONDS = 5


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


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


def _get(url, opener):
    request = Request(url, headers={"User-Agent": "AutoSSRF/0.1"})
    try:
        response = opener.open(request, timeout=TIMEOUT_SECONDS)
    except HTTPError as exc:
        # A non-2xx target response can still contain the fetched canary body.
        response = exc
    with response:
        body = response.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise ValueError("Response exceeded 1 MB")
        return response.status, body.decode("utf-8", errors="replace")


def discover(template, canary_url, marker):
    if not marker:
        raise ValueError("The marker must not be empty")
    if template.count("{url}") != 1:
        raise ValueError("The request template must contain exactly one {url} placeholder")
    validate_http_url(canary_url)
    target_url = template.replace("{url}", quote(canary_url, safe=""))
    validate_http_url(target_url)
    target_origin = urlsplit(target_url)
    canary_origin = urlsplit(canary_url)
    target_port = target_origin.port or (443 if target_origin.scheme == "https" else 80)
    canary_port = canary_origin.port or (443 if canary_origin.scheme == "https" else 80)
    if (target_origin.scheme, target_origin.hostname, target_port) == (
        canary_origin.scheme,
        canary_origin.hostname,
        canary_port,
    ):
        raise ValueError("The canary and target must use different origins")

    opener = build_opener(NoRedirect)
    canary_status, canary_body = _get(canary_url, opener)
    if not 200 <= canary_status < 300 or marker not in canary_body:
        raise ValueError("Canary URL did not return the supplied marker with a 2xx response")

    _, target_body = _get(target_url, opener)
    return marker in target_body


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check a URL-fetch endpoint for in-band SSRF")
    parser.add_argument("--template", required=True, help="GET URL containing exactly one {url} placeholder")
    parser.add_argument("--canary-url", required=True, help="Your HTTP(S) URL that returns the marker")
    parser.add_argument("--marker", required=True, help="Unique text in the canary response body")
    args = parser.parse_args(argv)

    try:
        confirmed = discover(args.template, args.canary_url, args.marker)
    except (OSError, URLError, ValueError) as exc:
        parser.exit(2, f"autossrf: {exc}\n")

    if confirmed:
        print("CONFIRMED: target response contains the canary marker (in-band SSRF)")
        return 0
    print("NOT CONFIRMED: marker was not returned; this does not rule out blind SSRF")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
