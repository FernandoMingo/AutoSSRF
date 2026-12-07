"""Seeded SSRF entry-point discovery with correlated HTTP callbacks."""

import argparse
import ipaddress
import json
import math
import secrets
import threading
from collections import deque
from copy import deepcopy
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

URL_PARAMETER_NAMES = {
    "url", "uri", "link", "target", "source", "image_url", "callback",
    "endpoint", "feed", "src", "dest", "destination", "redirect", "next",
    "host", "hostname", "remote", "remote_url", "image", "avatar", "resource",
}
MAX_RESPONSE_BYTES = 1_000_000


@dataclass
class TargetConfig:
    base_url: str
    callback_base_url: str
    seed_endpoints: list = field(default_factory=list)
    openapi_spec: object = None
    crawl: bool = True
    max_pages: int = 20
    listen_host: str = "0.0.0.0"
    listen_port: int = 8000
    timeout: float = 5
    callback_wait: float = 2
    max_requests: int = 100


@dataclass
class SSRFEntryPoint:
    endpoint_url: str
    method: str
    parameter_name: str
    parameter_location: str
    request_template: dict
    status: str
    probe_id: str
    http_response: dict
    callback_evidence: dict
    explanation: str

    def to_dict(self):
        return asdict(self)


@dataclass
class Candidate:
    endpoint_url: str
    method: str
    location: str
    parameter_name: str
    parameter_path: tuple
    data: dict


def _dedupe(candidates):
    unique = {}
    for candidate in candidates:
        key = (candidate.endpoint_url, candidate.method, candidate.location, candidate.parameter_name)
        unique.setdefault(key, candidate)
    return list(unique.values())


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# Redirect-refusing opener is stateless; build it once and reuse across probes.
_OPENER = build_opener(NoRedirect)


class CallbackReceiver:
    def __init__(self, host, port):
        self._events = {}
        self._lock = threading.Lock()
        receiver = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                probe_id = urlsplit(self.path).path.rsplit("/", 1)[-1]
                with receiver._lock:
                    event = receiver._events.get(probe_id)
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

    def new_probe(self):
        probe_id = secrets.token_urlsafe(18)
        with self._lock:
            self._events[probe_id] = threading.Event()
        return probe_id

    def wait(self, probe_id, seconds):
        with self._lock:
            event = self._events[probe_id]
        received = event.wait(seconds)
        with self._lock:
            self._events.pop(probe_id, None)
        return received


def _validate_url(url):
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
    parts = _validate_url(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return parts.scheme, parts.hostname, port


def _config(value):
    config = value if isinstance(value, TargetConfig) else TargetConfig(**value)
    base = _validate_url(config.base_url)
    callback = _validate_url(config.callback_base_url)
    if base.fragment:
        raise ValueError("Target base URL cannot contain a fragment")
    if base.port == 0:
        raise ValueError("Target base URL cannot use port 0")
    if callback.query or callback.fragment:
        raise ValueError("Callback base URL cannot contain a query or fragment")
    if callback.port != 0 and _origin(config.base_url) == _origin(config.callback_base_url):
        raise ValueError("Target and callback collector must use different origins")
    if not isinstance(config.timeout, (int, float)) or not math.isfinite(config.timeout) or config.timeout <= 0:
        raise ValueError("Timeout must be finite and positive")
    if not isinstance(config.callback_wait, (int, float)) or not math.isfinite(config.callback_wait) or config.callback_wait < 0:
        raise ValueError("Callback wait must be finite and non-negative")
    if not isinstance(config.max_requests, int) or isinstance(config.max_requests, bool) or not 1 <= config.max_requests <= 500:
        raise ValueError("Request limit must be between 1 and 500")
    if not isinstance(config.max_pages, int) or not 1 <= config.max_pages <= 50:
        raise ValueError("Crawl limit must be between 1 and 50 pages")
    if not isinstance(config.listen_port, int) or not 0 <= config.listen_port <= 65535:
        raise ValueError("Listener port must be between 0 and 65535")
    if callback.port != 0:
        advertised = callback.port if callback.port is not None else (443 if callback.scheme == "https" else 80)
        if config.listen_port == 0 or advertised != config.listen_port:
            raise ValueError(
                "Callback URL port must be 0 (use the bound listener port) or equal listen_port"
            )
    if config.seed_endpoints is not None and not isinstance(config.seed_endpoints, list):
        raise ValueError("seed_endpoints must be a JSON array")
    return config


def _candidate_value(name, value, input_type=""):
    normalized_name = name.replace("-", "_").lower()
    if input_type.lower() == "url" or normalized_name in URL_PARAMETER_NAMES:
        return True
    if isinstance(value, str):
        sample = value.strip().lower()
        if sample.startswith(("http://", "https://", "//")):
            return True
        try:
            ipaddress.ip_address(sample.strip("[]"))
            return True
        except ValueError:
            pass
        if sample == "localhost":
            return True
        if "." in sample and not any(char.isspace() for char in sample) and not sample.startswith("/"):
            return True
    return False


def _json_leaves(data, path=()):
    if isinstance(data, dict):
        for key, value in data.items():
            yield from _json_leaves(value, (*path, str(key)))
    elif isinstance(data, list):
        for index, value in enumerate(data):
            yield from _json_leaves(value, (*path, str(index)))
    else:
        yield path, data


def _set_path(data, path, value):
    current = data
    for key in path[:-1]:
        current = current[int(key)] if isinstance(current, list) else current[key]
    key = path[-1]
    if isinstance(current, list):
        current[int(key)] = value
    else:
        current[key] = value


def _resolve_endpoint(base_url, endpoint):
    url = urljoin(base_url.rstrip("/") + "/", endpoint)
    if _origin(url) != _origin(base_url):
        raise ValueError(f"Seed endpoint is outside the configured target origin: {endpoint}")
    return url


def _seed_candidates(base_url, seeds):
    candidates = []
    for seed in seeds:
        endpoint = _resolve_endpoint(base_url, seed["url"])
        method = str(seed.get("method", "GET")).upper()
        if method not in ("GET", "POST"):
            continue

        query = dict(parse_qsl(urlsplit(endpoint).query, keep_blank_values=True))
        query.update(seed.get("params", {}))
        query_url_fields = set(seed.get("query_url_fields", []))
        clean_endpoint = endpoint
        for name, value in query.items():
            if name in query_url_fields or _candidate_value(name, value):
                candidates.append(Candidate(clean_endpoint, method, "query", name, (name,), query.copy()))

        form = seed.get("form")
        if isinstance(form, dict):
            form_data = (query | form) if method == "GET" else form
            url_fields = set(seed.get("url_fields", []))
            for name, value in form_data.items():
                if name in url_fields or _candidate_value(name, value):
                    candidates.append(Candidate(clean_endpoint, method, "form", name, (name,), deepcopy(form_data)))

        payload = seed.get("json")
        if isinstance(payload, dict):
            forced_paths = {tuple(path) for path in seed.get("json_url_fields", [])}
            for path, value in _json_leaves(payload):
                name = ".".join(path)
                if path and (path in forced_paths or _candidate_value(path[-1], value)):
                    candidates.append(Candidate(clean_endpoint, "POST", "json", name, path, deepcopy(payload)))

    return _dedupe(candidates)


def _resolve_ref(schema, spec):
    reference = schema.get("$ref") if isinstance(schema, dict) else None
    if not reference or not reference.startswith("#/"):
        return schema, None
    resolved = spec
    try:
        for part in reference[2:].split("/"):
            resolved = resolved[part.replace("~1", "/").replace("~0", "~")]
    except (KeyError, TypeError):
        return schema, reference
    return {**resolved, **{key: value for key, value in schema.items() if key != "$ref"}}, reference


def _schema_payload(schema, path=(), spec=None, refs=()):
    if not isinstance(schema, dict):
        return "", []
    reference = schema.get("$ref")
    if reference in refs:
        return "", []
    if spec is not None:
        schema, reference = _resolve_ref(schema, spec)
    refs = (*refs, reference) if reference else refs
    if schema.get("format", "").lower() in ("uri", "url", "hostname") and path:
        return schema.get("example", schema.get("default", "")), [path]
    for key in ("example", "default"):
        if key in schema:
            value = deepcopy(schema[key])
            paths = [candidate_path for candidate_path, leaf in _json_leaves(value)
                     if candidate_path and _candidate_value(candidate_path[-1], leaf)]
            return value, [(*path, *candidate_path) for candidate_path in paths]
    if schema.get("type") == "object" or "properties" in schema:
        value = {}
        paths = []
        for name, child in schema.get("properties", {}).items():
            child_value, child_paths = _schema_payload(child, (*path, name), spec, refs)
            value[name] = child_value
            child_format = child.get("format", "").lower() if isinstance(child, dict) else ""
            if child_format in ("uri", "url", "hostname"):
                child_paths.append((*path, name))
            paths.extend(child_paths)
        return value, paths
    if schema.get("type") == "array":
        item, paths = _schema_payload(schema.get("items", {}), (*path, "0"), spec, refs)
        return [item], paths
    return "", []


def _merge_payload(skeleton, example):
    """Overlay an OpenAPI example onto the schema-derived skeleton.

    Example values win, but schema-only fields (e.g. url-format properties the
    example omits) are kept so they are still probed.
    """
    if isinstance(skeleton, dict) and isinstance(example, dict):
        merged = dict(skeleton)
        for key, value in example.items():
            merged[key] = _merge_payload(skeleton.get(key), value) if key in skeleton else value
        return merged
    return example


def _openapi_seeds(base_url, spec):
    if not spec:
        return []
    if isinstance(spec, (str, Path)):
        spec = json.loads(Path(spec).read_text())
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        raise ValueError("OpenAPI input must be a JSON document with a paths object")

    seeds = []
    for path, path_item in spec["paths"].items():
        if "{" in path:
            continue
        for method in ("get", "post"):
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue
            endpoint = _resolve_endpoint(base_url, path)
            query, url_fields = {}, []
            for parameter in (path_item.get("parameters") or []) + (operation.get("parameters") or []):
                parameter, _ = _resolve_ref(parameter, spec)
                if parameter.get("in") != "query" or not parameter.get("name"):
                    continue
                name = parameter["name"]
                schema, _ = _resolve_ref(parameter.get("schema") or {}, spec)
                sample = parameter.get("example", schema.get("example", schema.get("default", "")))
                query[name] = sample
                if schema.get("format", "").lower() in ("uri", "url", "hostname"):
                    url_fields.append(name)
            if query:
                seeds.append({"url": endpoint, "method": method.upper(), "params": query, "query_url_fields": url_fields})

            request_body, _ = _resolve_ref(operation.get("requestBody") or {}, spec)
            body_spec = (request_body.get("content") or {}).get("application/json", {})
            if body_spec:
                schema = body_spec.get("schema", {})
                skeleton, url_paths = _schema_payload(schema, spec=spec)
                if "example" in body_spec:
                    payload = _merge_payload(skeleton, body_spec["example"])
                elif body_spec.get("examples"):
                    example = next(iter(body_spec["examples"].values())).get("value", {})
                    payload = _merge_payload(skeleton, example)
                else:
                    payload = skeleton
                seeds.append(
                    {"url": endpoint, "method": "POST", "json": payload, "json_url_fields": url_paths}
                )
    return seeds


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.forms = []
        self.form = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and attrs.get("href"):
            self.links.append(attrs["href"])
        elif tag == "form":
            self.form = {
                "action": attrs.get("action", ""),
                "method": attrs.get("method", "get").upper(),
                "inputs": [],
            }
        elif tag in ("input", "textarea", "select") and self.form and attrs.get("name"):
            self.form["inputs"].append(
                (attrs["name"], attrs.get("type", tag), attrs.get("value", ""))
            )

    def handle_endtag(self, tag):
        if tag == "form" and self.form:
            self.forms.append(self.form)
            self.form = None

    def results(self):
        if self.form:
            self.forms.append(self.form)
            self.form = None
        return self.links, self.forms


def _crawl_candidates(base_url, max_pages, timeout):
    base = _validate_url(base_url)
    origin = _origin(base_url)
    start = urlunsplit((base.scheme, base.netloc, base.path or "/", "", ""))
    queue = deque([start])
    visited = set()
    found = []
    opener = _OPENER

    def add_seed(seed):
        found.extend(_seed_candidates(base_url, [seed]))

    initial_query = dict(parse_qsl(base.query, keep_blank_values=True))
    if initial_query:
        add_seed({"url": start, "method": "GET", "params": initial_query})

    while queue and len(visited) < max_pages:
        current = queue.popleft()
        if current in visited:
            continue
        visited.add(current)
        request = Request(current, headers={"User-Agent": "AutoSSRF/0.3"})
        try:
            response = opener.open(request, timeout=timeout)
        except HTTPError as exc:
            response = exc
        except OSError:
            if current == start:
                raise
            continue
        with response:
            if not 200 <= response.status < 300 or response.headers.get_content_type() != "text/html":
                continue
            body = response.read(MAX_RESPONSE_BYTES + 1)
            if len(body) > MAX_RESPONSE_BYTES:
                continue

        query = dict(parse_qsl(urlsplit(current).query, keep_blank_values=True))
        if query:
            add_seed({"url": current, "method": "GET", "params": query})

        page = PageParser()
        page.feed(body.decode("utf-8", errors="replace"))
        links, forms = page.results()
        for href in links:
            target = urljoin(current, href)
            parts = _validate_url(target) if target.startswith(("http://", "https://")) else None
            if parts is None:
                continue
            target = urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
            if _origin(target) != origin:
                continue
            if parts.query:
                params = dict(parse_qsl(parts.query, keep_blank_values=True))
                add_seed({"url": target, "method": "GET", "params": params})
            elif target not in visited:
                queue.append(target)

        for form in forms:
            if form["method"] not in ("GET", "POST"):
                continue
            target = urljoin(current, form["action"] or current)
            try:
                parts = _validate_url(target)
            except ValueError:
                continue
            target = urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
            if _origin(target) != origin:
                continue
            values = {name: value for name, _, value in form["inputs"]}
            url_fields = [name for name, kind, _ in form["inputs"] if kind.lower() == "url"]
            add_seed(
                {
                    "url": target,
                    "method": form["method"],
                    "form": values,
                    "url_fields": url_fields,
                }
            )

    return _dedupe(found)


def _callback_base(config, receiver):
    parts = _validate_url(config.callback_base_url)
    if parts.port == 0:
        host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
        netloc = f"{host}:{receiver.port}"
        callback_base = urlunsplit((parts.scheme, netloc, parts.path, "", ""))
    else:
        callback_base = config.callback_base_url.rstrip("/")
    if _origin(config.base_url) == _origin(callback_base):
        raise ValueError("Target and callback collector must use different origins")
    return callback_base


def _make_request(candidate, callback_url, timeout):
    data = deepcopy(candidate.data)
    if candidate.location == "json":
        _set_path(data, candidate.parameter_path, callback_url)
        body = json.dumps(data).encode()
        url = candidate.endpoint_url
        headers = {"Content-Type": "application/json"}
    elif candidate.location == "form":
        data[candidate.parameter_name] = callback_url
        if candidate.method == "GET":
            parts = urlsplit(candidate.endpoint_url)
            query = dict(parse_qsl(parts.query, keep_blank_values=True)) | data
            url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))
            body = None
            headers = {}
        else:
            body = urlencode(data).encode()
            url = candidate.endpoint_url
            headers = {"Content-Type": "application/x-www-form-urlencoded"}
    else:
        data[candidate.parameter_name] = callback_url
        parts = urlsplit(candidate.endpoint_url)
        url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(data), ""))
        body = None
        headers = {}

    request = Request(url, data=body if candidate.method == "POST" else None, headers=headers, method=candidate.method)
    opener = _OPENER
    try:
        response = opener.open(request, timeout=timeout)
    except HTTPError as exc:
        response = exc
    with response:
        body = response.read(MAX_RESPONSE_BYTES + 1)
        return response.status, response.headers.get_content_type(), body[:MAX_RESPONSE_BYTES]


def _request_template(candidate):
    data = deepcopy(candidate.data)
    if candidate.location == "json":
        _set_path(data, candidate.parameter_path, "{callback_url}")
        return {"url": candidate.endpoint_url, "method": candidate.method, "json": data}
    data[candidate.parameter_name] = "{callback_url}"
    if candidate.location == "form" and candidate.method == "POST":
        return {"url": candidate.endpoint_url, "method": candidate.method, "form": data}
    parts = urlsplit(candidate.endpoint_url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True)) | data
    url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))
    return {"url": url, "method": candidate.method}


def _classify(response_status, body, error, callback_received):
    if callback_received:
        return "confirmed", "A matching callback proves the server made an HTTP request to the supplied URL.", None
    body_text = body.decode("utf-8", errors="replace").lower()
    rejection = next(
        (
            text
            for text in (
                "url input rejected",
                "rejected url",
                "url was rejected",
                "url blocked",
                "blocked url",
                "invalid url",
                "url not allowed",
                "not allowed url",
            )
            if text in body_text
        ),
        None,
    )
    if rejection:
        return "blocked", f"The application explicitly rejected the URL input with HTTP {response_status}.", rejection
    if error or response_status is None or response_status >= 500:
        return "inconclusive", error or f"The application returned HTTP {response_status}.", None
    if response_status >= 400:
        return "inconclusive", f"The application returned HTTP {response_status} without clear URL-rejection evidence.", None
    return "candidate", "The input was accepted, but no matching server-side callback was observed.", None


def discover(target_config):
    config = _config(target_config)
    seeds = [*(config.seed_endpoints or []), *_openapi_seeds(config.base_url, config.openapi_spec)]
    candidates = _seed_candidates(config.base_url, seeds)
    if config.crawl:
        candidates.extend(_crawl_candidates(config.base_url, config.max_pages, config.timeout))
        candidates = _dedupe(candidates)
    if len(candidates) > config.max_requests:
        candidates = candidates[:config.max_requests]

    findings = []
    with CallbackReceiver(config.listen_host, config.listen_port) as receiver:
        callback_base = _callback_base(config, receiver)
        for candidate in candidates:
            probe_id = receiver.new_probe()
            callback_url = f"{callback_base.rstrip('/')}/hit/{probe_id}"
            template = _request_template(candidate)
            response_status = None
            content_type = None
            response_body = b""
            error = None
            try:
                response_status, content_type, response_body = _make_request(candidate, callback_url, config.timeout)
            except (OSError, ValueError) as exc:
                error = str(exc)
            callback_received = receiver.wait(probe_id, config.callback_wait)
            status, explanation, rejection_evidence = _classify(
                response_status, response_body, error, callback_received
            )
            findings.append(
                SSRFEntryPoint(
                    endpoint_url=candidate.endpoint_url,
                    method=candidate.method,
                    parameter_name=candidate.parameter_name,
                    parameter_location=candidate.location,
                    request_template=template,
                    status=status,
                    probe_id=probe_id,
                    http_response={
                        "status": response_status,
                        "content_type": content_type,
                        "error": error,
                        "rejection_evidence": rejection_evidence,
                    },
                    callback_evidence={"received": callback_received, "callback_url": callback_url if callback_received else None},
                    explanation=explanation,
                )
            )
    return findings


def main(argv=None):
    parser = argparse.ArgumentParser(description="Discover SSRF entry points from an authorized lab config")
    parser.add_argument("--config", required=True, help="JSON target configuration")
    parser.add_argument("--json-out", help="Write machine-readable findings to this path (or - for stdout)")
    args = parser.parse_args(argv)
    try:
        config_path = Path(args.config)
        config = json.loads(config_path.read_text())
        if not isinstance(config, dict):
            raise ValueError("Target config must be a JSON object")
        spec_path = config.get("openapi_spec")
        if isinstance(spec_path, str) and not Path(spec_path).is_absolute():
            config["openapi_spec"] = str(config_path.parent / spec_path)
        findings = discover(config)
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        parser.exit(2, f"autossrf: {exc}\n")

    results = [finding.to_dict() for finding in findings]
    if args.json_out == "-":
        print(json.dumps(results, indent=2))
    elif args.json_out:
        try:
            Path(args.json_out).write_text(json.dumps(results, indent=2) + "\n")
        except OSError as exc:
            parser.exit(2, f"autossrf: {exc}\n")
        print(f"Wrote {len(results)} findings to {args.json_out}")
    else:
        for finding in findings:
            print(
                f"{finding.status.upper():12} {finding.method} {finding.endpoint_url} "
                f"[{finding.parameter_location}:{finding.parameter_name}] - {finding.explanation}"
            )
        print(f"Checked {len(findings)} candidate inputs.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
