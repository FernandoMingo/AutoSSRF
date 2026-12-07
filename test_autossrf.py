import json
import io
import threading
import tempfile
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit
from urllib.request import urlopen

import autossrf


class LabApplication(BaseHTTPRequestHandler):
    def _respond(self, status, body):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _fetch(self, url):
        self.server.fetch_attempts.append(url)
        try:
            with urlopen(url, timeout=2):
                pass
        except OSError as exc:
            self.server.fetch_errors.append(str(exc))

    def do_GET(self):
        path = urlsplit(self.path)
        params = parse_qs(path.query)
        if path.path == "/":
            body = (
                '<a href="/fetch?url=https%3A%2F%2Fseed.invalid%2Fa">fetch</a>'
                '<a href="http://127.0.0.1:1/offsite?url=https%3A%2F%2Fseed.invalid">offsite</a>'
                '<a href="mailto:team@example.test">mail</a>'
                '<form action="/form" method="post">'
                '<input type="url" name="image_url" value="https://seed.invalid/a">'
                '<input type="text" name="caption" value="keep"></form>'
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        elif path.path == "/reject":
            self._respond(403, b"URL input rejected")
        elif path.path == "/error":
            self._respond(500, b"temporary server error")
        elif path.path in ("/fetch", "/getform"):
            self._fetch(params["url"][0])
            self._respond(200, b"fetched")
        elif path.path == "/async":
            threading.Thread(target=self._fetch, args=(params["url"][0],), daemon=True).start()
            self._respond(202, b"queued")
        elif path.path == "/echo":
            self._respond(200, params["url"][0].encode())
        else:
            self._respond(404, b"not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/form":
            values = parse_qs(body.decode())
            callback_url = values.get("source", values.get("image_url"))[0]
        elif self.path == "/openapi":
            callback_url = json.loads(body)["remote"]
        else:
            payload = json.loads(body)
            callback_url = payload["resource"]["endpoint"]
        with urlopen(callback_url, timeout=2):
            pass
        self._respond(200, b"fetched")

    def log_message(self, *_):
        pass


class DiscoveryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), LabApplication)
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"
        cls.server.fetch_attempts = []
        cls.server.fetch_errors = []
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def test_seeded_get_echo_reject_and_nested_json(self):
        discover = getattr(autossrf, "discover", None)
        self.assertTrue(callable(discover), "reusable discovery interface is missing")
        config = {
            "base_url": self.base_url,
            "callback_base_url": "http://127.0.0.1:0",
            "listen_host": "127.0.0.1",
            "listen_port": 0,
            "callback_wait": 0.1,
            "crawl": False,
            "seed_endpoints": [
                {"url": "/fetch", "method": "GET", "params": {"url": "https://seed.invalid/a"}},
                {"url": "/echo", "method": "GET", "params": {"url": "https://seed.invalid/a"}},
                {"url": "/reject", "method": "GET", "params": {"image_url": "https://seed.invalid/a"}},
                {"url": "/error", "method": "GET", "params": {"url": "https://seed.invalid/a"}},
                {"url": "/form", "method": "POST", "form": {"source": "https://seed.invalid/a", "label": "keep"}},
                {"url": "/getform", "method": "GET", "form": {"url": "https://seed.invalid/a", "label": "keep"}},
                {
                    "url": "/json",
                    "method": "POST",
                    "json": {"resource": {"endpoint": "https://seed.invalid/a"}},
                },
            ],
        }
        findings = discover(config)
        by_key = {(f.endpoint_url.rsplit("/", 1)[-1], f.parameter_name): f for f in findings}

        self.assertEqual(by_key[("fetch", "url")].status, "confirmed")
        self.assertTrue(by_key[("fetch", "url")].callback_evidence["received"])
        self.assertEqual(by_key[("fetch", "url")].method, "GET")
        self.assertEqual(by_key[("echo", "url")].status, "candidate")
        self.assertFalse(by_key[("echo", "url")].callback_evidence["received"])
        self.assertEqual(by_key[("reject", "image_url")].status, "blocked")
        self.assertEqual(by_key[("error", "url")].status, "inconclusive")
        self.assertEqual(by_key[("form", "source")].status, "confirmed")
        self.assertEqual(by_key[("form", "source")].parameter_location, "form")
        self.assertEqual(by_key[("getform", "url")].status, "confirmed")
        self.assertIn("label=keep", by_key[("getform", "url")].request_template["url"])
        self.assertEqual(by_key[("form", "source")].request_template["form"]["label"], "keep")
        self.assertEqual(
            by_key[("json", "resource.endpoint")].request_template["json"]["resource"]["endpoint"],
            "{callback_url}",
        )
        self.assertEqual(by_key[("json", "resource.endpoint")].status, "confirmed")
        self.assertEqual(by_key[("json", "resource.endpoint")].parameter_location, "json")
        self.assertTrue(all(f.probe_id and f.explanation for f in findings))
        self.assertEqual(len({f.probe_id for f in findings}), len(findings))

    def test_cli_prints_machine_readable_json(self):
        config = {
            "base_url": self.base_url,
            "callback_base_url": "http://127.0.0.1:0",
            "listen_host": "127.0.0.1",
            "listen_port": 0,
            "callback_wait": 0,
            "crawl": False,
            "seed_endpoints": [
                {"url": "/echo", "method": "GET", "params": {"url": "https://seed.invalid/a"}}
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "target.json"
            path.write_text(json.dumps(config))
            output = io.StringIO()
            with redirect_stdout(output):
                result = autossrf.main(["--config", str(path), "--json-out", "-"])
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(output.getvalue())[0]["status"], "candidate")

    def test_crawls_local_html_and_finds_get_and_post_inputs(self):
        discover = getattr(autossrf, "discover", None)
        self.assertTrue(callable(discover), "reusable discovery interface is missing")
        findings = discover(
            {
                "base_url": self.base_url + "/",
                "callback_base_url": "http://127.0.0.1:0",
                "listen_host": "127.0.0.1",
                "listen_port": 0,
                "callback_wait": 0.1,
                "seed_endpoints": [],
            }
        )
        by_key = {(f.endpoint_url.rsplit("/", 1)[-1].split("?", 1)[0], f.parameter_name): f for f in findings}
        self.assertEqual(by_key[("fetch", "url")].status, "confirmed")
        self.assertEqual(by_key[("form", "image_url")].status, "confirmed")
        self.assertEqual(by_key[("form", "image_url")].method, "POST")

    def test_openapi_json_schema_example_discovers_url_parameter(self):
        findings = autossrf.discover(
            {
                "base_url": self.base_url,
                "callback_base_url": "http://127.0.0.1:0",
                "listen_host": "127.0.0.1",
                "listen_port": 0,
                "callback_wait": 0.1,
                "crawl": False,
                "openapi_spec": {
                    "openapi": "3.0.0",
                    "paths": {
                        "/fetch": {
                            "get": {
                                "parameters": [{"$ref": "#/components/parameters/RemoteUrl"}]
                            }
                        },
                        "/openapi": {
                            "post": {
                                "requestBody": {
                                    "content": {
                                        "application/json": {
                                            "schema": {
                                                "$ref": "#/components/schemas/RemoteRequest"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    },
                    "components": {
                        "parameters": {
                            "RemoteUrl": {
                                "name": "url",
                                "in": "query",
                                "schema": {"type": "string", "format": "uri"},
                            }
                        },
                        "schemas": {
                            "RemoteRequest": {
                                "type": "object",
                                "properties": {"remote": {"type": "string", "format": "uri"}},
                            }
                        }
                    },
                },
            }
        )
        self.assertEqual(
            {(f.parameter_name, f.status) for f in findings},
            {("remote", "confirmed"), ("url", "confirmed")},
        )

    def test_confirms_delayed_server_side_callback(self):
        findings = autossrf.discover(
            {
                "base_url": self.base_url,
                "callback_base_url": "http://127.0.0.1:0",
                "listen_host": "127.0.0.1",
                "listen_port": 0,
                "callback_wait": 0.5,
                "crawl": False,
                "seed_endpoints": [
                    {"url": "/async", "method": "GET", "params": {"url": "https://seed.invalid/a"}}
                ],
            }
        )
        self.assertEqual(findings[0].status, "confirmed", (self.server.fetch_attempts, self.server.fetch_errors))

    def test_seed_outside_configured_origin_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "outside the configured target origin"):
            autossrf.discover(
                {
                    "base_url": self.base_url,
                    "callback_base_url": "http://127.0.0.1:0",
                    "listen_port": 0,
                    "crawl": False,
                    "seed_endpoints": [{"url": "http://127.0.0.1:1/fetch", "params": {"url": "x"}}],
                }
            )

    def test_request_limit_caps_probes(self):
        findings = autossrf.discover(
            {
                "base_url": self.base_url,
                "callback_base_url": "http://127.0.0.1:0",
                "listen_host": "127.0.0.1",
                "listen_port": 0,
                "callback_wait": 0,
                "crawl": False,
                "max_requests": 1,
                "seed_endpoints": [
                    {"url": "/echo", "params": {"url": "https://seed.invalid/a"}},
                    {"url": "/reject", "params": {"url": "https://seed.invalid/a"}},
                ],
            }
        )
        self.assertEqual(len(findings), 1)

    def test_rejects_callback_url_with_query(self):
        with self.assertRaisesRegex(ValueError, "query or fragment"):
            autossrf.discover(
                {
                    "base_url": self.base_url,
                    "callback_base_url": "http://127.0.0.1:0/?token=x",
                    "listen_port": 0,
                    "crawl": False,
                }
            )

    def test_rejects_callback_port_not_matching_listener(self):
        with self.assertRaisesRegex(ValueError, "Callback URL port"):
            autossrf.discover(
                {
                    "base_url": self.base_url,
                    "callback_base_url": "http://127.0.0.1:8000",
                    "listen_port": 9000,
                    "crawl": False,
                }
            )

    def test_rejects_effective_callback_origin_matching_target(self):
        config = autossrf._config(
            {
                "base_url": "http://lab.example:8000/",
                "callback_base_url": "http://lab.example:0",
                "listen_port": 8000,
                "crawl": False,
            }
        )
        with self.assertRaisesRegex(ValueError, "different origins"):
            autossrf._callback_base(config, SimpleNamespace(port=8000))

    def test_openapi_url_field_absent_from_example_is_probed(self):
        findings = autossrf.discover(
            {
                "base_url": self.base_url,
                "callback_base_url": "http://127.0.0.1:0",
                "listen_host": "127.0.0.1",
                "listen_port": 0,
                "callback_wait": 0.5,
                "crawl": False,
                "openapi_spec": {
                    "openapi": "3.0.0",
                    "paths": {
                        "/openapi": {
                            "post": {
                                "requestBody": {
                                    "content": {
                                        "application/json": {
                                            "schema": {
                                                "type": "object",
                                                "properties": {
                                                    "remote": {"type": "string", "format": "uri"},
                                                    "note": {"type": "string"},
                                                },
                                            },
                                            "example": {"note": "hi"},
                                        }
                                    }
                                }
                            }
                        }
                    },
                },
            }
        )
        by_name = {f.parameter_name: f for f in findings}
        self.assertIn("remote", by_name)
        self.assertEqual(by_name["remote"].status, "confirmed")


if __name__ == "__main__":
    unittest.main()
