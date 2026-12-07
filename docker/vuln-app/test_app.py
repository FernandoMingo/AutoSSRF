"""Tests for the vuln-app SSRF sinks.

Each test points an endpoint at a local sink server and checks that vuln-app
actually made the server-side request (SSRF) and reflected the response back.
"""

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlencode
from urllib.request import Request, urlopen

import app as vuln_app

SECRET = "internal-secret-page"


class SinkHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.hits.append(self.path)
        body = SECRET.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class VulnAppTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sink = ThreadingHTTPServer(("127.0.0.1", 0), SinkHandler)
        cls.sink.hits = []
        cls.sink_url = f"http://127.0.0.1:{cls.sink.server_port}/secret"
        cls.sink_thread = threading.Thread(target=cls.sink.serve_forever, daemon=True)
        cls.sink_thread.start()

        cls.app = ThreadingHTTPServer(("127.0.0.1", 0), vuln_app.Handler)
        cls.base = f"http://127.0.0.1:{cls.app.server_port}"
        cls.app_thread = threading.Thread(target=cls.app.serve_forever, daemon=True)
        cls.app_thread.start()

    @classmethod
    def tearDownClass(cls):
        for server in (cls.sink, cls.app):
            server.shutdown()
            server.server_close()

    def test_fetch_get_is_ssrf_vulnerable(self):
        with urlopen(self.base + "/fetch?url=" + self.sink_url, timeout=3) as response:
            data = json.loads(response.read())
        self.assertTrue(data["ok"])
        self.assertIn(SECRET, data["body"])
        self.assertIn("/secret", self.sink.hits[-1])

    def test_preview_form_fetches_image_url(self):
        body = urlencode({"image_url": self.sink_url, "size": "thumb"}).encode()
        request = Request(self.base + "/preview", data=body,
                          headers={"Content-Type": "application/x-www-form-urlencoded"})
        with urlopen(request, timeout=3) as response:
            data = json.loads(response.read())
        self.assertTrue(data["ok"])
        self.assertIn(SECRET, data["body"])

    def test_lookup_json_nested_endpoint(self):
        body = json.dumps({"resource": {"endpoint": self.sink_url}}).encode()
        request = Request(self.base + "/lookup", data=body,
                          headers={"Content-Type": "application/json"})
        with urlopen(request, timeout=3) as response:
            data = json.loads(response.read())
        self.assertTrue(data["ok"])
        self.assertIn(SECRET, data["body"])

    def test_non_http_scheme_is_refused(self):
        with urlopen(self.base + "/fetch?url=file:///etc/passwd", timeout=3) as response:
            data = json.loads(response.read())
        self.assertFalse(data["ok"])
        self.assertIn("unsupported scheme", data["error"])

    def test_landing_page_is_crawlable(self):
        with urlopen(self.base + "/", timeout=3) as response:
            html = response.read().decode()
        self.assertIn('action="/preview"', html)
        self.assertIn('name="image_url"', html)


if __name__ == "__main__":
    unittest.main()
