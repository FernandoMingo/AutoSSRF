import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from autossrf import discover


MARKER = "autossrf-canary-unique-marker"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlsplit(self.path)
        if path.path == "/canary":
            self.server.canary_hits += 1
            body = MARKER.encode()
        elif path.path == "/fetch" and parse_qs(path.query).get("url") == [self.server.canary_url]:
            body = MARKER.encode()
        elif path.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", self.server.canary_url)
            self.end_headers()
            return
        else:
            body = b"no fetched response"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class DiscoveryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"
        cls.canary_server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.canary_url = f"http://127.0.0.1:{cls.canary_server.server_port}/canary"
        cls.canary_server.canary_hits = 0
        cls.server.canary_url = cls.canary_url
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.canary_thread = threading.Thread(target=cls.canary_server.serve_forever, daemon=True)
        cls.thread.start()
        cls.canary_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.canary_server.shutdown()
        cls.canary_server.server_close()
        cls.thread.join()
        cls.canary_thread.join()

    def test_confirms_reflected_canary(self):
        self.assertTrue(discover(f"{self.base}/fetch?url={{url}}", self.server.canary_url, MARKER))

    def test_missing_marker_is_not_confirmed(self):
        self.assertFalse(discover(f"{self.base}/other?url={{url}}", self.server.canary_url, MARKER))

    def test_rejects_bad_template(self):
        with self.assertRaises(ValueError):
            discover(f"{self.base}/fetch", self.server.canary_url, MARKER)

    def test_rejects_canary_on_target_origin(self):
        with self.assertRaisesRegex(ValueError, "different origins"):
            discover(f"{self.base}/fetch?url={{url}}", f"{self.base}/canary", MARKER)

    def test_does_not_follow_target_redirect(self):
        before = self.canary_server.canary_hits
        self.assertFalse(discover(f"{self.base}/redirect?url={{url}}", self.server.canary_url, MARKER))
        self.assertEqual(self.canary_server.canary_hits, before + 1)

    def test_rejects_empty_marker(self):
        with self.assertRaisesRegex(ValueError, "must not be empty"):
            discover(f"{self.base}/fetch?url={{url}}", self.server.canary_url, "")

    def test_rejects_url_credentials(self):
        with self.assertRaisesRegex(ValueError, "without credentials"):
            discover(f"http://user:pass@127.0.0.1/fetch?url={{url}}", self.server.canary_url, MARKER)


if __name__ == "__main__":
    unittest.main()
