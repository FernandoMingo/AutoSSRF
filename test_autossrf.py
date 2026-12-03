import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from urllib.request import urlopen

import autossrf


class VulnerableHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        values = parse_qs(urlsplit(self.path).query)
        for value in values.get("url", []):
            if value.startswith(self.server.callback_base):
                with urlopen(value, timeout=1):
                    pass
        body = b"request accepted"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class BlindDiscoveryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), VulnerableHandler)
        cls.endpoint = f"http://127.0.0.1:{cls.server.server_port}/fetch"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def test_detects_silent_server_side_fetch(self):
        with autossrf.CallbackReceiver("127.0.0.1", 0) as receiver:
            self.server.callback_base = f"http://127.0.0.1:{receiver.port}"
            found = autossrf.discover_parameters(
                self.endpoint,
                ["unused", "url"],
                self.server.callback_base,
                receiver,
                wait_seconds=0.1,
            )
        self.assertEqual(found, ["url"])

    def test_rejects_empty_parameter_name(self):
        with autossrf.CallbackReceiver("127.0.0.1", 0) as receiver:
            with self.assertRaisesRegex(ValueError, "parameter"):
                autossrf.discover_parameters(self.endpoint, [""], "http://127.0.0.1:8000", receiver)

    def test_no_callback_is_not_confirmed(self):
        with autossrf.CallbackReceiver("127.0.0.1", 0) as receiver:
            callback_base = f"http://127.0.0.1:{receiver.port}"
            found = autossrf.discover_parameters(
                self.endpoint, ["unused"], callback_base, receiver, wait_seconds=0.05
            )
        self.assertEqual(found, [])

    def test_template_detects_callback(self):
        with autossrf.CallbackReceiver("127.0.0.1", 0) as receiver:
            callback_base = f"http://127.0.0.1:{receiver.port}"
            self.server.callback_base = callback_base
            confirmed = autossrf.discover_template(
                f"{self.endpoint}?url={{url}}", callback_base, receiver, wait_seconds=0.1
            )
        self.assertTrue(confirmed)

    def test_template_rejects_same_callback_origin(self):
        with autossrf.CallbackReceiver("127.0.0.1", 0) as receiver:
            with self.assertRaisesRegex(ValueError, "different origins"):
                autossrf.discover_template(
                    f"{self.endpoint}?url={{url}}",
                    self.endpoint.rsplit("/", 1)[0],
                    receiver,
                )


if __name__ == "__main__":
    unittest.main()
