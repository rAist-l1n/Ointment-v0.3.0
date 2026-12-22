import unittest
from threading import Thread
from unittest.mock import patch
from http.client import HTTPConnection
from ointment import Proxy, ThreadingHTTPServer, start_demo, blocked


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.origin = start_demo()
        cls.proxy = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
        cls.proxy.demo_port = cls.origin.server_port
        Thread(target=cls.proxy.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        for server in (cls.proxy, cls.origin):
            server.shutdown()
            server.server_close()

    def request(self, target, method="GET"):
        conn = HTTPConnection("127.0.0.1", self.proxy.server_port, timeout=3)
        try:
            conn.request(method, target)
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def test_forward(self):
        with self.assertLogs(level="INFO") as logs:
            status, body = self.request("http://demo.test/?token=secret")
        self.assertEqual(status, 200)
        self.assertIn(b"crossed the proxy", body)
        self.assertNotIn("secret", str(logs.output))

    def test_head(self):
        self.assertEqual(self.request("http://demo.test/", "HEAD"), (200, b""))

    @patch("pathlib.Path.read_text", return_value="BLOCKED.test # rule")
    def test_rules(self, read):
        self.assertTrue(blocked("sub.blocked.test"))
        self.assertFalse(blocked("unblocked.test"))
        self.assertEqual(self.request("http://blocked.test/")[0], 403)
        read.return_value = "demo.test"
        self.assertEqual(self.request("http://demo.test/")[0], 403)

    def test_connect(self):
        self.assertEqual(self.request("demo.test:443", "CONNECT")[0], 501)

    def test_bad_url(self):
        self.assertEqual(self.request("/")[0], 400)

    def test_private(self):
        self.proxy.demo_port = None
        try:
            self.assertEqual(self.request("http://127.0.0.1/")[0], 403)
        finally:
            self.proxy.demo_port = self.origin.server_port
