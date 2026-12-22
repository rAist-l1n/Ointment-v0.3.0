import json
import tempfile
import unittest
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread
from unittest.mock import patch
import dashboard
import ointment


class DashboardTest(unittest.TestCase):
    def test_history_and_rules(self):
        with tempfile.TemporaryDirectory() as folder:
            rules = Path(folder) / "blocked.txt"
            rules.write_text("blocked.test\n")
            with patch.object(ointment, "RULES", rules), patch.multiple(
                    dashboard, RULES=rules, DB=Path(folder)/"history.db", active=False):
                self.run_session(True)
                self.run_session(False)

    def run_session(self, first):
        origin = ointment.start_demo()
        proxy = ointment.ThreadingHTTPServer(("127.0.0.1", 0), ointment.Proxy)
        proxy.demo_port = origin.server_port
        Thread(target=proxy.serve_forever, daemon=True).start()
        ui = dashboard.start(0, proxy.server_port, True)

        def call(path, code=200, action=None, server=ui, trusted=True):
            client = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
            try:
                if action:
                    client.request("POST", path, json.dumps(dict(action=action, name="demo.test")),
                                   {"Content-Type":"application/json",
                                    "Origin":f"http://127.0.0.1:{ui.server_port}" if trusted else "null"})
                else:
                    client.request("GET", path)
                response = client.getresponse()
                self.assertEqual(response.status, code)
                return response.read()
            finally:
                client.close()

        try:
            target = "http://demo.test/?private=secret"
            if first:
                self.assertIn(b"Overview", call("/"))
                call(target, server=proxy)
                call("/rules", 403, "add", trusted=False)
                call("/rules", action="add")
                call(target, 403, server=proxy)
            else:
                data = json.loads(call("/events"))
                self.assertEqual(data["counts"], {"ALLOW":1,"DENY":1})
                self.assertEqual(data["top"], [["demo.test:80",2]])
                self.assertEqual(sum(data["series"]), 2)
                self.assertIn("demo.test", data["rules"])
                self.assertEqual(len(json.loads(call("/events?q=demo&decision=ALLOW"))["rows"]),1)
                call(target, 403, server=proxy)
                call("/rules", action="remove")
                call(target, server=proxy)
                csv = call("/traffic.csv")
                self.assertNotIn(b"secret", csv)
                self.assertEqual(len(csv.splitlines()),5)
        finally:
            for server in (ui, proxy, origin):
                server.shutdown()
                server.server_close()
