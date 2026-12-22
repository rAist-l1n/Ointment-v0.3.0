"""Ointment 0.3.0 | Local HTTP forward proxy."""
import argparse
import dashboard
from time import perf_counter
import http.client
import ipaddress
import logging
import re
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

RULES = Path(__file__).with_name("blocked.txt")


def blocked(host):
    for line in RULES.read_text(encoding="utf-8-sig").splitlines():
        rule = line.partition("#")[0].strip().lower().rstrip(".")
        if rule and (host == rule or host.endswith("." + rule)):
            return True
    return False


class LocalHandler(BaseHTTPRequestHandler):
    timeout = 10

    def log_message(self, *args):
        pass  # Default access logs include the full URL.


class Proxy(LocalHandler):
    def parse_request(self):
        self.started = perf_counter()
        return super().parse_request()

    def record(self, status, decision, reason="Upstream response"):
        dashboard.record(decision, status, self.command, getattr(self, "destination", "-"),
                         round((perf_counter()-self.started)*1000, 2), reason)
        logging.info("%s %s %s %s", decision, status, self.command,
                     getattr(self, "destination", "-"))

    def reject(self, status, reason):
        self.record(status, "DENY" if status == 403 else "ERROR", reason)
        self.send_error(status, reason)

    def do_CONNECT(self):
        self.reject(501, "HTTPS tunnels are disabled")

    def do_GET(self):
        try:
            url = urlsplit(self.path)
            host = (url.hostname or "").lower().rstrip(".")
            if (url.scheme != "http" or url.username is not None
                    or not re.fullmatch(r"[a-z0-9.-]+", host)
                    or url.fragment or url.port == 0):
                raise ValueError
            port = url.port or 80
            self.destination = f"{host}:{port}"
        except ValueError:
            return self.reject(400, "Expected an absolute HTTP URL")

        sent = False
        try:
            if blocked(host):
                return self.reject(403, "Ointment blocked this domain")
            demo = self.server.demo_port
            if demo is not None:
                if host != "demo.test" or port != 80:
                    return self.reject(403, "Demo only")
                address, port = "127.0.0.1", demo
            else:
                if port != 80:
                    return self.reject(403, "Only port 80 is enabled")
                address = socket.gethostbyname(host)
                ip = ipaddress.IPv4Address(address)
                if not ip.is_global or ip.is_multicast or ip.is_reserved:
                    return self.reject(403, "Public IPv4 destinations only")

            # Connect to the checked address without resolving the name again.
            conn = http.client.HTTPConnection(address, port, timeout=8)
            try:
                target = url.path or "/"
                if url.query:
                    target += "?" + url.query
                conn.request(self.command, target, headers={
                    "Host": host, "Connection": "close", "User-Agent": "Ointment/0.3"
                })
                with conn.getresponse() as response:
                    self.record(response.status, "ALLOW")
                    sent = True
                    self.send_response(response.status)
                    for key in ("Content-Type", "Content-Encoding", "Location"):
                        value = response.getheader(key)
                        if value and "\r" not in value and "\n" not in value:
                            self.send_header(key, value)
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if self.command == "GET":
                        while data := response.read(65536):
                            self.wfile.write(data)
            finally:
                conn.close()
        except (OSError, http.client.HTTPException, ValueError):
            if not sent:
                self.reject(502, "Check blocklist and upstream connection")

    do_HEAD = do_GET


class Demo(LocalHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        if self.command == "GET":
            self.wfile.write(b"Ointment works. This request crossed the proxy.\n")

    do_HEAD = do_GET


def start_demo():
    from threading import Thread
    origin = ThreadingHTTPServer(("127.0.0.1", 0), Demo)
    Thread(target=origin.serve_forever, daemon=True).start()
    return origin


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true", help="Offline test mode")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--dashboard-port", type=int, default=8765)
    args = parser.parse_args()
    logging.basicConfig(format="%(asctime)s  %(message)s", level=logging.INFO)
    with ThreadingHTTPServer(("127.0.0.1", args.port), Proxy) as server:
        ui = dashboard.start(args.dashboard_port, server.server_port, args.demo)
        origin = start_demo() if args.demo else None
        server.demo_port = origin.server_port if origin else None
        print(f"OINTMENT 0.3  |  127.0.0.1:{server.server_port}  |  "
              f"{'OFFLINE DEMO' if origin else 'HTTP'}  |  Ctrl+C to stop")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            ui.shutdown()
            ui.server_close()
            if origin:
                origin.shutdown()
                origin.server_close()
