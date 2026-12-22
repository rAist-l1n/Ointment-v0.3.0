import csv
import io
import json
import logging
import re
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock, Thread
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent
DB = ROOT / "traffic.sqlite"
RULES = ROOT / "blocked.txt"
lock = Lock()
active = False


def connect():
    db = sqlite3.connect(DB)
    db.row_factory = sqlite3.Row
    return db


def record(*fields):
    if not active:
        return
    try:
        with closing(connect()) as db:
            db.execute("INSERT INTO events VALUES(NULL,?,?,?,?,?,?,?)",
                       (int(time.time()), *fields))
            db.commit()
    except sqlite3.Error:
        logging.exception("Traffic history write failed")


def domain(line):
    return line.partition("#")[0].strip().lower().rstrip(".")


def change(action, name):
    if (action not in ("add", "remove") or not 1 <= len(name) <= 253 or
            any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                for part in name.split("."))):
        raise ValueError
    with lock:
        lines = RULES.read_text(encoding="utf-8-sig").splitlines()
        if action == "remove":
            lines = [line for line in lines if domain(line) != name]
        elif name not in map(domain, lines):
            lines.append(name)
        temp = RULES.with_suffix(".tmp")
        temp.write_text("\n".join(lines) + "\n", encoding="utf8")
        temp.replace(RULES)


def snapshot(query):
    page = max(0, min(10000000, int(query.get("page", ["0"])[0])))
    where = " WHERE instr(host,?) AND (?='' OR decision=?)"
    choice = query.get("decision", [""])[0]
    args = (query.get("q", [""])[0].lower(), choice, choice)
    with closing(connect()) as db:
        db.execute("BEGIN")
        counts = dict(db.execute("SELECT decision,count(*) FROM events GROUP BY decision"))
        top = list(map(list, db.execute(
            "SELECT host,count(*) n FROM events WHERE host!='-' GROUP BY host ORDER BY n DESC,host LIMIT 5")))
        minute = int(time.time()) // 60
        series = dict(db.execute(
            "SELECT ts/60,count(*) FROM events WHERE ts>=? GROUP BY 1", ((minute-29)*60,)))
        rows = list(map(dict, db.execute("SELECT * FROM events" + where +
                    " ORDER BY id DESC LIMIT 51 OFFSET ?", (*args, page*50))))
    rules = sorted(set(filter(None, map(domain, RULES.read_text(encoding="utf-8-sig").splitlines()))))
    return dict(counts=counts, top=top, rules=rules, rows=rows[:50], more=len(rows)>50,
                series=[series.get(i, 0) for i in range(minute-29, minute+1)])


class Dashboard(BaseHTTPRequestHandler):
    timeout = 5

    def log_message(self, *args):
        pass

    def valid(self):
        return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"

    def reply(self, data, mime="application/json"):
        self.send_response(200)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if (not self.valid() or self.path != "/rules" or
                self.headers.get("Origin") != "http://" + self.headers["Host"] or
                self.headers.get("Content-Type") != "application/json"):
            return self.send_error(403)
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 1024:
                raise ValueError
            data = json.loads(self.rfile.read(size))
            change(data["action"], data["name"].strip().lower().removesuffix("."))
            self.reply(b"{}")
        except (ValueError, KeyError, TypeError, AttributeError):
            self.send_error(400)
        except OSError:
            self.send_error(500)

    def do_GET(self):
        if not self.valid():
            return self.send_error(403)
        url = urlsplit(self.path)
        try:
            if url.path == "/":
                self.reply(self.server.page, "text/html")
            elif url.path == "/events":
                data = snapshot(parse_qs(url.query))
                data["mode"] = self.server.mode
                self.reply(json.dumps(data).encode())
            elif url.path == "/traffic.csv":
                self.export()
            else:
                self.send_error(404)
        except ValueError:
            self.send_error(400)
        except (OSError, sqlite3.Error):
            self.send_error(500)

    def export(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/csv; charset=utf-8")
        self.send_header("Content-Disposition", "attachment; filename=traffic.csv")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["id","time_utc","decision","status","method","host","ms","reason"])
        with closing(connect()) as db:
            for row in db.execute("SELECT * FROM events ORDER BY id"):
                fields = list(row)
                fields[1] = datetime.fromtimestamp(fields[1], timezone.utc).isoformat()
                if fields[5].startswith(("-", "=", "+", "@")):
                    fields[5] = "'" + fields[5]
                writer.writerow(fields)
                if buf.tell() > 65536:
                    self.wfile.write(buf.getvalue().encode())
                    buf.seek(0)
                    buf.truncate()
        self.wfile.write(buf.getvalue().encode())


def start(port, proxy_port, demo):
    global active
    with closing(connect()) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("""CREATE TABLE IF NOT EXISTS events(
            id INTEGER PRIMARY KEY, ts INTEGER, decision TEXT, status INTEGER,
            method TEXT, host TEXT, ms REAL, reason TEXT)""")
        db.execute("CREATE INDEX IF NOT EXISTS timeline ON events(ts)")
        db.commit()
    active = True
    ui = ThreadingHTTPServer(("127.0.0.1", port), Dashboard)
    ui.page = (ROOT / "dashboard.html").read_bytes()
    ui.mode = ("Offline demo" if demo else "HTTP") + f"  /  127.0.0.1:{proxy_port}"
    Thread(target=ui.serve_forever, daemon=True).start()
    print(f"Dashboard http://127.0.0.1:{ui.server_port}/")
    return ui
