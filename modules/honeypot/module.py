"""Honeypot Trap — ভুয়া সার্ভিস সাজিয়ে আক্রমণকারীকে ধরা।

Fake services (listen + log ONLY — never execute, never proxy):
    2222  fake SSH    -> sends an OpenSSH banner, logs who connects
                         and what client banner they send back
    8081  fake HTTP   -> admin login page; every username/password
                         tried is logged, always "invalid credentials"
    2323  fake Telnet -> login: / Password: prompts, captures what
                         is typed, always "Login incorrect"

Every event is stored in data/honeypot.db (SQLite) and shown on this
module's dashboard page.
"""
import html
import json
import socketserver
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from core.db import connect

SSH_PORT = 2222
HTTP_PORT = 8081
TELNET_PORT = 2323

_state = {"servers": [], "running": False}
_lock = threading.Lock()


# ---------------------------------------------------------------- storage
def _db():
    conn = connect("honeypot.db")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS events ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT,"
        " ts TEXT, ip TEXT, port INTEGER, type TEXT, detail TEXT)")
    conn.commit()
    return conn


def log_event(ip, port, type_, detail):
    try:
        conn = _db()
        with conn:
            conn.execute(
                "INSERT INTO events (ts, ip, port, type, detail)"
                " VALUES (?, ?, ?, ?, ?)",
                (datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                 ip, port, type_, detail))
        conn.close()
    except Exception:
        pass  # logging must never crash a fake service


# ---------------------------------------------------------------- fake SSH
class SSHHandler(socketserver.BaseRequestHandler):
    def handle(self):
        ip = self.client_address[0]
        log_event(ip, SSH_PORT, "connection", "TCP connection opened")
        self.request.settimeout(5)
        try:
            self.request.sendall(
                b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n")
            buf = b""
            while b"\n" not in buf and len(buf) < 512:
                chunk = self.request.recv(512)
                if not chunk:
                    break
                buf += chunk
            line = buf.strip().decode("utf-8", "replace")
            if line:
                log_event(ip, SSH_PORT, "banner_grab",
                          f"Client banner: {line}")
                try:
                    more = self.request.recv(1024)
                    if more:
                        log_event(ip, SSH_PORT, "data",
                                  f"{len(more)} bytes after banner"
                                  " (probable auth attempt)")
                except Exception:
                    pass
                self.request.sendall(b"Protocol mismatch.\r\n")
        except Exception:
            pass


# ------------------------------------------------------------- fake Telnet
class TelnetHandler(socketserver.BaseRequestHandler):
    def handle(self):
        ip = self.client_address[0]
        log_event(ip, TELNET_PORT, "connection", "TCP connection opened")
        self.request.settimeout(20)
        try:
            f = self.request.makefile("rwb", buffering=0)
            f.write(b"\r\nUbuntu 22.04 LTS\r\nlogin: ")
            user = f.readline(256).strip().decode("utf-8", "replace")
            f.write(b"Password: ")
            pw = f.readline(256).strip().decode("utf-8", "replace")
            if user or pw:
                log_event(ip, TELNET_PORT, "login_attempt", json.dumps(
                    {"service": "telnet", "username": user,
                     "password": pw}))
            f.write(b"\r\nLogin incorrect\r\n")
        except Exception:
            pass


# ---------------------------------------------------------------- fake HTTP
LOGIN_PAGE = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Router Admin — Login</title>
<style>body{font-family:sans-serif;background:#111;color:#eee;display:flex;
justify-content:center;align-items:center;height:100vh;margin:0}
.box{background:#1e293b;padding:28px;border-radius:10px;width:300px}
input{width:100%;padding:9px;margin:6px 0;box-sizing:border-box}
button{width:100%;padding:9px;background:#2563eb;color:#fff;border:0;
border-radius:6px;cursor:pointer}.err{color:#f87171}</style></head>
<body><div class="box"><h2>🔐 Admin Login</h2>{msg}
<form method="POST" action="/login">
<input name="username" placeholder="Username" autocomplete="off">
<input name="password" type="password" placeholder="Password">
<button type="submit">Sign in</button></form></div></body></html>"""


class HTTPHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _page(self, msg=""):
        # NOTE: replace(), not .format() — the CSS is full of { } braces.
        body = LOGIN_PAGE.replace("{msg}", msg).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        log_event(self.client_address[0], HTTP_PORT, "http_visit",
                  f"GET {self.path}")
        self._page()

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = 0
        raw = self.rfile.read(length).decode("utf-8", "replace")
        fields = parse_qs(raw)
        user = fields.get("username", [""])[0]
        pw = fields.get("password", [""])[0]
        log_event(self.client_address[0], HTTP_PORT, "login_attempt",
                  json.dumps({"service": "http", "username": user,
                              "password": pw}))
        self._page("<p class='err'>Invalid credentials, try again.</p>")


# -------------------------------------------------------------- lifecycle
class _TCPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def start():
    with _lock:
        if _state["running"]:
            return
        _db().close()
        servers = []
        for handler, port in ((SSHHandler, SSH_PORT),
                              (TelnetHandler, TELNET_PORT)):
            srv = _TCPServer(("0.0.0.0", port), handler)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            servers.append(srv)
        http = ThreadingHTTPServer(("0.0.0.0", HTTP_PORT), HTTPHandler)
        http.daemon_threads = True
        threading.Thread(target=http.serve_forever, daemon=True).start()
        servers.append(http)
        _state["servers"] = servers
        _state["running"] = True


def stop():
    with _lock:
        for srv in _state["servers"]:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        _state["servers"] = []
        _state["running"] = False


def is_running():
    return _state["running"]


# ------------------------------------------------------------ dashboard
def page():
    conn = _db()
    total = conn.execute("SELECT COUNT(*) c FROM events").fetchone()["c"]
    attempts = conn.execute(
        "SELECT COUNT(*) c FROM events WHERE type='login_attempt'"
    ).fetchone()["c"]
    uniq = conn.execute(
        "SELECT COUNT(DISTINCT ip) c FROM events").fetchone()["c"]
    per_port = conn.execute(
        "SELECT port, COUNT(*) c FROM events GROUP BY port ORDER BY port"
    ).fetchall()
    latest = conn.execute(
        "SELECT ts, ip, port, type, detail FROM events"
        " ORDER BY id DESC LIMIT 20").fetchall()
    conn.close()

    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop honeypot" if running else "▶ Start honeypot"
    port_rows = "".join(
        f"<span class='stat'>Port {r['port']}<b>{r['c']}</b></span>"
        for r in per_port) or "<p>No events yet.</p>"
    rows = "".join(
        f"<tr><td>{html.escape(r['ts'])}</td><td>{html.escape(r['ip'])}"
        f"</td><td>{r['port']}</td><td>{html.escape(r['type'])}</td>"
        f"<td>{html.escape(r['detail'])}</td></tr>" for r in latest)
    return (
        f"<div class='card'><h2>🪤 Honeypot Trap</h2>"
        f"<p>Fake SSH <code>{SSH_PORT}</code> · Fake admin login "
        f"<code>{HTTP_PORT}</code> · Fake Telnet <code>{TELNET_PORT}</code>"
        f" — listen &amp; log only, nothing is ever executed.</p>"
        f"<form method='post' action='/module/honeypot/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button></form>"
        f"</div>"
        f"<div class='card'><h2>📊 Stats</h2>"
        f"<span class='stat'>Total events<b>{total}</b></span>"
        f"<span class='stat'>Login attempts<b>{attempts}</b></span>"
        f"<span class='stat'>Unique IPs<b>{uniq}</b></span>"
        f"<div>{port_rows}</div></div>"
        f"<div class='card'><h2>🕵️ Latest events</h2>"
        f"<table><tr><th>Time</th><th>IP</th><th>Port</th><th>Type</th>"
        f"<th>Detail</th></tr>{rows}</table></div>")


MODULE = {
    "id": "honeypot",
    "name": "Honeypot Trap",
    "icon": "🪤",
    "description": "Fake SSH / admin-login / Telnet services that log "
                   "everyone who tries to break in.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
