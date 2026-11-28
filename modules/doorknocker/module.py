"""Door Knocker — Port Scanner. দরজায় টোকা দিয়ে দেখো কোন port খোলা।

A one-shot tool: give it a host, it knocks on ~30 common ports with a
pure-socket connect scan and reports which are OPEN, what service
usually lives there, and a plain-language risk note for each.

Runs its OWN web UI on :8908 (started/stopped with the module),
because the core dashboard's page() cannot receive form input.

Safety: the host field is strictly validated (hostname / IP literals
only), resolved once, and the UI reminds the user in Bengali to scan
only their own devices/networks. Scans are logged to
data/doorknocker.db (SQLite, gitignored). Pure Python stdlib only.
"""
import html
import json
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from core.db import connect

UI_PORT = 8908
TIMEOUT = 0.7
WORKERS = 20

# (port, service, plain-language risk note — Bengali-friendly)
PORTS = [
    (21, "FTP", "⚠️ পুরনো ও অনিরাপদ — password খোলা পাঠায়। বন্ধ রাখাই ভালো।"),
    (22, "SSH", "Remote login। নিজের device হলে ঠিক আছে, অচেনা হলে সতর্ক হও।"),
    (23, "Telnet", "⚠️ খুবই ঝুঁকিপূর্ণ — সবকিছু খোলা পাঠায়। খোলা থাকলে এখনই বন্ধ করো।"),
    (25, "SMTP", "Mail server। সাধারণ device-এ খোলা থাকার কথা নয়।"),
    (53, "DNS", "Name lookup service। Router-এ স্বাভাবিক।"),
    (80, "HTTP", "Web server (unencrypted)। Router/login page হতে পারে।"),
    (110, "POP3", "⚠️ পুরনো mail protocol — password খোলা যেতে পারে।"),
    (111, "RPCbind", "⚠️ সাধারণত public থাকা উচিত নয়।"),
    (139, "NetBIOS", "⚠️ Windows file sharing — LAN-এর বাইরে খোলা ঝুঁকিপূর্ণ।"),
    (143, "IMAP", "Mail reading service।"),
    (443, "HTTPS", "Secure web server — স্বাভাবিক ও নিরাপদ।"),
    (445, "SMB", "⚠️ Windows file sharing — ransomware-এর প্রিয় টার্গেট। Public হলে বন্ধ করো।"),
    (587, "SMTP Submission", "Mail পাঠানোর port — mail server হলে স্বাভাবিক।"),
    (631, "IPP Printing", "Printer service — শুধু নিজের LAN-এ থাকা উচিত।"),
    (993, "IMAPS", "Secure mail reading — ঠিক আছে।"),
    (995, "POP3S", "Secure mail download — ঠিক আছে।"),
    (1194, "OpenVPN", "VPN server — নিজের হলে স্বাভাবিক।"),
    (1723, "PPTP", "⚠️ পুরনো VPN — নিরাপত্তা দুর্বল বলে পরিচিত।"),
    (2222, "SSH (alt)", "Alternative SSH port — All In One honeypot-ও এটা ব্যবহার করে।"),
    (2323, "Telnet (alt)", "⚠️ Alternative Telnet — honeypot বা ঝুঁকিপূর্ণ service হতে পারে।"),
    (3306, "MySQL", "⚠️ Database — কখনোই public/internet-এ খোলা রাখা উচিত নয়।"),
    (3389, "RDP", "⚠️ Windows Remote Desktop — public হলে আক্রমণের বড় ঝুঁকি।"),
    (5432, "PostgreSQL", "⚠️ Database — public খোলা থাকা উচিত নয়।"),
    (5900, "VNC", "⚠️ Remote screen control — public হলে খুবই ঝুঁকিপূর্ণ।"),
    (6379, "Redis", "⚠️ Database/cache — password ছাড়া public হলে বিপজ্জনক।"),
    (8000, "HTTP (alt)", "Alternative web/dev server।"),
    (8080, "HTTP (alt)", "Alternative web server / proxy।"),
    (8081, "HTTP (alt)", "Alternative web server — All In One honeypot-ও এটা ব্যবহার করে।"),
    (8443, "HTTPS (alt)", "Alternative secure web server।"),
    (8888, "HTTP (alt)", "Alternative web/dev server (Jupyter ইত্যাদি)।"),
    (8899, "All In One Dashboard", "তোমার নিজের All In One dashboard — নিজের device-এ স্বাভাবিক।"),
    (9200, "Elasticsearch", "⚠️ Search database — public হলে data ফাঁস হতে পারে।"),
    (27017, "MongoDB", "⚠️ Database — কখনোই public খোলা রাখা উচিত নয়।"),
]

_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$")

_state = {"server": None, "running": False}
_lock = threading.Lock()


# ---------------------------------------------------------------- storage
def _db():
    conn = connect("doorknocker.db")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS scans ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT,"
        " ts TEXT, host TEXT, resolved_ip TEXT,"
        " open_ports TEXT, open_count INTEGER, duration REAL)")
    conn.commit()
    return conn


def _log_scan(host, resolved_ip, open_ports, duration):
    try:
        conn = _db()
        with conn:
            conn.execute(
                "INSERT INTO scans"
                " (ts, host, resolved_ip, open_ports, open_count, duration)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                 host, resolved_ip, json.dumps(open_ports),
                 len(open_ports), round(duration, 3)))
        conn.close()
    except Exception:
        pass


# ---------------------------------------------------------------- scanning
def validate_host(host):
    """Return the resolved IP for a safe host literal, else None."""
    host = (host or "").strip()
    if not host or len(host) > 253 or not _HOST_RE.match(host):
        return None
    if ".." in host:
        return None
    try:
        return socket.gethostbyname(host)
    except Exception:
        return None


def _check_port(ip, port):
    try:
        with socket.create_connection((ip, port), timeout=TIMEOUT):
            return port
    except Exception:
        return None


def scan_host(host):
    """Scan `host`; return a result dict, or None if host is invalid."""
    ip = validate_host(host)
    if ip is None:
        return None
    started = time.time()
    open_set = set()
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        for result in pool.map(lambda p: _check_port(ip, p[0]), PORTS):
            if result is not None:
                open_set.add(result)
    duration = time.time() - started
    open_list = [
        {"port": p, "service": svc, "note": note}
        for (p, svc, note) in PORTS if p in open_set
    ]
    _log_scan(host.strip(), ip, [o["port"] for o in open_list], duration)
    return {
        "host": host.strip(),
        "resolved_ip": ip,
        "open": open_list,
        "closed_count": len(PORTS) - len(open_list),
        "total": len(PORTS),
        "duration": duration,
    }


# ---------------------------------------------------------------- web UI
STYLE = ("body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;"
         "margin:24px}table{border-collapse:collapse;width:100%}"
         "td,th{border:1px solid #334155;padding:6px 8px;text-align:left}"
         "input{padding:8px}button{padding:8px 16px;background:#2563eb;"
         "color:#fff;border:0;border-radius:6px;cursor:pointer}"
         ".warn{color:#fbbf24}")


def _form_html(msg=""):
    return (
        f"<!DOCTYPE html><html><head><meta charset='utf-8'>"
        f"<title>Door Knocker — Port Scanner</title>"
        f"<style>{STYLE}</style></head><body>"
        f"<h1>🚪 Door Knocker — Port Scanner</h1>"
        f"<p class='warn'>⚠️ শুধু নিজের device/network scan করো — "
        f"অন্যের network scan করা আইনত সমস্যা হতে পারে।</p>"
        f"{msg}"
        f"<form method='POST' action='/scan'>"
        f"<input name='host' value='localhost' size='30'> "
        f"<button type='submit'>🔍 Scan</button></form>"
        f"<p>~{len(PORTS)} common ports · timeout {TIMEOUT}s/port</p>"
        f"</body></html>")


def _result_html(result):
    rows = "".join(
        f"<tr><td>{o['port']}</td><td>{html.escape(o['service'])}</td>"
        f"<td>{html.escape(o['note'])}</td></tr>" for o in result["open"])
    if not rows:
        rows = ("<tr><td colspan='3'>No open ports found in the "
                "common list.</td></tr>")
    return (
        f"<!DOCTYPE html><html><head><meta charset='utf-8'>"
        f"<title>Scan result</title><style>{STYLE}</style></head><body>"
        f"<h1>🚪 Scan result</h1>"
        f"<p>Host: <b>{html.escape(result['host'])}</b> "
        f"({html.escape(result['resolved_ip'])}) · "
        f"Open: <b>{len(result['open'])}</b> · "
        f"Closed: {result['closed_count']} of {result['total']} · "
        f"Duration: {result['duration']:.2f}s</p>"
        f"<table><tr><th>Port</th><th>Service</th><th>Note</th></tr>"
        f"{rows}</table>"
        f"<p><a href='/'>← Scan another host</a></p>"
        f"</body></html>")


class UIHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, status=200):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(_form_html())

    def do_POST(self):
        if self.path != "/scan":
            self._send(_form_html(), status=404)
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = 0
        raw = self.rfile.read(length).decode("utf-8", "replace")
        host = parse_qs(raw).get("host", [""])[0]
        result = scan_host(host)
        if result is None:
            self._send(_form_html(
                "<p class='warn'>❌ Invalid host — শুধু hostname বা IP "
                "দাও (letters, digits, dots, hyphens)।</p>"), status=400)
            return
        self._send(_result_html(result))


# -------------------------------------------------------------- lifecycle
def start():
    with _lock:
        if _state["running"]:
            return
        _db().close()
        srv = ThreadingHTTPServer(("0.0.0.0", UI_PORT), UIHandler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        _state["server"] = srv
        _state["running"] = True


def stop():
    with _lock:
        srv = _state["server"]
        if srv is not None:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        _state["server"] = None
        _state["running"] = False


def is_running():
    return _state["running"]


# ------------------------------------------------------------ dashboard
def page():
    conn = _db()
    recent = conn.execute(
        "SELECT ts, host, open_ports, open_count, duration FROM scans"
        " ORDER BY id DESC LIMIT 10").fetchall()
    total = conn.execute("SELECT COUNT(*) c FROM scans").fetchone()["c"]
    conn.close()
    rows = "".join(
        f"<tr><td>{html.escape(r['ts'])}</td>"
        f"<td>{html.escape(r['host'])}</td>"
        f"<td>{html.escape(r['open_ports'] or '')}</td>"
        f"<td>{r['open_count']}</td><td>{r['duration']:.2f}s</td></tr>"
        for r in recent)
    if not rows:
        rows = "<tr><td colspan='5'>No scans yet.</td></tr>"
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop door knocker" if running else "▶ Start door knocker"
    return (
        f"<div class='card'><h2>🚪 Door Knocker — Port Scanner</h2>"
        f"<p>Knocks on ~{len(PORTS)} common ports of a host and explains "
        f"each open one in plain language. Scanner UI: "
        f"<a href='http://localhost:{UI_PORT}/'>localhost:{UI_PORT}</a> "
        f"— শুধু নিজের device/network scan করো।</p>"
        f"<form method='post' action='/module/doorknocker/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button>"
        f"</form></div>"
        f"<div class='card'><h2>📊 Recent scans ({total} total)</h2>"
        f"<table><tr><th>Time</th><th>Host</th><th>Open ports</th>"
        f"<th>Count</th><th>Duration</th></tr>{rows}</table></div>")


MODULE = {
    "id": "doorknocker",
    "name": "Door Knocker",
    "icon": "🚪",
    "description": "Port scanner: knocks on ~30 common ports and "
                   "explains each open one in plain language.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
