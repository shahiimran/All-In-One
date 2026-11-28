"""Device Diary — তোমার নেটওয়ার্কে কোন কোন device আছে, তার ডায়েরি।

A background thread scans the local network every 120 seconds
(and once immediately on start):

    1. parse /proc/net/arp if readable
    2. else run ``ip neigh`` if that binary exists
    3. else fall back to a clearly-labelled DEMO seed list of
       fictional devices, so the module never crashes on a device
       where a real scan is unavailable (e.g. restricted Termux).

Discovered devices are stored ONLY in data/devicediary.db (SQLite,
gitignored) — never in source code. A small web UI runs on :8907.
Pure Python stdlib only.
"""
import html
import re
import shutil
import subprocess
import threading
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from core.db import connect

UI_PORT = 8907
SCAN_INTERVAL = 120

_state = {"running": False, "mode": "unknown", "last_scan": None}
_lock = threading.Lock()
_stop_event = threading.Event()
_thread = None
_server = None

_MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")

# Tiny built-in OUI map (first 3 bytes of MAC -> vendor). Deliberately
# small; anything not listed is shown as "Unknown vendor".
OUI_MAP = {
    "00:03:93": "Apple",
    "00:0a:95": "Apple",
    "3c:07:54": "Apple",
    "a4:5e:60": "Apple",
    "5c:3c:27": "Samsung",
    "94:65:2d": "Samsung",
    "78:bd:bc": "Samsung",
    "b8:27:eb": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    "50:c7:bf": "TP-Link",
    "ac:84:c6": "TP-Link",
    "18:d6:c7": "TP-Link",
    "00:e0:4c": "Realtek",
    "3c:5a:b4": "Google",
    "f4:f5:d8": "Google",
    "54:60:09": "Google",
    "8c:3b:ad": "Xiaomi",
    "64:cc:2e": "Xiaomi",
    "00:9e:c8": "Xiaomi",
    "02:00:00": "Demo (fictional)",
}

# Fictional DEMO devices — locally-administered MACs (02:...) and a
# generic example network. These are NOT real devices.
DEMO_DEVICES = [
    {"ip": "192.168.1.1", "mac": "02:00:00:00:00:01", "name": "Demo Router"},
    {"ip": "192.168.1.10", "mac": "02:00:00:00:00:02", "name": "Demo Phone"},
    {"ip": "192.168.1.11", "mac": "02:00:00:00:00:03", "name": "Demo Laptop"},
    {"ip": "192.168.1.12", "mac": "02:00:00:00:00:04", "name": "Demo TV"},
]


def vendor_for(mac):
    prefix = mac.strip().lower()[:8]
    return OUI_MAP.get(prefix, "Unknown vendor")


# ---------------------------------------------------------------- storage
def _db():
    conn = connect("devicediary.db")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS devices ("
        " mac TEXT PRIMARY KEY, ip TEXT, name TEXT, vendor TEXT,"
        " first_seen TEXT, last_seen TEXT,"
        " seen_count INTEGER DEFAULT 0)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS scans ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT,"
        " ts TEXT, found INTEGER, mode TEXT)")
    conn.commit()
    return conn


# ---------------------------------------------------------------- scanning
def _scan_arp():
    entries = []
    try:
        with open("/proc/net/arp", "r", encoding="utf-8",
                  errors="replace") as fh:
            lines = fh.read().splitlines()
    except Exception:
        return entries
    for line in lines[1:]:  # first line is the header
        parts = line.split()
        if len(parts) < 4:
            continue
        ip, mac = parts[0], parts[3]
        if not _MAC_RE.match(mac) or mac == "00:00:00:00:00:00":
            continue
        entries.append({"ip": ip, "mac": mac.lower(), "name": ""})
    return entries


def _scan_ip_neigh():
    entries = []
    binary = shutil.which("ip")
    if not binary:
        return entries
    try:
        out = subprocess.run(
            [binary, "neigh"], capture_output=True, text=True, timeout=10)
        text = out.stdout or ""
    except Exception:
        return entries
    # Lines look like: 192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
    for line in text.splitlines():
        parts = line.split()
        if "lladdr" not in parts:
            continue
        idx = parts.index("lladdr")
        if idx + 1 >= len(parts):
            continue
        ip, mac = parts[0], parts[idx + 1]
        if not _MAC_RE.match(mac) or mac == "00:00:00:00:00:00":
            continue
        entries.append({"ip": ip, "mac": mac.lower(), "name": ""})
    return entries


def discover_devices():
    """Return (entries, mode) — mode is 'real' or 'DEMO'."""
    entries = _scan_arp()
    if entries:
        return entries, "real"
    entries = _scan_ip_neigh()
    if entries:
        return entries, "real"
    return list(DEMO_DEVICES), "DEMO"


def scan_once():
    """Run one scan now, upsert results, and return (found, mode)."""
    entries, mode = discover_devices()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        conn = _db()
        with conn:
            for e in entries:
                mac = e["mac"].lower()
                vendor = vendor_for(mac)
                name = e.get("name") or "Unknown device"
                conn.execute(
                    "INSERT INTO devices"
                    " (mac, ip, name, vendor, first_seen, last_seen,"
                    "  seen_count)"
                    " VALUES (?, ?, ?, ?, ?, ?, 1)"
                    " ON CONFLICT(mac) DO UPDATE SET"
                    "  ip=excluded.ip,"
                    "  name=CASE WHEN excluded.name != 'Unknown device'"
                    "       THEN excluded.name ELSE devices.name END,"
                    "  vendor=excluded.vendor, last_seen=excluded.last_seen,"
                    "  seen_count=devices.seen_count + 1",
                    (mac, e["ip"], name, vendor, now, now))
            conn.execute(
                "INSERT INTO scans (ts, found, mode) VALUES (?, ?, ?)",
                (now, len(entries), mode))
        conn.close()
    except Exception:
        pass  # a failed scan must never kill the background thread
    _state["mode"] = mode
    _state["last_scan"] = now
    return len(entries), mode


# Public alias for tests / manual triggering.
scan_now = scan_once


def _loop():
    while not _stop_event.is_set():
        try:
            scan_once()
        except Exception:
            pass
        _stop_event.wait(SCAN_INTERVAL)


# ---------------------------------------------------------------- web UI
def _summary_html(full=False):
    conn = _db()
    devices = conn.execute(
        "SELECT mac, ip, name, vendor, first_seen, last_seen, seen_count"
        " FROM devices ORDER BY last_seen DESC").fetchall()
    total_scans = conn.execute(
        "SELECT COUNT(*) c FROM scans").fetchone()["c"]
    conn.close()
    now = datetime.now()
    rows = ""
    for r in devices:
        is_new = False
        try:
            first = datetime.strptime(r["first_seen"], "%Y-%m-%d %H:%M:%S")
            is_new = (now - first) < timedelta(hours=24)
        except Exception:
            pass
        badge = " <span class='badge'>NEW</span>" if is_new else ""
        rows += (
            f"<tr><td>{html.escape(r['name'] or '')}{badge}</td>"
            f"<td>{html.escape(r['vendor'] or '')}</td>"
            f"<td>{html.escape(r['ip'] or '')}</td>"
            f"<td>{html.escape(r['first_seen'] or '')}</td>"
            f"<td>{html.escape(r['last_seen'] or '')}</td>"
            f"<td>{r['seen_count']}</td></tr>")
    if not rows:
        rows = "<tr><td colspan='6'>No devices seen yet.</td></tr>"
    running = is_running()
    mode = html.escape(str(_state.get("mode") or "unknown"))
    last = html.escape(str(_state.get("last_scan") or "never"))
    demo_note = ""
    if _state.get("mode") == "DEMO":
        demo_note = ("<p><b>DEMO mode — real scan unavailable on this "
                     "device</b> (showing fictional example devices).</p>")
    return (
        f"<p>Status: <b>{'running' if running else 'stopped'}</b> · "
        f"Mode: <b>{mode}</b> · Last scan: {last} · "
        f"Total devices: <b>{len(devices)}</b> · Scans run: {total_scans}</p>"
        f"{demo_note}"
        f"<table><tr><th>Device</th><th>Vendor</th><th>IP</th>"
        f"<th>First seen</th><th>Last seen</th><th>Times seen</th></tr>"
        f"{rows}</table>")


PAGE_TEMPLATE = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Device Diary</title>
<style>body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;
margin:24px}table{border-collapse:collapse;width:100%}
td,th{border:1px solid #334155;padding:6px 8px;text-align:left}
.badge{background:#16a34a;color:#fff;padding:1px 6px;border-radius:8px;
font-size:12px}</style></head>
<body><h1>📔 Device Diary</h1>{body}</body></html>"""


class UIHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = PAGE_TEMPLATE.replace("{body}", _summary_html(full=True))
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


# -------------------------------------------------------------- lifecycle
def start():
    global _thread, _server
    with _lock:
        if _state["running"]:
            return
        _db().close()
        _stop_event.clear()
        try:
            srv = ThreadingHTTPServer(("0.0.0.0", UI_PORT), UIHandler)
            srv.daemon_threads = True
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            _server = srv
        except Exception:
            _server = None  # UI is optional; scanning still runs
        _thread = threading.Thread(target=_loop, daemon=True)
        _thread.start()
        _state["running"] = True


def stop():
    global _thread, _server
    with _lock:
        _stop_event.set()
        thread = _thread
        _thread = None
        if _server is not None:
            try:
                _server.shutdown()
                _server.server_close()
            except Exception:
                pass
            _server = None
        _state["running"] = False
    if thread is not None:
        thread.join(timeout=5)


def is_running():
    return bool(_state["running"] and _thread is not None
                and _thread.is_alive())


# ------------------------------------------------------------ dashboard
def page():
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop device diary" if running else "▶ Start device diary"
    return (
        f"<div class='card'><h2>📔 Device Diary</h2>"
        f"<p>Scans the local network every {SCAN_INTERVAL}s and keeps a "
        f"diary of every device it has ever seen. Full UI: "
        f"<a href='http://localhost:{UI_PORT}/'>localhost:{UI_PORT}</a></p>"
        f"<form method='post' action='/module/devicediary/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button>"
        f"</form></div>"
        f"<div class='card'><h2>📊 Summary</h2>"
        f"{_summary_html()}</div>")


MODULE = {
    "id": "devicediary",
    "name": "Device Diary",
    "icon": "📔",
    "description": "Keeps a diary of every device seen on your local "
                   "network: first seen, last seen, how often.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
