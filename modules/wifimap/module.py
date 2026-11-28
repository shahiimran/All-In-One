"""WiFi Signal Map — ঘরের কোন রুমে WiFi সিগন্যাল কতটা শক্তিশালী।

Data source priority:
    1. Termux scan — if the `termux-wifi-scaninfo` command exists
       (Termux:API on a real phone), it is run and its JSON output is
       parsed; every network found is stored as a reading.
    2. Manual mode — otherwise the user adds readings by hand through
       the web form on this module's own server (port 8911):
       room name + RSSI in dBm (-100..-30) + optional SSID label.

On the FIRST run in manual mode (readings table empty) the module
seeds clearly-labelled DEMO data (fictional rooms / fictional SSID)
so the report is never blank. The UI shows a "🧪 DEMO data" badge
while any DEMO rows exist, with a button to clear only the demo rows.

Readings live in data/wifimap.db (SQLite):
    readings(id, ts, room, ssid, rssi, mode)

PRIVACY: this module never records anything on its own in manual
mode — only what the user types into the form (plus the fictional
DEMO seed). Pure Python stdlib only.
"""
import html
import json
import shutil
import subprocess
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from core.db import connect

PORT = 8911

_state = {"servers": [], "running": False}
_lock = threading.Lock()

# Fictional seed data — clearly labelled DEMO, never real networks.
DEMO_SEED = [
    ("Demo Room A", "DemoWiFi", -45),
    ("Demo Kitchen", "DemoWiFi", -62),
    ("Demo Balcony", "DemoWiFi", -78),
    ("Demo Study", "DemoWiFi", -55),
]


# ---------------------------------------------------------------- storage
def _db():
    conn = connect("wifimap.db")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS readings ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT,"
        " ts TEXT, room TEXT, ssid TEXT, rssi INTEGER, mode TEXT)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS meta ("
        " key TEXT PRIMARY KEY, value TEXT)")
    conn.commit()
    return conn


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _add_reading(room, ssid, rssi, mode):
    conn = _db()
    with conn:
        conn.execute(
            "INSERT INTO readings (ts, room, ssid, rssi, mode)"
            " VALUES (?, ?, ?, ?, ?)",
            (_now(), room, ssid, int(rssi), mode))
    conn.close()


def _ensure_demo_seed():
    """Seed fictional DEMO rows once, on first run in manual mode.

    A meta flag remembers that seeding already happened, so clearing
    the demo data (or all data) never brings the seed back.
    """
    if detect_mode() != "manual":
        return
    conn = _db()
    try:
        row = conn.execute(
            "SELECT value FROM meta WHERE key='demo_seeded'").fetchone()
        if row is not None:
            return
        count = conn.execute(
            "SELECT COUNT(*) c FROM readings").fetchone()["c"]
        with conn:
            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value)"
                " VALUES ('demo_seeded', '1')")
            if count == 0:
                for room, ssid, rssi in DEMO_SEED:
                    conn.execute(
                        "INSERT INTO readings (ts, room, ssid, rssi, mode)"
                        " VALUES (?, ?, ?, ?, 'DEMO')",
                        (_now(), room, ssid, rssi))
    finally:
        conn.close()


# ------------------------------------------------------------ data source
def detect_mode():
    """'Termux scan' when termux-wifi-scaninfo exists, else 'manual'."""
    if shutil.which("termux-wifi-scaninfo"):
        return "Termux scan"
    return "manual"


def run_termux_scan():
    """Run termux-wifi-scaninfo once and store every network found.

    Returns the number of readings stored (0 when unavailable/failing).
    Each JSON entry looks like {ssid, bssid, rssi|level, frequency}.
    BSSIDs are never stored — only SSID label + signal strength.
    """
    cmd = shutil.which("termux-wifi-scaninfo")
    if not cmd:
        return 0
    try:
        out = subprocess.run([cmd], capture_output=True, text=True,
                             timeout=30)
        entries = json.loads(out.stdout or "[]")
    except Exception:
        return 0
    if not isinstance(entries, list):
        return 0
    stored = 0
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        rssi = entry.get("rssi", entry.get("level"))
        try:
            rssi = int(rssi)
        except (TypeError, ValueError):
            continue
        ssid = str(entry.get("ssid") or "Unknown")[:64]
        _add_reading("Termux Scan", ssid, rssi, "Termux scan")
        stored += 1
    return stored


# ---------------------------------------------------------------- report
def _quality_pct(rssi):
    """Signal quality % from RSSI: (rssi+100)/70, clamped 0..100."""
    pct = (int(rssi) + 100) / 70 * 100
    return max(0, min(100, round(pct)))


def _grade(rssi):
    """(colour, Bengali label) for an RSSI value."""
    rssi = int(rssi)
    if rssi >= -55:
        return "#22c55e", "ভালো"
    if rssi >= -70:
        return "#eab308", "মোটামুটি"
    return "#ef4444", "দুর্বল"


def _summary():
    """Aggregate stats shared by the dashboard page and :8911 page."""
    _ensure_demo_seed()
    conn = _db()
    try:
        total = conn.execute(
            "SELECT COUNT(*) c FROM readings").fetchone()["c"]
        last = conn.execute(
            "SELECT ts FROM readings ORDER BY id DESC LIMIT 1").fetchone()
        demo_count = conn.execute(
            "SELECT COUNT(*) c FROM readings WHERE mode='DEMO'"
        ).fetchone()["c"]
        # Latest reading per room (highest id wins per room).
        latest_per_room = conn.execute(
            "SELECT r.room, r.ssid, r.rssi, r.ts, r.mode FROM readings r"
            " WHERE r.id = (SELECT MAX(id) FROM readings"
            "               WHERE room = r.room)"
            " ORDER BY r.rssi ASC").fetchall()
        history = conn.execute(
            "SELECT ts, room, ssid, rssi, mode FROM readings"
            " ORDER BY id DESC LIMIT 10").fetchall()
    finally:
        conn.close()
    weakest = latest_per_room[0] if latest_per_room else None
    recommendation = ""
    if weakest is not None:
        recommendation = (
            f"সবচেয়ে দুর্বল: {weakest['room']} ({weakest['rssi']} dBm)"
            " — router-এর কাছে repeater বসালে ভালো হবে।")
    return {
        "total": total,
        "last_ts": last["ts"] if last else None,
        "demo_count": demo_count,
        "rooms": latest_per_room,
        "history": history,
        "weakest": weakest,
        "recommendation": recommendation,
        "mode": detect_mode(),
    }


def _room_rows(rooms):
    parts = []
    for r in rooms:
        colour, label = _grade(r["rssi"])
        pct = _quality_pct(r["rssi"])
        parts.append(
            f"<div style='margin:0 0 10px'>"
            f"<div><b>{html.escape(r['room'])}</b> — "
            f"{r['rssi']} dBm · "
            f"<span style='color:{colour}'><b>{html.escape(label)}</b></span>"
            f" · SSID: {html.escape(r['ssid'] or '—')}"
            f" · {html.escape(r['mode'] or '')}</div>"
            f"<div style='background:#0f172a;border-radius:6px;"
            f"height:14px;overflow:hidden'>"
            f"<div style='background:{colour};height:14px;"
            f"width:{pct}%'></div></div></div>")
    return "".join(parts) or "<p>No readings yet.</p>"


def _history_rows(history):
    rows = "".join(
        f"<tr><td>{html.escape(r['ts'])}</td>"
        f"<td>{html.escape(r['room'])}</td>"
        f"<td>{html.escape(r['ssid'] or '—')}</td>"
        f"<td>{r['rssi']}</td>"
        f"<td>{html.escape(r['mode'] or '')}</td></tr>" for r in history)
    return rows or "<tr><td colspan='5'>No readings yet.</td></tr>"


def _demo_badge(demo_count):
    if demo_count <= 0:
        return ""
    return ("<p style='background:#713f12;color:#fde68a;padding:8px 12px;"
            "border-radius:8px'>🧪 DEMO data — এই রিডিংগুলো নমুনা "
            "(fictional), আসল স্ক্যান নয়। "
            f"({demo_count}টি DEMO রিডিং)</p>")


# ------------------------------------------------------- own web server
PAGE_8911 = """<!DOCTYPE html>
<html lang='bn'><head><meta charset='utf-8'>
<meta name='viewport' content='width=device-width, initial-scale=1'>
<title>WiFi Signal Map — All In One</title>
<style>
body{font-family:system-ui,sans-serif;margin:0;background:#0f172a;color:#e2e8f0}
main{padding:16px;max-width:720px;margin:0 auto}
.card{background:#1e293b;border-radius:12px;padding:16px;margin-bottom:12px}
.card h2{margin:0 0 8px;font-size:18px}
input{padding:8px;margin:4px 4px 4px 0;border-radius:6px;border:1px solid #334155;
background:#0f172a;color:#e2e8f0}
button{background:#2563eb;color:#fff;border:0;border-radius:8px;
padding:8px 14px;cursor:pointer;margin:4px 6px 4px 0}
button.danger{background:#7f1d1d}
button.grey{background:#334155;color:#e2e8f0}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #334155}
.msg{background:#14532d;color:#bbf7d0;padding:8px 12px;border-radius:8px}
</style></head>
<body><main>
<div class='card'><h2>📶 WiFi Signal Map</h2>
<p>Mode: <b>{mode}</b> · Total readings: <b>{total}</b> ·
Last reading: <b>{last_ts}</b></p>
{msg}{demo_badge}
{rooms}
<p><b>{recommendation}</b></p>
</div>
<div class='card'><h2>➕ Add a reading (manual)</h2>
<form method='POST' action='/add'>
<input name='room' placeholder='Room name (e.g. Bedroom)' required maxlength='64'>
<input name='rssi' type='number' min='-100' max='-30' placeholder='RSSI dBm (-100..-30)' required>
<input name='ssid' placeholder='SSID label (optional)' maxlength='64'>
<button type='submit'>Add reading</button></form>
{scan_form}
</div>
<div class='card'><h2>🕐 Last 10 readings</h2>
<table><tr><th>Time</th><th>Room</th><th>SSID</th><th>dBm</th><th>Mode</th></tr>
{history}</table></div>
<div class='card'><h2>🧹 Manage data</h2>
<form method='POST' action='/clear-demo' style='display:inline'>
<button class='grey' type='submit'>Clear DEMO data</button></form>
<form method='POST' action='/clear-all' style='display:inline'>
<button class='danger' type='submit'>Delete ALL readings</button></form>
</div>
</main></body></html>"""


def _render_8911(msg=""):
    s = _summary()
    scan_form = ""
    if s["mode"] == "Termux scan":
        scan_form = ("<form method='POST' action='/scan'>"
                     "<button class='grey' type='submit'>"
                     "🔄 Scan now (Termux)</button></form>")
    body = PAGE_8911
    # replace(), not .format() — the CSS is full of { } braces.
    for key, value in (
            ("{mode}", html.escape(s["mode"])),
            ("{total}", str(s["total"])),
            ("{last_ts}", html.escape(s["last_ts"] or "—")),
            ("{msg}", (f"<p class='msg'>{html.escape(msg)}</p>"
                       if msg else "")),
            ("{demo_badge}", _demo_badge(s["demo_count"])),
            ("{rooms}", _room_rows(s["rooms"])),
            ("{recommendation}", html.escape(s["recommendation"])),
            ("{scan_form}", scan_form),
            ("{history}", _history_rows(s["history"]))):
        body = body.replace(key, value)
    return body


class WiFiMapHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, code=200):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _redirect(self, msg=""):
        self.send_response(303)
        loc = "/"
        if msg:
            from urllib.parse import quote
            loc = "/?msg=" + quote(msg)
        self.send_header("Location", loc)
        self.end_headers()

    def _fields(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = 0
        raw = self.rfile.read(length).decode("utf-8", "replace")
        return parse_qs(raw)

    def do_GET(self):
        from urllib.parse import urlparse, parse_qs as _pq
        qs = _pq(urlparse(self.path).query)
        msg = qs.get("msg", [""])[0]
        self._send(_render_8911(msg))

    def do_POST(self):
        path = self.path.split("?")[0]
        if path == "/add":
            fields = self._fields()
            room = fields.get("room", [""])[0].strip()[:64]
            ssid = fields.get("ssid", [""])[0].strip()[:64]
            try:
                rssi = int(fields.get("rssi", [""])[0])
            except ValueError:
                rssi = None
            if not room or rssi is None or not (-100 <= rssi <= -30):
                self._redirect("Invalid reading: room required, "
                               "RSSI must be -100..-30.")
                return
            _add_reading(room, ssid, rssi, "manual")
            self._redirect(f"Reading added: {room} ({rssi} dBm)")
        elif path == "/scan":
            n = run_termux_scan()
            self._redirect(f"Termux scan stored {n} reading(s)."
                           if n else "Scan unavailable or found nothing.")
        elif path == "/clear-demo":
            conn = _db()
            with conn:
                conn.execute("DELETE FROM readings WHERE mode='DEMO'")
            conn.close()
            self._redirect("DEMO data cleared.")
        elif path == "/clear-all":
            conn = _db()
            with conn:
                conn.execute("DELETE FROM readings")
            conn.close()
            self._redirect("All readings deleted.")
        else:
            self._send(_render_8911(), code=404)


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


# -------------------------------------------------------------- lifecycle
def start():
    with _lock:
        if _state["running"]:
            return
        _db().close()
        _ensure_demo_seed()
        if detect_mode() == "Termux scan":
            try:
                run_termux_scan()
            except Exception:
                pass
        server = _Server(("0.0.0.0", PORT), WiFiMapHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        _state["servers"] = [server]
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
    s = _summary()
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop WiFi Map" if running else "▶ Start WiFi Map"
    last = html.escape(s["last_ts"] or "—")
    rec = (f"<p><b>{html.escape(s['recommendation'])}</b></p>"
           if s["recommendation"] else "")
    return (
        f"<div class='card'><h2>📶 WiFi Signal Map</h2>"
        f"<p>ঘরের কোন রুমে WiFi কতটা শক্তিশালী — room-wise signal map। "
        f"Mode: <b>{html.escape(s['mode'])}</b> · "
        f"Full UI: <a href='http://127.0.0.1:{PORT}' "
        f"style='color:#7dd3fc'>http://127.0.0.1:{PORT}</a></p>"
        f"<form method='post' action='/module/wifimap/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button></form>"
        f"</div>"
        f"<div class='card'><h2>📊 Summary</h2>"
        f"<span class='stat'>Total readings<b>{s['total']}</b></span>"
        f"<span class='stat'>Last reading<b>{last}</b></span>"
        f"{_demo_badge(s['demo_count'])}"
        f"{_room_rows(s['rooms'])}"
        f"{rec}</div>"
        f"<div class='card'><h2>🕐 Last 10 readings</h2>"
        f"<table><tr><th>Time</th><th>Room</th><th>SSID</th><th>dBm</th>"
        f"<th>Mode</th></tr>{_history_rows(s['history'])}</table></div>")


MODULE = {
    "id": "wifimap",
    "name": "WiFi Signal Map",
    "icon": "📶",
    "description": "Room-by-room WiFi signal strength map — Termux "
                   "scan when available, manual readings otherwise.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
