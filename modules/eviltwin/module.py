"""Evil Twin Spotter — নিজের WiFi-র নকল (evil twin) ধরার টুল।

Fingerprint YOUR OWN WiFi (SSID + BSSID + gateway). If the same SSID
later shows a different BSSID or gateway, that is the classic sign of
an "evil twin" — a fake access point with the same name. Pure stdlib
only. Own web UI on port 8914.
"""
import html
import json
import shutil
import subprocess
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from core.db import connect

PORT = 8914

_state = {"servers": [], "running": False, "msg": ""}
_lock = threading.Lock()


def _db():
    conn = connect("eviltwin.db")
    conn.execute("CREATE TABLE IF NOT EXISTS profiles (id INTEGER PRIMARY KEY AUTOINCREMENT, ssid TEXT, bssid TEXT, gateway TEXT, security TEXT, label TEXT, added_ts TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS sightings (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, ssid TEXT, bssid TEXT, gateway TEXT, verdict TEXT, detail TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
    conn.commit()
    return conn


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _norm_bssid(bssid):
    return str(bssid or "").strip().lower()


def _ensure_demo_seed():
    """Seed one clearly-labelled DEMO profile on first run only.

    A meta flag remembers that seeding already happened, so deleting
    the demo profile never brings it back.
    """
    conn = _db()
    try:
        row = conn.execute(
            "SELECT value FROM meta WHERE key='demo_seeded'").fetchone()
        if row:
            return
        with conn:
            conn.execute(
                "INSERT OR IGNORE INTO profiles (ssid, bssid, gateway, security, label, added_ts) VALUES (?,?,?,?,?,?)",
                ("HomeWiFi-Demo", "02:00:00:00:aa:01", "192.168.0.1", "WPA2", "DEMO", _now()))
            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('demo_seeded', '1')")
    finally:
        conn.close()


def add_profile(ssid, bssid, gateway, security, label):
    ssid = str(ssid or "").strip()
    if not ssid:
        return False, "SSID is required."
    conn = _db()
    try:
        with conn:
            conn.execute(
                "INSERT INTO profiles (ssid, bssid, gateway, security, label, added_ts) VALUES (?,?,?,?,?,?)",
                (ssid, _norm_bssid(bssid), str(gateway or "").strip(),
                 str(security or "").strip(), str(label or "").strip(), _now()))
    finally:
        conn.close()
    return True, f"Profile saved for SSID: {ssid}"


def check_sighting(ssid, bssid, gateway):
    """Compare a sighting against saved profiles; log and return verdict.

    MATCH   — same SSID + BSSID + gateway as a profile.
    WARNING — SSID matches a profile but BSSID or gateway differs.
    UNKNOWN — SSID has never been profiled.
    """
    _ensure_demo_seed()
    ssid = str(ssid or "").strip()
    bssid_n = _norm_bssid(bssid)
    gateway_s = str(gateway or "").strip()
    conn = _db()
    try:
        profiles = conn.execute(
            "SELECT * FROM profiles WHERE ssid=?", (ssid,)).fetchall()
        if not profiles:
            verdict, detail = "UNKNOWN", "This SSID has never been profiled."
        else:
            verdict, detail = "WARNING", ""
            for p in profiles:
                if _norm_bssid(p["bssid"]) == bssid_n and str(p["gateway"] or "").strip() == gateway_s:
                    verdict = "MATCH"
                    detail = f"Matches profile #{p['id']} ({p['label'] or 'no label'})."
                    break
            if verdict == "WARNING":
                detail = ("SSID matches a saved profile but BSSID or gateway differs "
                          "— possible evil twin. Do not trust this network yet.")
        with conn:
            conn.execute(
                "INSERT INTO sightings (ts, ssid, bssid, gateway, verdict, detail) VALUES (?,?,?,?,?,?)",
                (_now(), ssid, bssid_n, gateway_s, verdict, detail))
    finally:
        conn.close()
    return verdict, detail


def termux_available():
    return bool(shutil.which("termux-wifi-connectioninfo"))


def try_current_wifi():
    """Read the current WiFi via Termux:API, if available.

    Returns a dict {ssid, bssid, gateway} for a prefilled sighting,
    or None when Termux:API is missing or fails.
    """
    cmd = shutil.which("termux-wifi-connectioninfo")
    if not cmd:
        return None
    try:
        out = subprocess.run([cmd], capture_output=True, text=True, timeout=30)
        data = json.loads(out.stdout or "{}")
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    return {
        "ssid": str(data.get("ssid") or ""),
        "bssid": _norm_bssid(data.get("bssid") or ""),
        "gateway": str(data.get("gateway") or data.get("ip") or ""),
    }


# ---------------------------------------------------------------- web UI
CSS = "body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;margin:0}main{max-width:760px;margin:0 auto;padding:16px}.card{background:#1e293b;border-radius:12px;padding:16px;margin-bottom:12px}input{padding:8px}button{background:#2563eb;color:#fff;border:0;padding:8px 14px;border-radius:8px;cursor:pointer}table{width:100%;border-collapse:collapse}td,th{padding:6px 8px;border-bottom:1px solid #334155;text-align:left;word-break:break-all}a{color:#7dd3fc}.MATCH{color:#22c55e}.WARNING{color:#ef4444}.UNKNOWN{color:#eab308}"

def _ui_page(prefill=None):
    _ensure_demo_seed()
    conn = _db()
    profiles = conn.execute("SELECT * FROM profiles ORDER BY id").fetchall()
    sightings = conn.execute("SELECT * FROM sightings ORDER BY id DESC LIMIT 50").fetchall()
    conn.close()
    msg = html.escape(_state.get("msg") or "")
    pre = prefill or {}
    p_ssid = html.escape(pre.get("ssid", ""))
    p_bssid = html.escape(pre.get("bssid", ""))
    p_gw = html.escape(pre.get("gateway", ""))
    termux_btn = ""
    if termux_available():
        termux_btn = "<form method='post' action='/termux'><button type='submit'>Use current WiFi (Termux)</button></form>"
    prows = "".join(
        f"<tr><td>{r['id']}</td><td>{html.escape(r['ssid'] or '')}</td><td>{html.escape(r['bssid'] or '')}</td><td>{html.escape(r['gateway'] or '')}</td><td>{html.escape(r['security'] or '')}</td><td>{html.escape(r['label'] or '')}</td><td>{html.escape(r['added_ts'] or '')}</td></tr>"
        for r in profiles)
    srows = "".join(
        f"<tr><td>{html.escape(r['ts'])}</td><td>{html.escape(r['ssid'] or '')}</td><td>{html.escape(r['bssid'] or '')}</td><td>{html.escape(r['gateway'] or '')}</td><td class='{html.escape(r['verdict'])}'><b>{html.escape(r['verdict'])}</b></td><td>{html.escape(r['detail'] or '')}</td></tr>"
        for r in sightings)
    body = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><title>Evil Twin Spotter</title><style>{CSS}</style></head><body><main>
<div class='card'><h2>📡 Evil Twin Spotter</h2>
<p><b>How an evil twin works:</b> an attacker sets up a fake WiFi access point with the exact same name (SSID) as a network you trust — e.g. your home or café WiFi. Your phone may join the fake one, and the attacker can then watch or redirect your traffic.</p>
<p><b>The tell:</b> the name can be copied, but the hardware address (BSSID) and the gateway are much harder to fake together. If the SSID is familiar but the BSSID or gateway is different from your saved fingerprint, treat it as suspicious.</p>
<p><b>How to verify:</b> ask the network admin what the real BSSID/gateway should be, compare it with your saved profile here, forget the network on your phone if it does not match, and use mobile data or a VPN until you are sure.</p>
<p>{msg}</p>{termux_btn}</div>
<div class='card'><h2>Add a trusted profile</h2>
<form method='post' action='/add_profile'>
<input name='ssid' placeholder='SSID (e.g. MyHomeWiFi)'> <input name='bssid' placeholder='BSSID (e.g. aa:bb:cc:dd:ee:ff)'> <input name='gateway' placeholder='Gateway (e.g. 192.168.0.1)'> <input name='security' placeholder='Security (WPA2/WPA3/Open)'> <input name='label' placeholder='Label (e.g. Home)'> <button type='submit'>Save profile</button></form></div>
<div class='card'><h2>Check a sighting</h2>
<form method='post' action='/check'>
<input name='ssid' placeholder='SSID seen' value="{p_ssid}"> <input name='bssid' placeholder='BSSID seen' value="{p_bssid}"> <input name='gateway' placeholder='Gateway seen' value="{p_gw}"> <button type='submit'>Check sighting</button></form></div>
<div class='card'><h2>Trusted profiles ({len(profiles)})</h2><table><tr><th>#</th><th>SSID</th><th>BSSID</th><th>Gateway</th><th>Security</th><th>Label</th><th>Added</th></tr>{prows or '<tr><td>None yet</td></tr>'}</table></div>
<div class='card'><h2>Sightings (latest 50)</h2><table><tr><th>Time</th><th>SSID</th><th>BSSID</th><th>Gateway</th><th>Verdict</th><th>Detail</th></tr>{srows or '<tr><td>No sightings yet</td></tr>'}</table></div>
</main></body></html>"""
    return body


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def _send(self, body):
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def _redirect(self):
        self.send_response(303); self.send_header("Location", "/"); self.end_headers()
    def do_GET(self):
        self._send(_ui_page())
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        fields = parse_qs(raw)
        path = urlparse(self.path).path
        if path == "/add_profile":
            ok, msg = add_profile(fields.get("ssid", [""])[0], fields.get("bssid", [""])[0],
                                  fields.get("gateway", [""])[0], fields.get("security", [""])[0],
                                  fields.get("label", [""])[0])
            _state["msg"] = msg
            self._redirect()
        elif path == "/check":
            verdict, detail = check_sighting(fields.get("ssid", [""])[0], fields.get("bssid", [""])[0],
                                             fields.get("gateway", [""])[0])
            _state["msg"] = f"Verdict: {verdict} — {detail}"
            self._redirect()
        elif path == "/termux":
            info = try_current_wifi()
            if info is None:
                _state["msg"] = "Termux:API WiFi info is not available on this device."
                self._redirect()
            else:
                verdict, detail = check_sighting(info["ssid"], info["bssid"], info["gateway"])
                _state["msg"] = f"Current WiFi: {info['ssid']} / {info['bssid']} / {info['gateway']} → {verdict} — {detail}"
                self._send(_ui_page(prefill=info))
        else:
            self._redirect()


def start():
    with _lock:
        if _state["running"]:
            return
        _ensure_demo_seed()
        _db().close()
        srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        _state["servers"] = [srv]
        _state["running"] = True


def stop():
    with _lock:
        for srv in _state["servers"]:
            try:
                srv.shutdown(); srv.server_close()
            except Exception:
                pass
        _state["servers"] = []
        _state["running"] = False


def is_running():
    return _state["running"]


def page():
    _ensure_demo_seed()
    conn = _db()
    pcount = conn.execute("SELECT COUNT(*) c FROM profiles").fetchone()["c"]
    scount = conn.execute("SELECT COUNT(*) c FROM sightings").fetchone()["c"]
    warn = conn.execute("SELECT COUNT(*) c FROM sightings WHERE verdict='WARNING'").fetchone()["c"]
    last = conn.execute("SELECT * FROM sightings ORDER BY id DESC LIMIT 1").fetchone()
    conn.close()
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop" if running else "▶ Start"
    last_html = "No sightings checked yet."
    if last:
        last_html = f"{html.escape(last['ts'])} — {html.escape(last['ssid'] or '')}: <b>{html.escape(last['verdict'])}</b>"
    return (
        f"<div class='card'><h2>📡 Evil Twin Spotter</h2>"
        f"<p>Fingerprint your own WiFi and get warned when the same SSID shows a different BSSID or gateway — a possible evil twin.</p>"
        f"<form method='post' action='/module/eviltwin/{action}'><button class='btn primary' type='submit'>{label}</button></form>"
        f"<p>Trusted profiles: <b>{pcount}</b> · Sightings checked: <b>{scount}</b> · Warnings: <b>{warn}</b></p>"
        f"<p>Last sighting: {last_html}</p>"
        f"<p>Open the full UI: <a class='btn primary' href='http://127.0.0.1:{PORT}/' target='_blank'>Evil Twin Spotter UI :{PORT}</a></p></div>"
    )


MODULE = {
    "id": "eviltwin",
    "name": "Evil Twin Spotter",
    "icon": "📡",
    "description": "Fingerprint your own WiFi and warn when the same SSID shows a different BSSID or gateway.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
