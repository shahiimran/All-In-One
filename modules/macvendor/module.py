"""MAC Vendor Lookup — MAC address দেখে নির্মাতা কোম্পানি চেনা।

Looks up the first 3 bytes (the OUI) of a MAC address in a built-in
offline table of well-known vendor prefixes — no internet needed.
Also detects "random" MAC addresses: phones randomise their Wi-Fi
MAC per network, and those addresses have the locally-administered
bit set (second hex digit 2, 6, A or E). Pure stdlib. Port 8941.
"""
import html
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = 8941

_state = {"servers": [], "running": False, "last": None}
_lock = threading.Lock()

# Built-in offline OUI table: first 3 bytes (uppercase, no separators)
# -> vendor. Well-known public prefixes.
OUI_TABLE = {
    # Apple
    "001B63": "Apple", "0026BB": "Apple", "28CFDA": "Apple",
    "3C15C2": "Apple", "A45E60": "Apple", "F0DBE2": "Apple",
    # Samsung
    "002637": "Samsung", "5C3C27": "Samsung", "7825AD": "Samsung",
    "8C7712": "Samsung", "E8508B": "Samsung",
    # Xiaomi
    "640980": "Xiaomi", "7811DC": "Xiaomi", "F8A45F": "Xiaomi",
    "286C07": "Xiaomi",
    # Huawei
    "001E10": "Huawei", "48DB50": "Huawei", "801382": "Huawei",
    "C81479": "Huawei",
    # Intel
    "001B21": "Intel", "3CFDFE": "Intel", "0024D7": "Intel",
    "8C8D28": "Intel",
    # Cisco
    "001A2F": "Cisco", "00259C": "Cisco", "58971E": "Cisco",
    # TP-Link
    "50C7BF": "TP-Link", "98DAC4": "TP-Link", "6032B1": "TP-Link",
    # D-Link
    "001B11": "D-Link", "1C7EE5": "D-Link", "78542E": "D-Link",
    # Netgear
    "001F33": "Netgear", "20E52A": "Netgear", "A040A0": "Netgear",
    # Asus (ASUSTek)
    "001A92": "Asus (ASUSTek)", "2CFDA1": "Asus (ASUSTek)",
    "04D4C4": "Asus (ASUSTek)", "1C872C": "Asus (ASUSTek)",
    # Dell
    "001422": "Dell", "18A99B": "Dell", "B8CA3A": "Dell",
    # HP
    "001F29": "HP", "3CD92B": "HP", "9C8E99": "HP",
    # Lenovo
    "98FA9B": "Lenovo", "002186": "Lenovo",
    # Sony
    "001DBA": "Sony", "FC0FE6": "Sony", "78843C": "Sony",
    # LG
    "001C62": "LG", "A823FE": "LG", "10683F": "LG",
    # Google
    "3C5AB4": "Google", "F4F5D8": "Google", "94EB2C": "Google",
    # Microsoft
    "00155D": "Microsoft (Hyper-V)", "281878": "Microsoft",
    "6045BD": "Microsoft",
    # Raspberry Pi Foundation
    "B827EB": "Raspberry Pi Foundation",
    "DCA632": "Raspberry Pi Foundation",
    "E45F01": "Raspberry Pi Foundation",
    # Espressif (ESP8266 / ESP32)
    "240AC4": "Espressif", "30AEA4": "Espressif",
    "A4CF12": "Espressif", "8CAAB5": "Espressif",
}


def normalize_mac(mac):
    """Normalise a MAC in :, - or . notation (or bare hex) to
    'AA:BB:CC:DD:EE:FF'. Raises ValueError on a bad string."""
    if not isinstance(mac, str):
        raise ValueError("MAC must be text")
    s = mac.strip().upper()
    if re.fullmatch(r"([0-9A-F]{2}:){5}[0-9A-F]{2}", s):
        return s
    if re.fullmatch(r"([0-9A-F]{2}-){5}[0-9A-F]{2}", s):
        return s.replace("-", ":")
    if re.fullmatch(r"([0-9A-F]{4}\.){2}[0-9A-F]{4}", s):
        hexs = s.replace(".", "")
        return ":".join(hexs[i:i + 2] for i in range(0, 12, 2))
    if re.fullmatch(r"[0-9A-F]{12}", s):
        return ":".join(s[i:i + 2] for i in range(0, 12, 2))
    raise ValueError(f"Not a valid MAC address: {mac!r} — "
                     "সঠিক MAC address নয়")


def is_random_mac(mac):
    """True when the locally-administered bit is set — the mark of a
    randomised / locally assigned MAC (second hex digit 2, 6, A, E)."""
    norm = normalize_mac(mac)
    return norm[1] in "26AE"


def lookup_vendor(mac):
    """Full lookup: {"mac", "oui", "vendor", "random", "note"}.
    Unknown OUIs return vendor "Unknown" (never an error); a malformed
    MAC raises ValueError."""
    norm = normalize_mac(mac)
    oui = norm.replace(":", "")[:6]
    vendor = OUI_TABLE.get(oui, "Unknown")
    random = is_random_mac(norm)
    if random:
        note = ("Locally administered / randomised MAC — modern "
                "phones make up a fresh MAC like this for each Wi-Fi "
                "network so shops and hotspots cannot track the "
                "device. The OUI does not name a real vendor. "
                "Random MAC — আধুনিক ফোন প্রতিটি Wi-Fi network-এর জন্য "
                "নতুন MAC বানিয়ে নেয়, যাতে কেউ device track করতে না "
                "পারে।")
    elif vendor == "Unknown":
        note = ("This OUI is not in the small built-in offline table. "
                "অন্তর্নির্মিত ছোট টেবিলে এই OUI নেই।")
    else:
        note = (f"The first 3 bytes ({norm[:8]}) are the OUI "
                f"registered to {vendor}. প্রথম ৩ byte হলো OUI — "
                f"নির্মাতা {vendor}।")
    return {"mac": norm, "oui": oui, "vendor": vendor,
            "random": random, "note": note}


# ------------------------------------------------------------------- UI
_HEAD = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MAC Vendor Lookup</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;
margin:0;padding:16px}
.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;
max-width:860px}
h1{font-size:22px} h2{font-size:18px;margin-top:0}
input,button{padding:9px;margin:4px 0;border-radius:6px;border:1px solid #475569}
input{background:#0f172a;color:#e2e8f0}
button{background:#2563eb;color:#fff;border:0;cursor:pointer}
.ok{color:#4ade80}.bad{color:#f87171}.dim{color:#94a3b8}
code{background:#0f172a;padding:1px 5px;border-radius:4px}
.stat{display:inline-block;background:#0f172a;border-radius:8px;
padding:8px 14px;margin:4px 8px 4px 0}.stat b{display:block;font-size:20px}
</style></head><body>"""


def _ui_page():
    parts = [_HEAD,
             "<div class='card'><h1>🏷️ MAC Vendor Lookup</h1>",
             "<p>Type a MAC address (AA:BB:CC…, AA-BB-CC… or "
             "AABB.CCDD.EEFF) and learn which company registered its "
             "OUI — fully offline. Also detects randomised phone "
             "MACs. MAC address দিলে কোন কোম্পানির device তা জানা "
             "যাবে — সম্পূর্ণ offline।</p>",
             "<form method='post' action='/lookup'>"
             "<input name='mac' placeholder='e.g. 00:1B:63:12:34:56'> "
             "<button type='submit'>Look up</button></form>"]
    last = _state["last"]
    if last:
        if "error" in last:
            parts.append(f"<p class='bad'>❌ "
                         f"{html.escape(last['error'])}</p>")
        else:
            parts.append(
                f"<span class='stat'>MAC<b>{html.escape(last['mac'])}"
                f"</b></span>"
                f"<span class='stat'>Vendor<b>"
                f"{html.escape(last['vendor'])}</b></span>"
                f"<span class='stat'>Randomised?<b>"
                f"{'Yes 🎲' if last['random'] else 'No'}</b></span>"
                f"<p>{html.escape(last['note'])}</p>")
    parts.append("</div></body></html>")
    return "".join(parts)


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

    def do_GET(self):
        self._send(_ui_page())

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        fields = parse_qs(raw)
        if urlparse(self.path).path == "/lookup":
            mac = fields.get("mac", [""])[0]
            try:
                _state["last"] = lookup_vendor(mac)
            except ValueError as exc:
                _state["last"] = {"error": str(exc)}
        self._send(_ui_page())


def start():
    with _lock:
        if _state["running"]:
            return
        srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        _state["servers"] = [srv]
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


def page():
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop" if running else "▶ Start"
    return (
        "<div class='card'><h2>🏷️ MAC Vendor Lookup</h2>"
        "<p>Identify a device maker from its MAC address using a "
        f"built-in offline OUI table ({len(OUI_TABLE)} prefixes), and "
        "spot randomised phone MACs (locally-administered bit). "
        "MAC দেখে নির্মাতা চেনা — offline।</p>"
        f"<form method='post' action='/module/macvendor/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button>"
        "</form>"
        f"<p>Open the full UI: <a class='btn primary' "
        f"href='http://127.0.0.1:{PORT}/' target='_blank'>"
        f"MAC Vendor Lookup UI :{PORT}</a></p></div>")


MODULE = {
    "id": "macvendor",
    "name": "MAC Vendor Lookup",
    "icon": "🏷️",
    "description": "Offline OUI vendor lookup for MAC addresses, "
                   "plus randomised-MAC detection.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
