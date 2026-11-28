"""IP Info Lookup — একটা IP ঠিকানা আসলে কী বলে, আর কী বলে না।

The companion to Number Info Lookup. Type an IP address and get:

    1. OFFLINE analysis first (no internet needed, nothing is sent
       anywhere): IPv4/IPv6, and a classification — loopback,
       private LAN, link-local, CGNAT, TEST-NET/documentation,
       multicast, reserved, or public — with what that range means
       and whether it can be a real internet address at all.
    2. OPTIONAL online lookup, only for public IPs and only when
       you press the clearly-labelled button
       "অনলাইন তথ্য আনার চেষ্টা": a free no-key endpoint
       (ip-api.com) is asked for approximate country/city and ISP.
       If the network is down it fails honestly, never guesses.

Privacy: this module NEVER looks up your own IP automatically and
never detects it — history (data/iplookup.db) stores only addresses
you typed yourself. All samples are fictional; the demo public
example is 203.0.113.10, which is TEST-NET — documentation space,
not a real address.

Pure stdlib. Port 8924.
"""
import html
import ipaddress
import json
import threading
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from core.db import connect

PORT = 8924

_state = {
    "servers": [], "running": False,
    "last": None,        # last offline analysis dict
    "online": None,      # last online result dict
    "msg": "",
}
_lock = threading.Lock()


def _now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------- storage
def _db():
    conn = connect("iplookup.db")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS history ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, ip TEXT,"
        " class TEXT)")
    conn.commit()
    return conn


def _save_history(ip, klass):
    try:
        conn = _db()
        with conn:
            conn.execute(
                "INSERT INTO history (ts, ip, class) VALUES (?, ?, ?)",
                (_now_str(), ip, klass))
        conn.close()
    except Exception:
        pass


# -------------------------------------------------------- offline analysis
_TESTNETS = [ipaddress.ip_network(n) for n in
             ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
              "2001:db8::/32")]
_RFC1918 = [ipaddress.ip_network(n) for n in
            ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
_CGNAT = ipaddress.ip_network("100.64.0.0/10")

# class key -> (label EN, label BN, meaning EN, meaning BN, real?)
_CLASSES = {
    "loopback": (
        "Loopback", "লুপব্যাক (নিজের মেশিন)",
        "This address means 'this very device'. Traffic to it never "
        "leaves the machine. 127.0.0.1 is the classic example.",
        "এই address মানে 'এই device-টাই নিজে'। এর traffic machine-এর "
        "বাইরে যায়ই না।", False),
    "testnet": (
        "TEST-NET / Documentation", "TEST-NET (ডকুমেন্টেশনের জন্য)",
        "Reserved for examples in books and documentation "
        "(RFC 5737 / RFC 3849). It is deliberately NOT routed on the "
        "internet — nobody real owns it, which is why all samples in "
        "this toolbox use it.",
        "বই আর documentation-এর উদাহরণের জন্য সংরক্ষিত। ইচ্ছে করেই "
        "internet-এ route করা হয় না — আসল কারো নয়।", False),
    "private": (
        "Private LAN address", "প্রাইভেট LAN address",
        "Used inside home/office networks (RFC 1918). Thousands of "
        "homes all use the same 192.168.x.x addresses at once — they "
        "only exist behind a router, which translates them (NAT).",
        "বাসা/অফিসের ভেতরের network-এ ব্যবহৃত হয়। হাজার হাজার বাসায় "
        "একই 192.168.x.x চলছে — এগুলো router-এর পেছনেই থাকে।", False),
    "linklocal": (
        "Link-local", "লিংক-লোকাল",
        "Auto-assigned when a device cannot get a normal address "
        "(no DHCP). Only works on the same cable/WiFi segment; never "
        "routed.",
        "স্বাভাবিক address না পেলে device নিজে নিজে নেয়। শুধু একই "
        "segment-এ চলে, route হয় না।", False),
    "cgnat": (
        "CGNAT (ISP shared)", "CGNAT (ISP-র ভাগ করা)",
        "Carrier-Grade NAT space (100.64.0.0/10). Mobile/ISP "
        "networks put MANY customers behind one public IP using "
        "these addresses — very common in Bangladesh.",
        "ISP অনেক customer-কে একটা public IP-র পেছনে রাখতে এই range "
        "ব্যবহার করে — বাংলাদেশে মোবাইল internet-এ খুবই সাধারণ।",
        False),
    "multicast": (
        "Multicast", "মাল্টিকাস্ট",
        "One-to-many delivery (streaming, discovery). Not assigned "
        "to a single device as its own address.",
        "একসাথে অনেকের কাছে পাঠানোর জন্য। কোনো একটা device-এর নিজের "
        "address হিসেবে থাকে না।", False),
    "reserved": (
        "Reserved / special", "সংরক্ষিত / বিশেষ",
        "Set aside for special purposes or future use. Not a normal "
        "address you would meet as someone's internet IP.",
        "বিশেষ কাজের জন্য আলাদা রাখা। কারো সাধারণ internet IP "
        "হিসেবে দেখা যায় না।", False),
    "public": (
        "Public internet address", "পাবলিক internet address",
        "A real, routable address on the open internet. This is the "
        "only kind of IP that online lookup can say anything about — "
        "and even then, only roughly.",
        "আসল internet-এ route হওয়া address। শুধু এই ধরনের IP "
        "নিয়েই online lookup কিছু বলতে পারে — তাও মোটামুটিভাবে।",
        True),
}


def classify(ip):
    """Classify an ipaddress object. Returns the class key."""
    if ip.is_loopback:
        return "loopback"
    if any(ip in net for net in _TESTNETS):
        return "testnet"
    if any(ip in net for net in _RFC1918):
        return "private"
    if ip.is_link_local:
        return "linklocal"
    if ip.version == 4 and ip in _CGNAT:
        return "cgnat"
    if ip.is_multicast:
        return "multicast"
    if ip.is_reserved or ip.is_unspecified:
        return "reserved"
    if not ip.is_global:
        return "reserved"
    return "public"


def analyse(text):
    """Full offline analysis of a typed IP string. Returns a dict."""
    raw = (text or "").strip()
    if not raw:
        return {"ok": False, "input": raw,
                "error": "কিছু লেখা হয়নি — একটা IP address লেখো।"}
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return {"ok": False, "input": raw,
                "error": f"“{raw}” কোনো valid IP address না। IPv4 হয় "
                         "চারটা সংখ্যা ডট দিয়ে (যেমন 192.168.1.1), "
                         "IPv6 হয় colon দিয়ে (যেমন 2001:db8::1)।"}
    key = classify(ip)
    label_en, label_bn, mean_en, mean_bn, real = _CLASSES[key]
    out = {
        "ok": True, "input": raw, "ip": str(ip),
        "version": f"IPv{ip.version}", "class": key,
        "label_en": label_en, "label_bn": label_bn,
        "meaning_en": mean_en, "meaning_bn": mean_bn,
        "real": real,
        "compressed": ip.compressed, "exploded": ip.exploded,
    }
    if ip.version == 4:
        out["as_int"] = int(ip)
    _save_history(str(ip), key)
    return out


# --------------------------------------------------------- online lookup
def fetch_online(ip_text):
    """Optional online lookup for a PUBLIC ip, via ip-api.com.

    Returns a dict with ok=True and the fields, or ok=False with an
    honest error message. Never called automatically.
    """
    try:
        ip = ipaddress.ip_address(ip_text.strip())
    except ValueError:
        return {"ok": False, "error": "Valid IP না — online lookup "
                                      "চালানো হয়নি।"}
    if classify(ip) != "public":
        return {"ok": False,
                "error": "এটা public IP না — online database-এ এর "
                         "কোনো তথ্য থাকতে পারে না, তাই চেষ্টাই করা "
                         "হয়নি।"}
    url = (f"http://ip-api.com/json/{ip}"
           "?fields=status,message,country,city,isp,org,query")
    try:
        req = urllib.request.Request(
            url, headers={"User-Agent": "AllInOne-IPLookup"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception as exc:
        return {"ok": False,
                "error": f"Online lookup ব্যর্থ হয়েছে ({type(exc).__name__}: "
                         f"{exc})। Network নেই, বা service-টা "
                         "পৌঁছানো যাচ্ছে না। Offline ফলাফলটাই "
                         "নির্ভরযোগ্য — এটা অনুমান করে কিছু বানায়নি।"}
    if data.get("status") != "success":
        return {"ok": False,
                "error": f"Service উত্তর দিয়েছে: "
                         f"{data.get('message', 'unknown')}।"}
    return {"ok": True, "ip": data.get("query", str(ip)),
            "country": data.get("country", ""),
            "city": data.get("city", ""),
            "isp": data.get("isp", ""), "org": data.get("org", "")}


# ---------------------------------------------------------------- lessons
LESSONS = [
    ("What an IP CAN reveal",
     "Rough geography only: usually the country and the city of the "
     "ISP's equipment — often tens of kilometres from the person, "
     "sometimes the wrong city entirely. Plus which ISP/company the "
     "address belongs to. That is the whole list.",
     "শুধু মোটামুটি এলাকা: দেশ, আর ISP-র যন্ত্রপাতির শহর — মানুষটা "
     "থেকে অনেক দূরে হতে পারে, কখনো ভুল শহরও দেখায়। আর কোন ISP, "
     "ব্যস এইটুকুই।"),
    ("What an IP can NOT reveal",
     "Not a name, not a house address, not a phone number, not an "
     "exact location. Only the ISP holds the customer record behind "
     "an IP, and they hand it over to police/court processes — not "
     "to websites or strangers. Anyone claiming 'IP দিয়ে সব বের "
     "করে দেব' is scamming.",
     "নাম, বাসার ঠিকানা, ফোন নম্বর, ঠিকঠাক location — কিছুই না। "
     "Customer-এর তথ্য শুধু ISP-র কাছে, সেটা পুলিশ/court ছাড়া "
     "কাউকে দেয় না।"),
    ("Dynamic IPs and CGNAT in Bangladesh",
     "Most BD mobile and home connections get a NEW public IP "
     "regularly (dynamic), and many customers share ONE public IP "
     "at the same time through CGNAT. So an IP seen yesterday may "
     "belong to someone else today — an IP alone is weak evidence "
     "about a person.",
     "বাংলাদেশের বেশিরভাগ connection-এ public IP নিয়মিত বদলায় "
     "(dynamic), আর CGNAT-এ অনেক মানুষ একই public IP ভাগ করে। "
     "কালকের IP আজ অন্য কারো হতে পারে।"),
    ("How a VPN changes the picture",
     "A VPN wraps your traffic in an encrypted tunnel to the VPN "
     "server — sites then see the VPN's IP and rough location, and "
     "your ISP sees only encrypted bytes to one destination. The "
     "trust doesn't vanish, it MOVES: the VPN provider can see what "
     "your ISP could. Choose accordingly.",
     "VPN তোমার traffic একটা encrypted tunnel দিয়ে পাঠায় — site "
     "দেখে VPN-এর IP। বিশ্বাসটা সরিয়ে যায়: ISP যা দেখতে পারত, "
     "এখন VPN provider তা পারে।"),
]

_HEAD = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IP Info Lookup</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;
margin:0;padding:16px}
.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;
max-width:860px}
h1{font-size:22px} h2{font-size:18px;margin-top:0}
input,button{padding:9px;margin:4px 0;border-radius:6px;border:1px solid #475569}
input{background:#0f172a;color:#e2e8f0}
button{background:#2563eb;color:#fff;border:0;cursor:pointer}
button.warn{background:#b45309} button.grey{background:#475569}
table{border-collapse:collapse;width:100%;font-size:14px}
td,th{border-bottom:1px solid #334155;padding:6px 8px;text-align:left}
.ok{color:#4ade80}.bad{color:#f87171}.dim{color:#94a3b8}
code{background:#0f172a;padding:1px 5px;border-radius:4px}
.stat{display:inline-block;background:#0f172a;border-radius:8px;
padding:8px 14px;margin:4px 8px 4px 0}.stat b{display:block;font-size:20px}
</style></head><body>"""


# --------------------------------------------------------------------- UI
def _result_html():
    res = _state["last"]
    if res is None:
        return ""
    if not res["ok"]:
        return (f"<div class='card'><h2>ফলাফল</h2>"
                f"<p class='bad'>❌ {html.escape(res['error'])}</p></div>")
    real_txt = ("<span class='ok'><b>হ্যাঁ</b> — এটা আসল internet "
                "address হতে পারে।</span>" if res["real"] else
                "<span class='bad'><b>না</b> — এটা open internet-এ "
                "কারো আসল address হতে পারে না।</span>")
    parts = [
        "<div class='card'><h2>🔎 Offline ফলাফল</h2>",
        f"<p><span class='stat'>IP<b>{html.escape(res['ip'])}</b></span>"
        f"<span class='stat'>Version<b>{res['version']}</b></span>"
        f"<span class='stat'>Class<b>{html.escape(res['label_en'])}"
        f"</b></span></p>",
        f"<p><b>{html.escape(res['label_bn'])}</b></p>",
        f"<p>{html.escape(res['meaning_en'])}</p>",
        f"<p class='dim'>{html.escape(res['meaning_bn'])}</p>",
        f"<p>আসল internet address হতে পারে? {real_txt}</p>",
        f"<p class='dim'>সাজানো রূপ: <code>{html.escape(res['exploded'])}"
        f"</code></p>"]
    if res["class"] == "public":
        parts.append(
            "<form method='post' action='/online'>"
            f"<input type='hidden' name='ip' value='{html.escape(res['ip'])}'>"
            "<button class='warn' type='submit'>🌍 অনলাইন তথ্য আনার "
            "চেষ্টা</button></form>"
            "<p class='dim'>Online lookup ip-api.com-কে এই IP-টা "
            "পাঠাবে (শুধু তুমি button চাপলেই) — country/city "
            "মোটামুটি, ISP জানা যেতে পারে।</p>")
    parts.append("</div>")
    on = _state["online"]
    if on is not None:
        if on["ok"]:
            parts.append(
                "<div class='card'><h2>🌍 Online ফলাফল (আনুমানিক)</h2>"
                f"<p><span class='stat'>Country<b>"
                f"{html.escape(on['country'] or '?')}</b></span>"
                f"<span class='stat'>City<b>"
                f"{html.escape(on['city'] or '?')}</b></span>"
                f"<span class='stat'>ISP<b>"
                f"{html.escape(on['isp'] or '?')}</b></span></p>"
                f"<p class='dim'>Org: {html.escape(on['org'] or '—')} · "
                "City-টা ISP-র equipment-এর — মানুষটার আসল জায়গা "
                "নাও হতে পারে।</p></div>")
        else:
            parts.append(
                "<div class='card'><h2>🌍 Online ফলাফল</h2>"
                f"<p class='bad'>{html.escape(on['error'])}</p></div>")
    return "".join(parts)


def _ui_page():
    conn = _db()
    history = conn.execute(
        "SELECT ts, ip, class FROM history ORDER BY id DESC LIMIT 10"
    ).fetchall()
    conn.close()
    parts = [_HEAD, "<div class='card'><h1>🔎 IP Info Lookup</h1>",
             "<p>একটা IP address লিখলেই — আগে সম্পূর্ণ <b>offline</b> "
             "বিশ্লেষণ: এটা কোন ধরনের address, আসল internet address "
             "হতে পারে কিনা। Public IP হলে, চাইলে online তথ্য আনার "
             "একটা আলাদা button আসবে।</p>",
             "<p class='dim'>🔒 এই tool নিজে থেকে তোমার IP খোঁজে না, "
             "detect-ও করে না। History-তে শুধু তুমি যা type করেছ "
             "তাই থাকে।</p>"]
    if _state["msg"]:
        parts.append(f"<p class='ok'>{html.escape(_state['msg'])}</p>")
    parts.append(
        "<form method='post' action='/lookup'>"
        "<input name='ip' size='26' placeholder='203.0.113.10' "
        f"value='{html.escape(_state['last']['input']) if _state['last'] else ''}'> "
        "<button type='submit'>Analyse (offline)</button></form>"
        "<p class='dim'>চেষ্টা করে দেখো: <code>192.168.1.1</code> · "
        "<code>127.0.0.1</code> · <code>203.0.113.10</code> · "
        "<code>100.64.1.1</code> · <code>8.8.8.8</code></p></div>")
    parts.append(_result_html())
    if history:
        rows = "".join(
            f"<tr><td>{html.escape(r['ts'])}</td>"
            f"<td><code>{html.escape(r['ip'])}</code></td>"
            f"<td>{html.escape(r['class'])}</td></tr>" for r in history)
        parts.append(
            "<div class='card'><h2>🧾 তোমার লেখা IP-গুলো (history)</h2>"
            f"<table><tr><th>Time</th><th>IP</th><th>Class</th></tr>"
            f"{rows}</table></div>")
    parts.append("<div class='card'><h2>📚 Lessons — IP আসলে কী "
                 "ফাঁস করে</h2>")
    for title, en, bn in LESSONS:
        parts.append(f"<h3>{html.escape(title)}</h3><p>{en}</p>"
                     f"<p class='dim'>{bn}</p>")
    parts.append("</div>")
    parts.append("</body></html>")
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

    def _redirect(self):
        self.send_response(303)
        self.send_header("Location", "/")
        self.end_headers()

    def do_GET(self):
        self._send(_ui_page())

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        fields = parse_qs(raw)
        path = urlparse(self.path).path
        if path == "/lookup":
            _state["last"] = analyse(fields.get("ip", [""])[0])
            _state["online"] = None
            _state["msg"] = ""
        elif path == "/online":
            _state["online"] = fetch_online(fields.get("ip", [""])[0])
        self._redirect()


# -------------------------------------------------------------- lifecycle
def start():
    with _lock:
        if _state["running"]:
            return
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
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        _state["servers"] = []
        _state["running"] = False


def is_running():
    return _state["running"]


# -------------------------------------------------------------- dashboard
def page():
    conn = _db()
    total = conn.execute(
        "SELECT COUNT(*) c FROM history").fetchone()["c"]
    conn.close()
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop" if running else "▶ Start"
    return (
        "<div class='card'><h2>🔎 IP Info Lookup</h2>"
        "<p>Offline IP classification (loopback / private / CGNAT / "
        "TEST-NET / public) with what each range means — plus an "
        "optional, button-only online lookup for public IPs.</p>"
        f"<form method='post' action='/module/iplookup/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button>"
        "</form>"
        f"<p>IPs analysed so far: <b>{total}</b> · Your own IP is "
        "never looked up automatically.</p>"
        f"<p>Open the full UI: <a class='btn primary' "
        f"href='http://127.0.0.1:{PORT}/' target='_blank'>"
        f"IP Info Lookup UI :{PORT}</a></p></div>")


MODULE = {
    "id": "iplookup",
    "name": "IP Info Lookup",
    "icon": "🔎",
    "description": "Offline IP classification — loopback, private, "
                   "CGNAT, TEST-NET, public — what each means and "
                   "whether it can be a real internet address; "
                   "optional button-only online lookup for public "
                   "IPs (approximate country/city/ISP).",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
