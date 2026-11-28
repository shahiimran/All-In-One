"""DNS Lookup Lab — DNS query হাতে-কলমে শেখা।

Implements a minimal DNS client from scratch (wire format over UDP,
socket + struct): builds query packets, parses answers including
compression pointers, for A / AAAA / MX / TXT / NS / CNAME records.
Pure stdlib. Port 8932.
"""
import html
import random
import socket
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = 8932
RTYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}
RTYPE_NAMES = {v: k for k, v in RTYPES.items()}

RECORD_INFO = {
    "A": ("Maps a name to an IPv4 address.",
          "নামকে IPv4 address-এর সাথে যুক্ত করে।"),
    "AAAA": ("Maps a name to an IPv6 address.",
             "নামকে IPv6 address-এর সাথে যুক্ত করে।"),
    "MX": ("Mail servers for the domain, with a preference value.",
           "Domain-এর mail server, preference মানসহ।"),
    "TXT": ("Free-form text: SPF, DKIM and site verification records.",
            "মুক্ত text: SPF, DKIM ও site verification record।"),
    "NS": ("The authoritative name servers for the domain.",
           "Domain-এর authoritative name server।"),
    "CNAME": ("An alias pointing one name to another name.",
              "এক নাম থেকে অন্য নামের alias।"),
}

_state = {"servers": [], "running": False, "last": None}
_lock = threading.Lock()


# ------------------------------------------------------------- DNS wire
def build_query(name, rtype="A", qid=None):
    """Build a DNS query packet (bytes) for name/rtype."""
    rtype = str(rtype).upper()
    if rtype not in RTYPES:
        raise ValueError(f"unsupported record type: {rtype}")
    if qid is None:
        qid = random.randint(0, 0xFFFF)
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    qname = b""
    for label in name.strip().rstrip(".").split("."):
        if label:
            b = label.encode("idna") if any(ord(c) > 127 for c in label) \
                else label.encode()
            qname += struct.pack(">B", len(b)) + b
    qname += b"\x00"
    return header + qname + struct.pack(">HH", RTYPES[rtype], 1)


def _read_name(data, offset):
    """Read a possibly-compressed domain name. Returns (name, next)."""
    labels = []
    jumped = False
    next_off = offset
    seen = set()
    while True:
        if offset >= len(data) or offset in seen:
            raise ValueError("bad name offset")
        seen.add(offset)
        length = data[offset]
        if length == 0:
            if not jumped:
                next_off = offset + 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("truncated pointer")
            ptr = struct.unpack(">H", data[offset:offset + 2])[0] & 0x3FFF
            if not jumped:
                next_off = offset + 2
            offset = ptr
            jumped = True
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("utf-8", "replace"))
        offset += length
    return ".".join(labels), next_off


def _parse_rdata(data, rtype, rdata_off, rdlen):
    raw = data[rdata_off:rdata_off + rdlen]
    try:
        if rtype == 1 and rdlen == 4:  # A
            return socket.inet_ntoa(raw)
        if rtype == 28 and rdlen == 16:  # AAAA
            return socket.inet_ntop(socket.AF_INET6, raw)
        if rtype in (2, 5):  # NS / CNAME
            return _read_name(data, rdata_off)[0]
        if rtype == 15:  # MX
            pref = struct.unpack(">H", raw[:2])[0]
            host = _read_name(data, rdata_off + 2)[0]
            return f"{pref} {host}"
        if rtype == 16:  # TXT
            parts, i = [], 0
            while i < len(raw):
                ln = raw[i]
                i += 1
                parts.append(raw[i:i + ln].decode("utf-8", "replace"))
                i += ln
            return "".join(parts)
    except Exception:
        pass
    return raw.hex()


def parse_response(data):
    """Parse a DNS response packet -> dict with answers list.

    Each answer: {name, type, ttl, value}. Raises ValueError on a
    malformed packet."""
    if len(data) < 12:
        raise ValueError("packet too short")
    qid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    rcode = flags & 0x000F
    offset = 12
    for _ in range(qd):
        _, offset = _read_name(data, offset)
        offset += 4
    answers = []
    for _ in range(an):
        name, offset = _read_name(data, offset)
        if offset + 10 > len(data):
            raise ValueError("truncated record")
        rtype, _cls, ttl, rdlen = struct.unpack(
            ">HHIH", data[offset:offset + 10])
        offset += 10
        value = _parse_rdata(data, rtype, offset, rdlen)
        offset += rdlen
        answers.append({"name": name,
                        "type": RTYPE_NAMES.get(rtype, str(rtype)),
                        "ttl": ttl, "value": value})
    return {"id": qid, "rcode": rcode, "answers": answers}


def dns_query(name, rtype="A", resolver="8.8.8.8", timeout=3.0, port=53):
    """Run one DNS query over UDP. Never raises: errors come back as
    {error: ...} with an empty answers list."""
    rtype = str(rtype).upper()
    result = {"name": name, "rtype": rtype, "resolver": resolver,
              "answers": [], "error": None}
    if rtype not in RTYPES:
        result["error"] = f"Unsupported record type: {rtype}"
        return result
    if not name or not str(name).strip():
        result["error"] = "Empty domain name."
        return result
    try:
        packet = build_query(name, rtype)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(packet, (resolver, port))
            data, _ = sock.recvfrom(4096)
        finally:
            sock.close()
        parsed = parse_response(data)
        result["answers"] = parsed["answers"]
        if parsed["rcode"] == 3:
            result["error"] = "NXDOMAIN — the name does not exist."
        elif parsed["rcode"] != 0:
            result["error"] = f"DNS error (rcode {parsed['rcode']})."
    except socket.timeout:
        result["error"] = "Timed out — no answer (offline or blocked?)."
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result


# ------------------------------------------------------------------- UI
_HEAD = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DNS Lookup Lab</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;
margin:0;padding:16px}
.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;
max-width:860px}
h1{font-size:22px} h2{font-size:18px;margin-top:0}
input,select,button{padding:9px;margin:4px 0;border-radius:6px;
border:1px solid #475569}
input,select{background:#0f172a;color:#e2e8f0}
button{background:#2563eb;color:#fff;border:0;cursor:pointer}
table{border-collapse:collapse;width:100%;font-size:14px}
td,th{border-bottom:1px solid #334155;padding:6px 8px;text-align:left}
.ok{color:#4ade80}.bad{color:#f87171}.dim{color:#94a3b8}
code{background:#0f172a;padding:1px 5px;border-radius:4px}
</style></head><body>"""


def _ui_page():
    parts = [_HEAD, "<div class='card'><h1>🔎 DNS Lookup Lab</h1>",
             "<p>Ask DNS questions with a hand-built wire-format client "
             "— no library, just socket + struct. DNS প্রশ্ন করো নিজের "
             "হাতে বানানো client দিয়ে।</p>",
             "<form method='post' action='/query'>"
             "<input name='name' placeholder='example.com' size='28'> "
             "<select name='rtype'>"
             + "".join(f"<option>{t}</option>" for t in RTYPES) +
             "</select> "
             "<input name='resolver' value='8.8.8.8' size='14'> "
             "<button type='submit'>Query / খুঁজুন</button></form>"]
    last = _state["last"]
    if last:
        parts.append("<h2>Result</h2>")
        if last["error"] and not last["answers"]:
            parts.append(f"<p class='bad'>⚠️ {html.escape(last['error'])}"
                         "</p>")
        if last["answers"]:
            parts.append("<table><tr><th>Name</th><th>Type</th><th>TTL"
                         "</th><th>Value</th></tr>")
            for a in last["answers"]:
                parts.append(
                    f"<tr><td>{html.escape(a['name'])}</td>"
                    f"<td>{html.escape(a['type'])}</td><td>{a['ttl']}</td>"
                    f"<td><code>{html.escape(a['value'])}</code></td></tr>")
            parts.append("</table>")
        elif not last["error"]:
            parts.append("<p class='dim'>No records of that type.</p>")
    parts.append("</div><div class='card'><h2>📚 Record types</h2>")
    for t, (en, bn) in RECORD_INFO.items():
        parts.append(f"<p><code>{t}</code> — {html.escape(en)} "
                     f"<span class='dim'>{html.escape(bn)}</span></p>")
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
        fields = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if urlparse(self.path).path == "/query":
            _state["last"] = dns_query(
                fields.get("name", ["example.com"])[0],
                fields.get("rtype", ["A"])[0],
                fields.get("resolver", ["8.8.8.8"])[0] or "8.8.8.8")
        self.send_response(303)
        self.send_header("Location", "/")
        self.end_headers()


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
                srv.shutdown(); srv.server_close()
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
        "<div class='card'><h2>🔎 DNS Lookup Lab</h2>"
        "<p>Hand-built DNS wire-format client: A/AAAA/MX/TXT/NS/CNAME "
        "lookups over UDP, with compression-pointer parsing and a "
        "plain-English + বাংলা explainer for every record type.</p>"
        f"<form method='post' action='/module/dnslab/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button></form>"
        f"<p>Open the full UI: <a class='btn primary' "
        f"href='http://127.0.0.1:{PORT}/' target='_blank'>"
        f"DNS Lookup Lab UI :{PORT}</a></p></div>")


MODULE = {
    "id": "dnslab",
    "name": "DNS Lookup Lab",
    "icon": "🔎",
    "description": "Hand-built DNS wire-format lookups (A/AAAA/MX/TXT/"
                   "NS/CNAME) over UDP with record-type explainers.",
    "start": start, "stop": stop, "is_running": is_running, "page": page,
}
