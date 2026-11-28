"""TLS Cert Inspector — certificate-এর বিবরণ দেখা।

Connects with ssl + socket and reads a site's TLS certificate:
issuer, subject, SANs, validity window, days left and the negotiated
protocol version. Self-signed certs are handled too: when verified
handshake fails we retry unverified and parse the DER certificate
with a small built-in parser. Unreachable hosts degrade gracefully.
Pure stdlib. Port 8934.
"""
import html
import socket
import ssl
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = 8934
_state = {"servers": [], "running": False, "last": None}
_lock = threading.Lock()

_OID_NAMES = {(2, 5, 4, 3): "CN", (2, 5, 4, 10): "O", (2, 5, 4, 11): "OU",
              (2, 5, 4, 7): "L", (2, 5, 4, 8): "ST", (2, 5, 4, 6): "C"}


_ATTR_SHORT = {"commonName": "CN", "organizationName": "O",
               "organizationalUnitName": "OU", "localityName": "L",
               "stateOrProvinceName": "ST", "countryName": "C"}


def _fmt_name(rdns):
    """getpeercert RDN tuples -> 'CN=example.com, O=Org' string."""
    parts = []
    for rdn in rdns or ():
        for key, val in rdn:
            parts.append(f"{_ATTR_SHORT.get(key, key)}={val}")
    return ", ".join(parts)


def _parse_cert_time(value):
    if not value:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%Y%m%d%H%M%SZ", "%y%m%d%H%M%SZ"):
        try:
            return datetime.strptime(value.strip(), fmt).replace(
                tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def format_cert(cert, protocol=None):
    """Format a getpeercert()-style dict into a flat report dict."""
    if not cert:
        return {"issuer": "", "subject": "", "sans": [],
                "not_before": None, "not_after": None, "days_left": None,
                "protocol": protocol, "error": "empty certificate"}
    sans = [v for kind, v in cert.get("subjectAltName", ())
            if kind.lower() in ("dns", "ip address")]
    nb_raw, na_raw = cert.get("notBefore"), cert.get("notAfter")
    nb, na = _parse_cert_time(nb_raw), _parse_cert_time(na_raw)
    days = None
    if na:
        days = (na - datetime.now(timezone.utc)).days
    return {"issuer": _fmt_name(cert.get("issuer")),
            "subject": _fmt_name(cert.get("subject")),
            "sans": sans, "not_before": nb_raw, "not_after": na_raw,
            "days_left": days, "protocol": protocol, "error": None}


# ------------------------------------------------- minimal DER parser
def _der_tlv(data, off):
    """Read one DER TLV -> (tag, value_bytes, next_offset)."""
    tag = data[off]
    off += 1
    first = data[off]
    off += 1
    if first & 0x80:
        n = first & 0x7F
        length = int.from_bytes(data[off:off + n], "big")
        off += n
    else:
        length = first
    return tag, data[off:off + length], off + length


def _der_children(value):
    out, off = [], 0
    while off < len(value):
        tag, val, off = _der_tlv(value, off)
        out.append((tag, val))
    return out


def _oid_str(value):
    nums = [value[0] // 40, value[0] % 40]
    acc = 0
    for b in value[1:]:
        acc = (acc << 7) | (b & 0x7F)
        if not (b & 0x80):
            nums.append(acc)
            acc = 0
    return tuple(nums)


def _der_name(value):
    """DER Name (SEQUENCE of SET of SEQ{OID, value}) -> 'CN=x, O=y'."""
    parts = []
    for _tag, rdn in _der_children(value):
        for _t2, pair in _der_children(rdn):
            items = _der_children(pair)
            if len(items) == 2:
                oid = _oid_str(items[0][1])
                txt = items[1][1].decode("utf-8", "replace")
                parts.append(f"{_OID_NAMES.get(oid, '.'.join(map(str, oid)))}={txt}")
    return ", ".join(parts)


def _der_time(tag, value):
    txt = value.decode("ascii", "replace")
    try:
        if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
            dt = datetime.strptime(txt.rstrip("Z"), "%y%m%d%H%M%S")
            if dt.year < 1950:
                dt = dt.replace(year=dt.year + 100)
        else:  # GeneralizedTime
            dt = datetime.strptime(txt.rstrip("Z"), "%Y%m%d%H%M%S")
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def parse_der_cert(der):
    """Extract issuer/subject/SANs/validity from a DER certificate."""
    _tag, cert_body, _ = _der_tlv(der, 0)
    tbs = _der_children(cert_body)[0][1]
    items = _der_children(tbs)
    idx = 1 if items and items[0][0] == 0xA0 else 0  # [0] version
    issuer = _der_name(items[idx + 2][1])
    validity = _der_children(items[idx + 3][1])
    nb = _der_time(validity[0][0], validity[0][1])
    na = _der_time(validity[1][0], validity[1][1])
    subject = _der_name(items[idx + 4][1])
    sans = []
    for tag, val in items[idx + 5:]:
        if tag == 0xA3:  # [3] extensions
            ext_seq = _der_children(val)[0][1]
            for _t, ext in _der_children(ext_seq):
                parts = _der_children(ext)
                if _oid_str(parts[0][1]) == (2, 5, 29, 17):  # SAN
                    raw = parts[-1][1]
                    _t2, san_seq, _ = _der_tlv(raw, 0)
                    for gtag, gval in _der_children(san_seq):
                        if gtag == 0x82:  # dNSName
                            sans.append(gval.decode("utf-8", "replace"))
                        elif gtag == 0x87:  # iPAddress
                            try:
                                sans.append(socket.inet_ntop(
                                    socket.AF_INET if len(gval) == 4
                                    else socket.AF_INET6, gval))
                            except Exception:
                                pass
    days = (na - datetime.now(timezone.utc)).days if na else None
    fmt = "%b %d %H:%M:%S %Y GMT"
    return {"issuer": issuer, "subject": subject, "sans": sans,
            "not_before": nb.strftime(fmt) if nb else None,
            "not_after": na.strftime(fmt) if na else None,
            "days_left": days, "protocol": None, "error": None}


def inspect_cert(host, port=443, timeout=5.0):
    """Inspect host:port's TLS cert. Never raises."""
    result = {"host": host, "port": port, "issuer": "", "subject": "",
              "sans": [], "not_before": None, "not_after": None,
              "days_left": None, "protocol": None, "error": None}
    # 1) verified handshake
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                result.update(format_cert(tls.getpeercert(),
                                          tls.version()))
                result["protocol"] = tls.version()
                return result
    except Exception:
        pass
    # 2) unverified retry + DER parse (self-signed / local certs)
    try:
        ctx = ssl._create_unverified_context()
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                protocol = tls.version()
                der = tls.getpeercert(binary_form=True)
        if der:
            result.update(parse_der_cert(der))
            result["protocol"] = protocol
            result["error"] = None
            return result
        result["error"] = "Server presented no certificate."
        return result
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result


# ------------------------------------------------------------------- UI
_HEAD = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TLS Cert Inspector</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;
margin:0;padding:16px}
.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;
max-width:860px}
h1{font-size:22px} h2{font-size:18px;margin-top:0}
input,button{padding:9px;margin:4px 0;border-radius:6px;
border:1px solid #475569}
input{background:#0f172a;color:#e2e8f0}
button{background:#2563eb;color:#fff;border:0;cursor:pointer}
table{border-collapse:collapse;width:100%;font-size:14px}
td,th{border-bottom:1px solid #334155;padding:6px 8px;text-align:left}
.ok{color:#4ade80}.bad{color:#f87171}.dim{color:#94a3b8}
code{background:#0f172a;padding:1px 5px;border-radius:4px}
</style></head><body>"""


def _ui_page():
    parts = [_HEAD, "<div class='card'><h1>📜 TLS Cert Inspector</h1>",
             "<p>Who issued a site's certificate, when it expires, and "
             "which names it covers. Certificate কে দিয়েছে, মেয়াদ "
             "কবে শেষ, কোন কোন নাম cover করে — সব দেখো।</p>",
             "<form method='post' action='/inspect'>"
             "<input name='host' placeholder='example.com' size='28'> "
             "<input name='port' value='443' size='5'> "
             "<button type='submit'>Inspect / দেখুন</button></form>"]
    last = _state["last"]
    if last:
        if last["error"]:
            parts.append(f"<p class='bad'>⚠️ {html.escape(last['error'])}</p>")
        else:
            sans = ", ".join(last["sans"]) or "—"
            rows = [("Issuer", last["issuer"]), ("Subject", last["subject"]),
                    ("SANs", sans), ("Not before", last["not_before"]),
                    ("Not after", last["not_after"]),
                    ("Days left", last["days_left"]),
                    ("Protocol", last["protocol"])]
            parts.append("<table>")
            for k, v in rows:
                parts.append(f"<tr><th>{k}</th><td>{html.escape(str(v))}"
                             "</td></tr>")
            parts.append("</table>")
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
        if urlparse(self.path).path == "/inspect":
            try:
                port = int(fields.get("port", ["443"])[0])
            except ValueError:
                port = 443
            _state["last"] = inspect_cert(
                fields.get("host", ["example.com"])[0], port)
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
        "<div class='card'><h2>📜 TLS Cert Inspector</h2>"
        "<p>Reads a site's TLS certificate: issuer, subject, SANs, "
        "validity window, days left and protocol version.</p>"
        f"<form method='post' action='/module/certinspector/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button></form>"
        f"<p>Open the full UI: <a class='btn primary' "
        f"href='http://127.0.0.1:{PORT}/' target='_blank'>"
        f"TLS Cert Inspector UI :{PORT}</a></p></div>")


MODULE = {
    "id": "certinspector",
    "name": "TLS Cert Inspector",
    "icon": "📜",
    "description": "Inspects TLS certificates: issuer, subject, SANs, "
                   "expiry/days left and protocol version.",
    "start": start, "stop": stop, "is_running": is_running, "page": page,
}
