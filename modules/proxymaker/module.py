"""Proxy Maker — নিজের proxy চালানো আর proxy যাচাই শেখা।

A learning and self-hosting tool, in two halves:

    1. My Proxy Server — a small pure-stdlib HTTP forwarding proxy
       with HTTPS CONNECT tunnelling. Start/stop it from the module
       page, optionally protect it with a username/password (stored
       PBKDF2-hashed), and watch a live log of every request
       (timestamp, client, host, bytes) in data/proxymaker.db.
       SAFETY GUARD: it refuses to bind a LAN/public address without
       auth — an open relay is a gift to strangers, so the code will
       not start one.
    2. Proxy Checker — paste a list of proxies (host:port or
       host:port:user:pass), test each against a URL you choose, and
       get alive/dead, latency, and anonymity notes when the target
       is an echo page you control. It never scrapes or fetches
       third-party proxy lists; the built-in samples are fictional
       TEST-NET addresses.

Pure stdlib. UI port 8923. The proxy itself defaults to port 8890.
"""
import base64
import hashlib
import html
import ipaddress
import json
import os
import select
import socket
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from core.db import connect

PORT = 8923

DEFAULTS = {
    "bind_host": "127.0.0.1",
    "proxy_port": 8890,
    "auth_enabled": 0,
    "auth_user": "",
    "test_url": "http://example.com/",
}

_state = {
    "servers": [], "running": False,
    "proxy_sock": None, "proxy_thread": None, "proxy_on": False,
    "proxy_msg": "",
    "check_results": None, "check_msg": "",
}
_lock = threading.Lock()


def _now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------- storage
def _db():
    conn = connect("proxymaker.db")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS settings ("
        " key TEXT PRIMARY KEY, value TEXT)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS proxy_log ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, client TEXT,"
        " method TEXT, host TEXT, bytes INTEGER, note TEXT)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS checks ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, entry TEXT,"
        " alive INTEGER, latency_ms INTEGER, note TEXT)")
    conn.commit()
    return conn


def _get(key, default=None):
    try:
        conn = _db()
        row = conn.execute(
            "SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        conn.close()
        return row["value"] if row else default
    except Exception:
        return default


def _set(key, value):
    conn = _db()
    with conn:
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
            (key, str(value)))
    conn.close()


def cfg():
    """Current proxy configuration: stored values over DEFAULTS."""
    out = dict(DEFAULTS)
    for key in DEFAULTS:
        val = _get(key)
        if val is not None:
            out[key] = val
    out["proxy_port"] = int(out["proxy_port"])
    out["auth_enabled"] = int(out["auth_enabled"])
    return out


def _log(client, method, host, nbytes, note=""):
    try:
        conn = _db()
        with conn:
            conn.execute(
                "INSERT INTO proxy_log (ts, client, method, host, bytes,"
                " note) VALUES (?, ?, ?, ?, ?, ?)",
                (_now_str(), client, method, host, int(nbytes), note))
        conn.close()
    except Exception:
        pass  # logging must never break the proxy path


# ------------------------------------------------------------------- auth
def set_password(password):
    """Store a PBKDF2 hash of the proxy password (never plaintext)."""
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt, 200_000)
    _set("auth_salt", salt.hex())
    _set("auth_hash", digest.hex())


def _password_ok(password):
    salt_hex, want = _get("auth_salt"), _get("auth_hash")
    if not salt_hex or not want:
        return False
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt_hex), 200_000)
    return digest.hex() == want


def _auth_ok(headers):
    """Check a Proxy-Authorization: Basic header against the config."""
    raw = headers.get("proxy-authorization", "")
    if not raw.lower().startswith("basic "):
        return False
    try:
        decoded = base64.b64decode(raw[6:]).decode("utf-8", "replace")
    except Exception:
        return False
    user, _, pw = decoded.partition(":")
    return user == _get("auth_user", "") and _password_ok(pw)


# -------------------------------------------------------------- the proxy
def guard_error(bind_host, auth_enabled):
    """Refuse open relays: a non-loopback bind REQUIRES auth.

    Returns an error string, or None when the bind is acceptable.
    """
    loopback_names = {"127.0.0.1", "::1", "localhost"}
    if bind_host in loopback_names:
        return None
    try:
        if ipaddress.ip_address(bind_host).is_loopback:
            return None
    except ValueError:
        pass  # a hostname: treat as non-loopback, auth required
    if not auth_enabled:
        return (f"Refused: binding {bind_host} without authentication "
                "would make this an OPEN RELAY — anyone on the network "
                "could use your proxy. Enable auth (set a username and "
                "password) or bind 127.0.0.1.")
    return None


def _relay(a, b, first=b""):
    """Pump bytes both ways between two sockets; return byte count."""
    total = 0
    if first:
        try:
            b.sendall(first)
            total += len(first)
        except OSError:
            return total
    for s in (a, b):
        try:
            s.setblocking(False)
        except OSError:
            return total
    while _state["proxy_on"]:
        try:
            ready, _, _ = select.select([a, b], [], [a, b], 30)
        except (OSError, ValueError):
            break
        if not ready:
            break
        for s in ready:
            try:
                data = s.recv(65536)
            except (BlockingIOError, InterruptedError):
                continue
            except OSError:
                return total
            if not data:
                return total
            total += len(data)
            try:
                (b if s is a else a).sendall(data)
            except OSError:
                return total
    return total


def _handle_client(conn, addr):
    client = f"{addr[0]}:{addr[1]}"
    method, host = "?", "?"
    try:
        conn.settimeout(30)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                return
            buf += chunk
            if len(buf) > 65536:
                return
        head, _, rest = buf.partition(b"\r\n\r\n")
        lines = head.decode("iso-8859-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) < 2:
            return
        method, target = parts[0].upper(), parts[1]
        headers = {}
        raw_headers = []
        for line in lines[1:]:
            raw_headers.append(line)
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        conf = cfg()
        if conf["auth_enabled"] and not _auth_ok(headers):
            conn.sendall(
                b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                b"Proxy-Authenticate: Basic realm=\"AllInOneProxy\"\r\n"
                b"Content-Length: 0\r\n\r\n")
            _log(client, method, target, 0, "auth rejected (407)")
            return

        if method == "CONNECT":
            host = target
            h, _, p = target.partition(":")
            upstream = socket.create_connection(
                (h, int(p or 443)), timeout=15)
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n"
                         b"Proxy-Agent: AllInOne\r\n\r\n")
            n = _relay(conn, upstream, rest)
            _log(client, "CONNECT", host, n)
            upstream.close()
            return

        # Plain HTTP: absolute-form URI -> forward to origin server.
        parsed = urlparse(target)
        if not parsed.hostname:
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\n"
                         b"Content-Length: 0\r\n\r\n")
            return
        host = f"{parsed.hostname}:{parsed.port or 80}"
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        upstream = socket.create_connection(
            (parsed.hostname, parsed.port or 80), timeout=15)
        keep = [ln for ln in raw_headers
                if not ln.lower().startswith(
                    ("proxy-authorization:", "proxy-connection:"))]
        rebuilt = (f"{method} {path} HTTP/1.1\r\n"
                   + "\r\n".join(keep) + "\r\n\r\n").encode("iso-8859-1")
        upstream.sendall(rebuilt + rest)
        n = _relay(upstream, conn) + len(rebuilt) + len(rest)
        _log(client, method, host, n)
        upstream.close()
    except Exception as exc:  # a dead client must never kill the proxy
        _log(client, method, host, 0, f"error: {type(exc).__name__}")
    finally:
        try:
            conn.close()
        except OSError:
            pass


def _accept_loop(sock):
    while _state["proxy_on"]:
        try:
            conn, addr = sock.accept()
        except OSError:
            break
        if not _state["proxy_on"]:  # woken by stop_proxy's poke
            try:
                conn.close()
            except OSError:
                pass
            break
        threading.Thread(target=_handle_client, args=(conn, addr),
                         daemon=True).start()


def start_proxy():
    """Start the forwarding proxy (guard-checked). Returns a message."""
    conf = cfg()
    err = guard_error(conf["bind_host"], conf["auth_enabled"])
    if err:
        return err
    with _lock:
        if _state["proxy_on"]:
            return "Proxy is already running."
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((conf["bind_host"], conf["proxy_port"]))
            sock.listen(50)
        except OSError as exc:
            sock.close()
            return f"Could not bind {conf['bind_host']}:{conf['proxy_port']} — {exc}"
        _state["proxy_sock"] = sock
        _state["proxy_on"] = True
        thread = threading.Thread(target=_accept_loop, args=(sock,),
                                  daemon=True)
        thread.start()
        _state["proxy_thread"] = thread
    auth = "with auth" if conf["auth_enabled"] else "no auth (loopback)"
    return (f"Proxy running on {conf['bind_host']}:{conf['proxy_port']} "
            f"({auth}). Point your browser/Termux at it and watch the log.")


def stop_proxy():
    with _lock:
        _state["proxy_on"] = False
        sock = _state["proxy_sock"]
        _state["proxy_sock"] = None
        thread = _state["proxy_thread"]
        _state["proxy_thread"] = None
    if sock is not None:
        # A blocked accept() in the other thread holds the socket
        # alive; poke it with a dummy connection so the loop wakes,
        # sees the flag and exits — then the port is truly free.
        try:
            host, port = sock.getsockname()[:2]
            if host in ("0.0.0.0", ""):
                host = "127.0.0.1"
            socket.create_connection((host, port), timeout=1).close()
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass
    if thread is not None:
        thread.join(timeout=2)
    return "Proxy stopped."


# ---------------------------------------------------------- proxy checker
def parse_proxy_entry(entry):
    """'host:port' or 'host:port:user:pass' -> dict or None."""
    parts = entry.strip().split(":")
    if len(parts) not in (2, 4) or not parts[0]:
        return None
    try:
        port = int(parts[1])
    except ValueError:
        return None
    out = {"host": parts[0], "port": port, "user": "", "pass": ""}
    if len(parts) == 4:
        out["user"], out["pass"] = parts[2], parts[3]
    return out


def check_proxy(entry, test_url, timeout=6.0):
    """Test one proxy against test_url. Returns a result dict."""
    parsed = parse_proxy_entry(entry)
    if parsed is None:
        return {"entry": entry, "alive": False, "latency_ms": None,
                "note": "Format বুঝতে পারিনি — host:port বা "
                        "host:port:user:pass হওয়া উচিত।"}
    t0 = time.time()
    try:
        sock = socket.create_connection(
            (parsed["host"], parsed["port"]), timeout=timeout)
        sock.settimeout(timeout)
        target = urlparse(test_url)
        host_hdr = target.hostname or ""
        if target.port:
            host_hdr += f":{target.port}"
        lines = [f"GET {test_url} HTTP/1.1", f"Host: {host_hdr}",
                 "User-Agent: AllInOne-ProxyChecker", "Connection: close"]
        if parsed["user"]:
            token = base64.b64encode(
                f"{parsed['user']}:{parsed['pass']}".encode()).decode()
            lines.append(f"Proxy-Authorization: Basic {token}")
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        data = b""
        while len(data) < 32768:
            chunk = sock.recv(8192)
            if not chunk:
                break
            data += chunk
        sock.close()
        latency = int((time.time() - t0) * 1000)
        status = data.split(b"\r\n", 1)[0].decode("iso-8859-1", "replace")
        if not status.startswith("HTTP/"):
            return {"entry": entry, "alive": False, "latency_ms": latency,
                    "note": f"Proxy উত্তর দিল, কিন্তু HTTP না: "
                            f"{status[:60]!r}"}
        body = data.decode("iso-8859-1", "replace").lower()
        if "x-forwarded-for" in body:
            note = (f"{status} · ⚠️ TRANSPARENT — echo page-এ "
                    "X-Forwarded-For দেখা গেছে, মানে target তোমার আসল "
                    "IP দেখতে পায়।")
        elif "via:" in body or "\"via\"" in body:
            note = (f"{status} · ANONYMOUS-ish — Via header আছে (proxy "
                    "আছে বোঝা যায়), কিন্তু X-Forwarded-For leak হয়নি।")
        elif len(data) > 200:
            note = (f"{status} · সাড়া পাওয়া গেছে। Anonymity মাপতে "
                    "test URL-এ নিজের echo page দাও।")
        else:
            note = f"{status} · সাড়া পাওয়া গেছে (ছোট response)।"
        return {"entry": entry, "alive": True, "latency_ms": latency,
                "note": note}
    except Exception as exc:
        latency = int((time.time() - t0) * 1000)
        return {"entry": entry, "alive": False, "latency_ms": latency,
                "note": f"Unreachable — {type(exc).__name__}: {exc}"}


def run_checks(text, test_url, timeout=6.0):
    results = []
    for line in text.splitlines():
        if line.strip():
            results.append(check_proxy(line.strip(), test_url, timeout))
    conn = _db()
    with conn:
        for r in results:
            conn.execute(
                "INSERT INTO checks (ts, entry, alive, latency_ms, note)"
                " VALUES (?, ?, ?, ?, ?)",
                (_now_str(), r["entry"], 1 if r["alive"] else 0,
                 r["latency_ms"] or 0, r["note"]))
    conn.close()
    return results


# ---------------------------------------------------------------- lessons
LESSONS = [
    ("What is a proxy?",
     "A proxy is a middleman: your request goes to the proxy first, "
     "and the proxy forwards it to the real destination. The site "
     "sees the PROXY's IP address, not yours. Companies use proxies "
     "for filtering and logging; people use them for privacy and to "
     "reach services through another network.",
     "Proxy হলো মাঝখানের লোক — তোমার request আগে proxy-র কাছে যায়, "
     "সে পাঠিয়ে দেয় আসল site-এ। Site দেখে proxy-র IP, তোমারটা না।"),
    ("HTTP proxy vs CONNECT vs SOCKS",
     "A plain HTTP proxy forwards normal http:// requests and can "
     "read/modify them. CONNECT is a tunnel: the proxy just passes "
     "encrypted bytes through, which is how https:// works via a "
     "proxy — it cannot see the content. SOCKS (v5) is a lower-level "
     "tunnel that can carry almost any traffic, not just web.",
     "HTTP proxy সাধারণ http request পাঠায় (পড়তেও পারে)। CONNECT "
     "হলো tunnel — শুধু encrypted byte পাঠিয়ে দেয়, ভেতরের কিছু দেখে "
     "না; https এভাবেই proxy দিয়ে চলে। SOCKS আরও নিচের স্তরের "
     "tunnel, প্রায় সব ধরনের traffic নিতে পারে।"),
    ("Anonymity levels: transparent / anonymous / elite",
     "Transparent proxies forward your real IP (X-Forwarded-For) — "
     "zero privacy. Anonymous proxies hide your IP but announce "
     "that a proxy is in use (Via header). Elite/high-anonymity "
     "proxies hide both. The Proxy Checker above can spot the first "
     "two when your test URL is an echo page you control.",
     "Transparent proxy তোমার আসল IP-ই পাঠিয়ে দেয় — privacy শূন্য। "
     "Anonymous proxy IP লুকায়, কিন্তু proxy আছে বলে দেয়। Elite "
     "দুটোই লুকায়।"),
    ("Why free public proxies are risky",
     "Whoever runs a proxy can read — and change — everything that "
     "is not encrypted. Free public proxies are run by strangers: "
     "they can log your browsing, inject ads, or steal data typed "
     "into http:// pages. HTTPS (CONNECT tunnels) protects the "
     "content, but the proxy still sees WHICH sites you visit.",
     "Proxy যে চালায়, সে unencrypted সবকিছু পড়তে ও বদলাতে পারে। "
     "Free public proxy অচেনা মানুষের — browsing log, বিজ্ঞাপন ঢোকানো, "
     "http page-এর data চুরি — সবই সম্ভব।"),
    ("Why running your own is safer",
     "Your own proxy (like the one in this module) has exactly one "
     "user you trust: you. Keep it on 127.0.0.1 for local use, or "
     "turn ON auth before binding your LAN address — an open relay "
     "lets strangers route their traffic (and their trouble) "
     "through YOUR connection, which is why this module refuses to "
     "start one.",
     "নিজের proxy-র একমাত্র user তুমি নিজে — সেটাই নিরাপদ। LAN-এ "
     "খুললে অবশ্যই auth চালু করো; open relay মানে অচেনা মানুষ "
     "তোমার connection দিয়ে তাদের কাজ চালাবে।"),
]

_HEAD = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Proxy Maker</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;
margin:0;padding:16px}
.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;
max-width:860px}
h1{font-size:22px} h2{font-size:18px;margin-top:0}
input,button,textarea{padding:9px;margin:4px 0;border-radius:6px;
border:1px solid #475569}
input,textarea{background:#0f172a;color:#e2e8f0}
textarea{width:100%;box-sizing:border-box}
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
def _ui_page():
    conf = cfg()
    conn = _db()
    log_rows = conn.execute(
        "SELECT ts, client, method, host, bytes, note FROM proxy_log"
        " ORDER BY id DESC LIMIT 15").fetchall()
    totals = conn.execute(
        "SELECT COUNT(*) c, COALESCE(SUM(bytes), 0) b FROM proxy_log"
    ).fetchone()
    conn.close()

    parts = [_HEAD, "<div class='card'><h1>🌐 Proxy Maker</h1>",
             "<p>Run your OWN proxy on this device, and check other "
             "proxies safely. A teaching tool: watch exactly what a "
             "proxy sees and does.</p>"]
    if _state["proxy_msg"]:
        parts.append(
            f"<p class='ok'>{html.escape(_state['proxy_msg'])}</p>")

    # ---- my proxy server
    if _state["proxy_on"]:
        status = (f"<span class='ok'><b>RUNNING</b> on "
                  f"{html.escape(conf['bind_host'])}:"
                  f"{conf['proxy_port']}</span>")
        btn = ("<form method='post' action='/proxy_stop'>"
               "<button class='warn' type='submit'>⏹ Stop proxy"
               "</button></form>")
    else:
        status = "<span class='bad'><b>STOPPED</b></span>"
        btn = ("<form method='post' action='/proxy_start'>"
               "<button type='submit'>▶ Start proxy</button></form>")
    auth_state = ("ON" if conf["auth_enabled"] else "OFF")
    parts.append(
        "<h2>🖥️ My Proxy Server</h2>"
        f"<p>Status: {status} · Auth: <b>{auth_state}</b>"
        f"{' · user <code>' + html.escape(conf['auth_user']) + '</code>' if conf['auth_user'] else ''}</p>"
        f"{btn}"
        "<form method='post' action='/proxy_settings'>"
        "Bind host <input name='bind_host' size='12' "
        f"value='{html.escape(conf['bind_host'])}'> "
        "Proxy port <input name='proxy_port' size='6' "
        f"value='{conf['proxy_port']}'> "
        "Auth <select name='auth_enabled'>"
        f"<option value='1'{' selected' if conf['auth_enabled'] else ''}>ON</option>"
        f"<option value='0'{' selected' if not conf['auth_enabled'] else ''}>OFF</option>"
        "</select> "
        "Username <input name='auth_user' size='10' "
        f"value='{html.escape(conf['auth_user'])}'> "
        "New password <input name='auth_pass' type='password' size='10' "
        "placeholder='(unchanged if empty)'> "
        "<button class='grey' type='submit'>Save settings</button>"
        "</form>"
        "<p class='dim'>⚠️ Safety guard: binding anything other than "
        "127.0.0.1 requires auth ON — the proxy refuses to start as "
        "an open relay. Use it as "
        "<code>http://127.0.0.1:" + str(conf["proxy_port"]) + "</code> "
        "in your browser or Termux (curl -x …).</p></div>")

    # ---- live log
    rows = "".join(
        f"<tr><td>{html.escape(r['ts'])}</td>"
        f"<td><code>{html.escape(r['client'])}</code></td>"
        f"<td>{html.escape(r['method'])}</td>"
        f"<td><code>{html.escape(r['host'])}</code></td>"
        f"<td>{r['bytes']}</td>"
        f"<td>{html.escape(r['note'] or '')}</td></tr>"
        for r in log_rows)
    parts.append(
        "<div class='card'><h2>🧾 Proxy log</h2>"
        f"<p><span class='stat'>Requests<b>{totals['c']}</b></span>"
        f"<span class='stat'>Bytes relayed<b>{totals['b']}</b></span></p>"
        + (f"<table><tr><th>Time</th><th>Client</th><th>Method</th>"
           f"<th>Host</th><th>Bytes</th><th>Note</th></tr>{rows}"
           "</table>" if rows else
           "<p class='dim'>No requests yet — start the proxy and "
           "browse through it.</p>")
        + "</div>")

    # ---- checker
    parts.append(
        "<div class='card'><h2>🔍 Proxy Checker</h2>"
        "<p>Paste proxies, one per line — <code>host:port</code> or "
        "<code>host:port:user:pass</code>. Each is tested against the "
        "test URL. This tool never fetches proxy lists from the "
        "internet; only what you paste is tested.</p>"
        "<form method='post' action='/check'>"
        "<textarea name='proxies' rows='5' placeholder='203.0.113.10:8080"
        "&#10;198.51.100.23:3128&#10;192.0.2.55:8080:demo:demo'></textarea>"
        "Test URL <input name='test_url' size='34' "
        f"value='{html.escape(conf['test_url'])}'> "
        "<button type='submit'>▶ Test proxies</button></form>")
    if _state["check_msg"]:
        parts.append(
            f"<p class='ok'>{html.escape(_state['check_msg'])}</p>")
    if _state["check_results"] is not None:
        rows = "".join(
            f"<tr><td><code>{html.escape(r['entry'])}</code></td>"
            f"<td>{'✅ alive' if r['alive'] else '❌ dead'}</td>"
            f"<td>{r['latency_ms'] if r['latency_ms'] is not None else '—'} ms</td>"
            f"<td>{html.escape(r['note'])}</td></tr>"
            for r in _state["check_results"])
        parts.append(
            f"<table><tr><th>Proxy</th><th>Result</th><th>Latency</th>"
            f"<th>Note</th></tr>{rows}</table>")
    parts.append("</div>")

    # ---- lessons
    parts.append("<div class='card'><h2>📚 Lessons</h2>")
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
        if path == "/proxy_start":
            _state["proxy_msg"] = start_proxy()
        elif path == "/proxy_stop":
            _state["proxy_msg"] = stop_proxy()
        elif path == "/proxy_settings":
            try:
                port = int(fields.get("proxy_port", ["8890"])[0])
                if not (1 <= port <= 65535):
                    raise ValueError
                _set("bind_host",
                     fields.get("bind_host", ["127.0.0.1"])[0].strip()
                     or "127.0.0.1")
                _set("proxy_port", port)
                _set("auth_enabled",
                     1 if fields.get("auth_enabled", ["0"])[0] == "1"
                     else 0)
                _set("auth_user",
                     fields.get("auth_user", [""])[0].strip())
                new_pw = fields.get("auth_pass", [""])[0]
                if new_pw:
                    set_password(new_pw)
                _state["proxy_msg"] = (
                    "Settings saved. Restart the proxy to apply them.")
            except ValueError:
                _state["proxy_msg"] = "Proxy port must be a number 1–65535."
        elif path == "/check":
            test_url = fields.get(
                "test_url", [DEFAULTS["test_url"]])[0].strip() \
                or DEFAULTS["test_url"]
            _set("test_url", test_url)
            results = run_checks(
                fields.get("proxies", [""])[0], test_url)
            _state["check_results"] = results
            alive = sum(1 for r in results if r["alive"])
            _state["check_msg"] = (
                f"Checked {len(results)} proxies — {alive} alive, "
                f"{len(results) - alive} dead/unreachable.")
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
    stop_proxy()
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
    conf = cfg()
    conn = _db()
    total = conn.execute(
        "SELECT COUNT(*) c FROM proxy_log").fetchone()["c"]
    checks = conn.execute(
        "SELECT COUNT(*) c FROM checks").fetchone()["c"]
    conn.close()
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop" if running else "▶ Start"
    proxy_state = "ON" if _state["proxy_on"] else "off"
    return (
        "<div class='card'><h2>🌐 Proxy Maker</h2>"
        "<p>Run your own HTTP/CONNECT proxy (loopback by default, "
        "auth-guarded on LAN) with a live request log, plus a checker "
        "for proxies you paste in.</p>"
        f"<form method='post' action='/module/proxymaker/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button>"
        "</form>"
        f"<p>Forwarding proxy: <b>{proxy_state}</b> "
        f"({html.escape(conf['bind_host'])}:{conf['proxy_port']}) · "
        f"Logged requests: <b>{total}</b> · Proxies checked: "
        f"<b>{checks}</b></p>"
        f"<p>Open the full UI: <a class='btn primary' "
        f"href='http://127.0.0.1:{PORT}/' target='_blank'>"
        f"Proxy Maker UI :{PORT}</a></p></div>")


MODULE = {
    "id": "proxymaker",
    "name": "Proxy Maker",
    "icon": "🌐",
    "description": "Run your own HTTP/CONNECT proxy with optional "
                   "auth and a live log (open relays refused), plus a "
                   "checker for pasted proxies — alive/dead, latency, "
                   "anonymity notes.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
