"""Website Health Checker — website চালু আছে কিনা যাচাই।

Checks a URL end to end: follows redirects manually (recording the
whole chain), times the response, reads the TLS certificate expiry
for https sites, and gives an up/down verdict. Every check is stored
in data/webhealth.db. Pure stdlib. Port 8933.
"""
import html
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, build_opener, HTTPRedirectHandler

from core.db import connect

PORT = 8933
_state = {"servers": [], "running": False, "last": None}
_lock = threading.Lock()


def _db():
    conn = connect("webhealth.db")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS checks ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, url TEXT,"
        " final_url TEXT, status INTEGER, time_ms INTEGER,"
        " tls_days INTEGER, up INTEGER, error TEXT)")
    conn.commit()
    return conn


def _now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _tls_days_left(host, port=443, timeout=5.0):
    """Days until the TLS cert of host:port expires (None on failure)."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
        not_after = cert.get("notAfter")
        if not not_after:
            return None
        exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        exp = exp.replace(tzinfo=timezone.utc)
        return (exp - datetime.now(timezone.utc)).days
    except Exception:
        return None


def check_site(url, timeout=8.0, max_redirects=5):
    """Check one URL. Returns a dict; never raises — offline or broken
    sites come back as up=False with an error string."""
    if "://" not in url:
        url = "https://" + url
    result = {"url": url, "final_url": url, "status": None,
              "redirects": [], "time_ms": None, "tls_days_left": None,
              "up": False, "error": None}
    opener = build_opener(_NoRedirect)
    current = url
    started = time.time()
    try:
        for _ in range(max_redirects + 1):
            req = Request(current, headers={"User-Agent": "AIO-WebHealth/1.0"})
            try:
                resp = opener.open(req, timeout=timeout)
                status = resp.getcode()
                resp.close()
            except HTTPError as exc:  # 3xx (no-redirect) and 4xx/5xx
                status = exc.code
                if status in (301, 302, 303, 307, 308):
                    loc = exc.headers.get("Location")
                    if loc:
                        from urllib.parse import urljoin
                        nxt = urljoin(current, loc)
                        result["redirects"].append(
                            {"from": current, "status": status, "to": nxt})
                        current = nxt
                        continue
                # a real HTTP answer: the site responded
                result["status"] = status
                result["final_url"] = current
                result["up"] = status < 500
                if status >= 400:
                    result["error"] = f"HTTP {status}"
                break
            result["status"] = status
            result["final_url"] = current
            result["up"] = status < 500
            break
        else:
            result["error"] = "Too many redirects."
    except (URLError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        result["error"] = f"{type(reason).__name__}: {reason}"
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    result["time_ms"] = int((time.time() - started) * 1000)
    parsed = urlparse(result["final_url"])
    if parsed.scheme == "https" and parsed.hostname:
        result["tls_days_left"] = _tls_days_left(
            parsed.hostname, parsed.port or 443, timeout=timeout)
    try:
        conn = _db()
        with conn:
            conn.execute(
                "INSERT INTO checks (ts, url, final_url, status, time_ms,"
                " tls_days, up, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (_now_str(), result["url"], result["final_url"],
                 result["status"], result["time_ms"],
                 result["tls_days_left"], 1 if result["up"] else 0,
                 result["error"]))
        conn.close()
    except Exception:
        pass
    return result


def history(limit=20):
    conn = _db()
    rows = conn.execute(
        "SELECT ts, url, final_url, status, time_ms, tls_days, up, error"
        " FROM checks ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ------------------------------------------------------------------- UI
_HEAD = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Website Health Checker</title>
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
    parts = [_HEAD, "<div class='card'><h1>🩺 Website Health Checker</h1>",
             "<p>Is a site up? We follow its redirects, time it, and "
             "check its TLS certificate expiry. সাইট চালু আছে কিনা, "
             "কত দ্রুত, আর certificate-এর মেয়াদ কতদিন বাকি — সব একসাথে।</p>",
             "<form method='post' action='/check'>"
             "<input name='url' placeholder='https://example.com' size='36'> "
             "<button type='submit'>Check / যাচাই</button></form>"]
    last = _state["last"]
    if last:
        verdict = ("<span class='ok'>✅ UP</span>" if last["up"]
                   else "<span class='bad'>❌ DOWN</span>")
        parts.append(f"<h2>{verdict} {html.escape(last['final_url'])}</h2>")
        parts.append(
            f"<p>Status: <b>{last['status']}</b> · Time: "
            f"<b>{last['time_ms']} ms</b> · TLS days left: "
            f"<b>{last['tls_days_left']}</b></p>")
        if last["error"]:
            parts.append(f"<p class='bad'>{html.escape(last['error'])}</p>")
        for r in last["redirects"]:
            parts.append(f"<p class='dim'>↪ {r['status']} "
                         f"{html.escape(r['from'])} → "
                         f"{html.escape(r['to'])}</p>")
    rows = history(15)
    if rows:
        parts.append("</div><div class='card'><h2>🧾 History</h2><table>"
                     "<tr><th>Time</th><th>URL</th><th>Status</th>"
                     "<th>ms</th><th>Up?</th></tr>")
        for r in rows:
            parts.append(
                f"<tr><td>{html.escape(r['ts'])}</td>"
                f"<td>{html.escape(r['url'])}</td><td>{r['status']}</td>"
                f"<td>{r['time_ms']}</td>"
                f"<td>{'✅' if r['up'] else '❌'}</td></tr>")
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
        if urlparse(self.path).path == "/check":
            _state["last"] = check_site(
                fields.get("url", ["https://example.com"])[0])
        self.send_response(303)
        self.send_header("Location", "/")
        self.end_headers()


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
    total = len(history(1000))
    return (
        "<div class='card'><h2>🩺 Website Health Checker</h2>"
        "<p>Up/down verdict for any URL: redirect chain, response time "
        "and TLS certificate expiry, with a saved check history.</p>"
        f"<form method='post' action='/module/webhealth/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button></form>"
        f"<p>Checks stored: <b>{total}</b></p>"
        f"<p>Open the full UI: <a class='btn primary' "
        f"href='http://127.0.0.1:{PORT}/' target='_blank'>"
        f"Website Health Checker UI :{PORT}</a></p></div>")


MODULE = {
    "id": "webhealth",
    "name": "Website Health Checker",
    "icon": "🩺",
    "description": "Up/down check with redirect chain, response time "
                   "and TLS expiry, plus saved history.",
    "start": start, "stop": stop, "is_running": is_running, "page": page,
}
