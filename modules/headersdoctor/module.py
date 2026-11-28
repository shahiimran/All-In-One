"""HTTP Headers Doctor — security header পরীক্ষা।

Fetches a site's HTTP response headers and grades the six security
headers that matter (HSTS, CSP, X-Frame-Options,
X-Content-Type-Options, Referrer-Policy, Permissions-Policy):
a 0-100 score, a per-header verdict, and a plain fix explanation
in English + বাংলা. Pure stdlib. Port 8935.
"""
import html
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, urlopen

PORT = 8935
_state = {"servers": [], "running": False, "last": None}
_lock = threading.Lock()

# name -> (max points, good-value check fn, fix EN, fix BN)
def _has(v):
    return bool(v and v.strip())


def _nosniff(v):
    return v and v.strip().lower() == "nosniff"


def _frame_ok(v):
    return v and v.strip().lower() in ("deny", "sameorigin")


HEADER_SPEC = {
    "Strict-Transport-Security": (
        20, _has,
        "Add 'Strict-Transport-Security: max-age=31536000' so browsers "
        "only ever use HTTPS for your site.",
        "HTTPS বাধ্যতামূলক করতে এই header যোগ করো — browser আর কখনো "
        "HTTP দিয়ে ঢুকবে না।"),
    "Content-Security-Policy": (
        25, _has,
        "Add a Content-Security-Policy that lists only the sources "
        "your pages may load scripts/styles from — it blunts XSS.",
        "Content-Security-Policy দিলে page শুধু অনুমোদিত source থেকেই "
        "script/style নেবে — XSS আক্রমণ অনেক কমে।"),
    "X-Frame-Options": (
        15, _frame_ok,
        "Add 'X-Frame-Options: DENY' (or SAMEORIGIN) so other sites "
        "cannot embed your pages in a frame (clickjacking).",
        "'X-Frame-Options: DENY' দিলে অন্য site তোমার page frame-এ "
        "বসাতে পারবে না (clickjacking ঠেকায়)।"),
    "X-Content-Type-Options": (
        15, _nosniff,
        "Add 'X-Content-Type-Options: nosniff' so browsers trust the "
        "declared content type instead of guessing.",
        "'nosniff' দিলে browser content type অনুমান করবে না — ঘোষিত "
        "type-ই মানবে।"),
    "Referrer-Policy": (
        10, _has,
        "Add 'Referrer-Policy: strict-origin-when-cross-origin' to "
        "stop leaking full URLs to other sites.",
        "Referrer-Policy দিলে অন্য site-এর কাছে তোমার পুরো URL "
        "ফাঁস হবে না।"),
    "Permissions-Policy": (
        15, _has,
        "Add a Permissions-Policy that switches off browser features "
        "your site does not need (camera, microphone, geolocation…).",
        "Permissions-Policy দিয়ে অপ্রয়োজনীয় camera/mic/location "
        "বন্ধ করে দাও।"),
}


def grade_for(score):
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 55:
        return "C"
    if score >= 35:
        return "D"
    return "F"


def grade_headers(headers):
    """Grade a headers dict (case-insensitive). Pure function."""
    lower = {str(k).lower(): str(v) for k, v in dict(headers).items()}
    checks = []
    score = 0
    for name, (points, check, fix_en, fix_bn) in HEADER_SPEC.items():
        value = lower.get(name.lower())
        present = value is not None
        good = bool(present and check(value))
        got = points if good else 0
        score += got
        checks.append({
            "name": name, "present": present, "value": value,
            "ok": good, "points": got, "max_points": points,
            "verdict": ("✅ good" if good else
                        "⚠️ present but weak" if present else "❌ missing"),
            "fix_en": fix_en, "fix_bn": fix_bn})
    return {"score": score, "grade": grade_for(score), "checks": checks}


def analyze_headers(url, timeout=8.0):
    """Fetch headers for url and grade them. Graceful on failure."""
    if "://" not in url:
        url = "https://" + url
    result = {"url": url, "status": None, "headers": {}, "score": 0,
              "grade": "F", "checks": [], "error": None}
    try:
        req = Request(url, method="HEAD",
                      headers={"User-Agent": "AIO-HeadersDoctor/1.0"})
        try:
            resp = urlopen(req, timeout=timeout)
        except HTTPError as exc:
            resp = exc  # headers still readable on an HTTP error
        except Exception:
            req = Request(url, headers={"User-Agent": "AIO-HeadersDoctor/1.0"})
            try:
                resp = urlopen(req, timeout=timeout)
            except HTTPError as exc:
                resp = exc
        result["status"] = resp.getcode()
        result["headers"] = {k: v for k, v in resp.headers.items()}
        try:
            resp.close()
        except Exception:
            pass
    except (URLError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        result["error"] = f"{type(reason).__name__}: {reason}"
        graded = grade_headers({})
        result["checks"] = graded["checks"]
        return result
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["checks"] = grade_headers({})["checks"]
        return result
    graded = grade_headers(result["headers"])
    result.update(graded)
    return result


# ------------------------------------------------------------------- UI
_HEAD = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HTTP Headers Doctor</title>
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
.stat{display:inline-block;background:#0f172a;border-radius:8px;
padding:8px 14px;margin:4px 8px 4px 0}.stat b{display:block;font-size:20px}
</style></head><body>"""


def _ui_page():
    parts = [_HEAD, "<div class='card'><h1>🩻 HTTP Headers Doctor</h1>",
             "<p>Grades the six security headers of any site and tells "
             "you exactly how to fix each missing one. যেকোনো সাইটের "
             "security header পরীক্ষা করে নম্বর আর সমাধান দেয়।</p>",
             "<form method='post' action='/analyze'>"
             "<input name='url' placeholder='https://example.com' size='36'> "
             "<button type='submit'>Diagnose / পরীক্ষা</button></form>"]
    last = _state["last"]
    if last:
        parts.append(f"<span class='stat'>Score<b>{last['score']}/100</b>"
                     f"</span><span class='stat'>Grade<b>{last['grade']}"
                     f"</b></span>")
        if last["error"]:
            parts.append(f"<p class='bad'>⚠️ {html.escape(last['error'])}</p>")
        parts.append("<table><tr><th>Header</th><th>Verdict</th>"
                     "<th>Points</th><th>Fix</th></tr>")
        for c in last["checks"]:
            parts.append(
                f"<tr><td><code>{html.escape(c['name'])}</code></td>"
                f"<td>{c['verdict']}</td>"
                f"<td>{c['points']}/{c['max_points']}</td>"
                f"<td>{html.escape(c['fix_en'])}<br>"
                f"<span class='dim'>{html.escape(c['fix_bn'])}</span>"
                f"</td></tr>")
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
        if urlparse(self.path).path == "/analyze":
            _state["last"] = analyze_headers(
                fields.get("url", ["https://example.com"])[0])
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
        "<div class='card'><h2>🩻 HTTP Headers Doctor</h2>"
        "<p>Grades a site's six key security headers (0–100 + grade), "
        "with a per-header verdict and a fix in English + বাংলা.</p>"
        f"<form method='post' action='/module/headersdoctor/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button></form>"
        f"<p>Open the full UI: <a class='btn primary' "
        f"href='http://127.0.0.1:{PORT}/' target='_blank'>"
        f"HTTP Headers Doctor UI :{PORT}</a></p></div>")


MODULE = {
    "id": "headersdoctor",
    "name": "HTTP Headers Doctor",
    "icon": "🩻",
    "description": "Grades the six HTTP security headers of any site "
                   "with per-header verdicts and fixes (EN+BN).",
    "start": start, "stop": stop, "is_running": is_running, "page": page,
}
