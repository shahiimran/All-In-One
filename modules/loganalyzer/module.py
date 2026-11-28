"""Log Analyzer — সার্ভার লগ বিশ্লেষণ ও brute-force burst শনাক্তকরণ।

Paste any plain-text log and get: total lines, the top-talking IP
addresses, an error count (lines mentioning ERROR / error / failed /
Failed), up to 5 sample error lines, and brute-force burst detection
— the same IP with >= 10 "login"/"auth" mentions inside any 5-minute
window (timestamps read from an ISO-like token or an HH:MM:SS token
at the start of the line). Pure stdlib. Port 8943.
"""
import html
import re
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = 8943

_state = {"servers": [], "running": False, "last": None}
_lock = threading.Lock()

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
ISO_TS_RE = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})")
HMS_RE = re.compile(r"\b(\d{2}):(\d{2}):(\d{2})\b")
ERROR_WORDS = ("ERROR", "error", "failed", "Failed")
AUTH_WORDS = ("login", "auth")
BURST_THRESHOLD = 10
WINDOW_MINUTES = 5


def _line_minutes(line):
    """Minutes-since-midnight (plus day offset for ISO dates) of the
    first timestamp in the line, or None when there is none."""
    m = ISO_TS_RE.search(line)
    if m:
        _y, _mo, d, hh, mm, ss = (int(x) for x in m.groups())
        return d * 1440 + hh * 60 + mm + ss / 60.0
    m = HMS_RE.search(line)
    if m:
        hh, mm, ss = (int(x) for x in m.groups())
        return hh * 60 + mm + ss / 60.0
    return None


def analyze_log(text):
    """Analyse log text.

    Returns {"total_lines", "top_ips": [(ip, count), ...],
    "error_count", "bursts": [{"ip", "count", "window"}],
    "sample_errors": [line, ...]}.
    """
    lines = (text or "").splitlines()
    ip_counter = Counter()
    error_count = 0
    sample_errors = []
    auth_times = {}  # ip -> [minutes, ...]
    for line in lines:
        ips = IP_RE.findall(line)
        for ip in ips:
            ip_counter[ip] += 1
        if any(w in line for w in ERROR_WORDS):
            error_count += 1
            if len(sample_errors) < 5:
                sample_errors.append(line.strip())
        low = line.lower()
        if ips and any(w in low for w in AUTH_WORDS):
            minutes = _line_minutes(line)
            if minutes is not None:
                for ip in set(ips):
                    auth_times.setdefault(ip, []).append(minutes)
    bursts = []
    window = WINDOW_MINUTES
    for ip, times in auth_times.items():
        times.sort()
        best = 0
        j = 0
        for i, t in enumerate(times):
            while t - times[j] > window:
                j += 1
            best = max(best, i - j + 1)
        if best >= BURST_THRESHOLD:
            bursts.append({"ip": ip, "count": best,
                           "window": f"{WINDOW_MINUTES} minutes"})
    bursts.sort(key=lambda b: -b["count"])
    return {
        "total_lines": len(lines),
        "top_ips": ip_counter.most_common(10),
        "error_count": error_count,
        "bursts": bursts,
        "sample_errors": sample_errors,
    }


DEMO_LOG = "\n".join(
    [f"2026-01-01 10:0{i % 3}:{10 + i:02d} sshd auth failed login "
     f"for root from 203.0.113.99 port 22" for i in range(12)]
    + ["2026-01-01 09:00:01 nginx GET /index.html 200 from "
       "192.168.1.10",
       "2026-01-01 09:05:44 nginx GET /style.css 200 from "
       "192.168.1.10",
       "2026-01-01 11:20:00 app ERROR database connection retry",
       "2026-01-01 12:00:00 cron job finished ok from 192.168.1.10"])


# ------------------------------------------------------------------- UI
_HEAD = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Log Analyzer</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;
margin:0;padding:16px}
.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;
max-width:860px}
h1{font-size:22px} h2{font-size:18px;margin-top:0}
textarea,button{padding:9px;margin:4px 0;border-radius:6px;
border:1px solid #475569}
textarea{background:#0f172a;color:#e2e8f0;width:95%}
button{background:#2563eb;color:#fff;border:0;cursor:pointer}
button.grey{background:#475569}
table{border-collapse:collapse;width:100%;font-size:14px}
td,th{border-bottom:1px solid #334155;padding:6px 8px;text-align:left}
.alert{background:#7f1d1d;border:1px solid #ef4444;border-radius:8px;
padding:12px;margin:10px 0}
.ok{color:#4ade80}.bad{color:#f87171}.dim{color:#94a3b8}
code{background:#0f172a;padding:1px 5px;border-radius:4px}
.stat{display:inline-block;background:#0f172a;border-radius:8px;
padding:8px 14px;margin:4px 8px 4px 0}.stat b{display:block;font-size:20px}
</style></head><body>"""


def _ui_page():
    parts = [_HEAD,
             "<div class='card'><h1>📜 Log Analyzer</h1>",
             "<p>Paste a log: top-talking IPs, error count, sample "
             "errors, and brute-force burst detection (≥10 login/auth "
             "events from one IP inside 5 minutes). Log paste করলে "
             "সারাংশ ও আক্রমণের burst ধরা পড়বে।</p>",
             "<form method='post' action='/analyze'>"
             "<textarea name='log' rows='10' placeholder='Paste log "
             "lines here — এখানে log paste করো'></textarea>"
             "<button type='submit'>Analyze</button></form>"
             "<form method='post' action='/demo'>"
             "<button class='grey' type='submit'>Load fictional demo "
             "log (TEST-NET)</button></form>"]
    last = _state["last"]
    if last:
        parts.append(
            f"<span class='stat'>Lines<b>{last['total_lines']}</b>"
            f"</span>"
            f"<span class='stat'>Errors<b>{last['error_count']}</b>"
            f"</span>"
            f"<span class='stat'>Bursts<b>{len(last['bursts'])}</b>"
            f"</span>")
        for b in last["bursts"]:
            parts.append(
                "<div class='alert'>🚨 <b>Possible brute force</b> — "
                f"IP <code>{html.escape(b['ip'])}</code>: "
                f"<b>{b['count']} login/auth events</b> inside "
                f"{html.escape(b['window'])}.</div>")
        if not last["bursts"]:
            parts.append("<p class='ok'>✅ No login burst detected.</p>")
        if last["top_ips"]:
            parts.append("<h2>Top talkers</h2><table><tr><th>IP</th>"
                         "<th>Mentions</th></tr>")
            for ip, count in last["top_ips"]:
                parts.append(f"<tr><td><code>{html.escape(ip)}</code>"
                             f"</td><td>{count}</td></tr>")
            parts.append("</table>")
        if last["sample_errors"]:
            parts.append("<h2>Sample error lines</h2>")
            for line in last["sample_errors"]:
                parts.append(f"<p><code>{html.escape(line)}</code></p>")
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
        path = urlparse(self.path).path
        if path == "/analyze":
            _state["last"] = analyze_log(fields.get("log", [""])[0])
        elif path == "/demo":
            _state["last"] = analyze_log(DEMO_LOG)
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
        "<div class='card'><h2>📜 Log Analyzer</h2>"
        "<p>Paste any log: top-talking IPs, error counts with "
        "samples, and brute-force burst detection (≥10 login/auth "
        "events per IP in 5 minutes). Log বিশ্লেষণ ও আক্রমণ শনাক্ত।"
        "</p>"
        f"<form method='post' action='/module/loganalyzer/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button>"
        "</form>"
        f"<p>Open the full UI: <a class='btn primary' "
        f"href='http://127.0.0.1:{PORT}/' target='_blank'>"
        f"Log Analyzer UI :{PORT}</a></p></div>")


MODULE = {
    "id": "loganalyzer",
    "name": "Log Analyzer",
    "icon": "📜",
    "description": "Log summaries: top IPs, error counts/samples, "
                   "and brute-force burst detection.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
