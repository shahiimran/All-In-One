"""Regex Tester — regular expression পরীক্ষা ও ব্যাখ্যা।

Test a regular expression against sample text: see every match with
its span and capture groups, and get a plain-language (EN+BN)
breakdown of what each token in the pattern means. Pure stdlib
(``re``). Port 8938.
"""
import html
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

PORT = 8938

_state = {"servers": [], "running": False, "last": None}
_lock = threading.Lock()

_FLAG_MAP = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL,
             "x": re.VERBOSE}


def _flags_value(flags):
    value = 0
    for ch in str(flags or ""):
        value |= _FLAG_MAP.get(ch.lower(), 0)
    return value


def test_regex(pattern, text, flags=""):
    """Run `pattern` over `text`.

    Returns {"ok": True, "matches": [{match, span, groups}, ...],
    "count": n} or {"ok": False, "error": "..."} for a bad pattern.
    """
    try:
        rx = re.compile(pattern, _flags_value(flags))
    except re.error as exc:
        return {"ok": False, "error": f"Invalid regex: {exc}"}
    matches = []
    for m in rx.finditer(text or ""):
        matches.append({
            "match": m.group(0),
            "span": [m.start(), m.end()],
            "groups": list(m.groups()),
        })
    return {"ok": True, "matches": matches, "count": len(matches)}


# ------------------------------------------------------------- explainer
_SIMPLE = {
    r"\d": ("a digit (0-9)", "একটি সংখ্যা (0-9)"),
    r"\D": ("a non-digit", "সংখ্যা নয় এমন অক্ষর"),
    r"\w": ("a word character (letter, digit or _)",
            "শব্দের অক্ষর (অক্ষর, সংখ্যা বা _)"),
    r"\W": ("a non-word character", "শব্দের অক্ষর নয় এমন"),
    r"\s": ("whitespace (space, tab, newline)",
            "ফাঁকা জায়গা (space, tab, newline)"),
    r"\S": ("a non-whitespace character", "ফাঁকা নয় এমন অক্ষর"),
    r"\b": ("a word boundary", "শব্দের সীমানা"),
    ".": ("any character except newline", "newline ছাড়া যেকোনো অক্ষর"),
    "*": ("zero or more of the previous token",
          "আগের অংশ শূন্য বা তার বেশি বার"),
    "+": ("one or more of the previous token",
          "আগের অংশ এক বা তার বেশি বার"),
    "?": ("zero or one of the previous token (optional)",
          "আগের অংশ থাকতেও পারে, নাও পারে"),
    "|": ("OR — either the left side or the right side",
          "অথবা — বাম দিক অথবা ডান দিক"),
    "^": ("start of the string (or line, with flag m)",
          "লেখার শুরু (m flag থাকলে লাইনের শুরু)"),
    "$": ("end of the string (or line, with flag m)",
          "লেখার শেষ (m flag থাকলে লাইনের শেষ)"),
    "(": ("start of a capture group", "capture group-এর শুরু"),
    ")": ("end of a capture group", "capture group-এর শেষ"),
}


def explain_pattern(pattern):
    """Plain-language breakdown of common regex tokens.

    Returns a list of (token, meaning) where meaning is "EN — BN".
    Handles escapes, character classes [...], and {n,m} quantifiers.
    """
    out = []
    i = 0
    p = pattern or ""
    while i < len(p):
        ch = p[i]
        if ch == "\\" and i + 1 < len(p):
            tok = p[i:i + 2]
            if tok in _SIMPLE:
                en, bn = _SIMPLE[tok]
                out.append((tok, f"{en} — {bn}"))
            else:
                out.append((tok, f"escaped character '{tok[1]}' "
                                 f"(matches it literally) — "
                                 f"বিশেষ অক্ষরটি নিজেই"))
            i += 2
            continue
        if ch == "[":
            j = p.find("]", i + 1)
            if j == -1:
                out.append(("[", "start of a character class "
                                 "(unclosed!) — character class-এর শুরু"))
                i += 1
                continue
            tok = p[i:j + 1]
            inner = tok[1:-1]
            if inner.startswith("^"):
                meaning = (f"any character EXCEPT {inner[1:]} — "
                           f"{inner[1:]} ছাড়া যেকোনো অক্ষর")
            else:
                meaning = (f"one character from the set [{inner}] — "
                           f"এই সেটের যেকোনো একটি অক্ষর")
            out.append((tok, meaning))
            i = j + 1
            continue
        if ch == "{":
            m = re.match(r"\{(\d*)(?:,(\d*))?\}", p[i:])
            if m:
                tok = m.group(0)
                lo, hi = m.group(1), m.group(2)
                if hi is None and lo:
                    meaning = (f"exactly {lo} of the previous token — "
                               f"আগের অংশ ঠিক {lo} বার")
                elif lo and hi:
                    meaning = (f"between {lo} and {hi} of the previous "
                               f"token — আগের অংশ {lo} থেকে {hi} বার")
                elif not lo and hi:
                    meaning = (f"up to {hi} of the previous token — "
                               f"আগের অংশ সর্বোচ্চ {hi} বার")
                else:
                    meaning = (f"at least {lo} of the previous token — "
                               f"আগের অংশ কমপক্ষে {lo} বার")
                out.append((tok, meaning))
                i += len(tok)
                continue
        if ch in _SIMPLE:
            en, bn = _SIMPLE[ch]
            out.append((ch, f"{en} — {bn}"))
        else:
            out.append((ch, f"the literal character '{ch}' — "
                            f"হুবহু '{ch}' অক্ষরটি"))
        i += 1
    return out


# ------------------------------------------------------------------- UI
_HEAD = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Regex Tester</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;
margin:0;padding:16px}
.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;
max-width:860px}
h1{font-size:22px} h2{font-size:18px;margin-top:0}
input,textarea,button{padding:9px;margin:4px 0;border-radius:6px;
border:1px solid #475569}
input,textarea{background:#0f172a;color:#e2e8f0;width:95%}
button{background:#2563eb;color:#fff;border:0;cursor:pointer}
table{border-collapse:collapse;width:100%;font-size:14px}
td,th{border-bottom:1px solid #334155;padding:6px 8px;text-align:left}
.ok{color:#4ade80}.bad{color:#f87171}.dim{color:#94a3b8}
code{background:#0f172a;padding:1px 5px;border-radius:4px}
</style></head><body>"""


def _ui_page():
    parts = [_HEAD,
             "<div class='card'><h1>🔤 Regex Tester</h1>",
             "<p>Test a regular expression against sample text and "
             "read a plain-language breakdown of the pattern. "
             "Pattern পরীক্ষা করো আর প্রতিটি অংশের মানে বুঝে নাও।</p>",
             "<form method='post' action='/test'>"
             "Pattern <input name='pattern' placeholder='e.g. "
             r"(\d{3})-(\d{4})'>"
             "Flags <input name='flags' size='4' placeholder='i m s'>"
             "<textarea name='text' rows='4' placeholder='Sample text "
             "— নমুনা লেখা'></textarea>"
             "<button type='submit'>Test regex</button></form>"]
    last = _state["last"]
    if last:
        res, expl = last["result"], last["explain"]
        parts.append(f"<p>Pattern: <code>"
                     f"{html.escape(last['pattern'])}</code></p>")
        if not res["ok"]:
            parts.append(f"<p class='bad'>❌ "
                         f"{html.escape(res['error'])}</p>")
        else:
            parts.append(f"<p class='ok'>✅ {res['count']} match(es)</p>")
            if res["matches"]:
                parts.append("<table><tr><th>Match</th><th>Span</th>"
                             "<th>Groups</th></tr>")
                for m in res["matches"]:
                    groups = ", ".join(
                        html.escape(str(g)) if g is not None else "—"
                        for g in m["groups"]) or "—"
                    parts.append(
                        f"<tr><td><code>{html.escape(m['match'])}"
                        f"</code></td><td>{m['span'][0]}–{m['span'][1]}"
                        f"</td><td>{groups}</td></tr>")
                parts.append("</table>")
        if expl:
            parts.append("<h2>🧩 Pattern breakdown — প্যাটার্নের ব্যাখ্যা"
                         "</h2><table><tr><th>Token</th><th>Meaning"
                         "</th></tr>")
            for tok, meaning in expl:
                parts.append(f"<tr><td><code>{html.escape(tok)}</code>"
                             f"</td><td>{html.escape(meaning)}</td>"
                             f"</tr>")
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
        raw = self.rfile.read(length).decode("utf-8", "replace")
        fields = parse_qs(raw)
        pattern = fields.get("pattern", [""])[0]
        text = fields.get("text", [""])[0]
        flags = fields.get("flags", [""])[0]
        _state["last"] = {
            "pattern": pattern,
            "result": test_regex(pattern, text, flags),
            "explain": explain_pattern(pattern),
        }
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
        "<div class='card'><h2>🔤 Regex Tester</h2>"
        "<p>Test regular expressions against sample text — matches, "
        "spans and capture groups — plus a plain-language EN+BN "
        "breakdown of every token in your pattern. "
        "Regex পরীক্ষা করো, pattern-এর প্রতিটি অংশের মানে বুঝো।</p>"
        f"<form method='post' action='/module/regextester/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button>"
        "</form>"
        f"<p>Open the full UI: <a class='btn primary' "
        f"href='http://127.0.0.1:{PORT}/' target='_blank'>"
        f"Regex Tester UI :{PORT}</a></p></div>")


MODULE = {
    "id": "regextester",
    "name": "Regex Tester",
    "icon": "🔤",
    "description": "Test regex patterns: matches, spans, capture "
                   "groups, and a plain-language EN+BN token breakdown.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
