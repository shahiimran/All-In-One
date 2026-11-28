"""JSON Studio — JSON সাজানো, যাচাই আর খোঁজা।

Validate / format / minify JSON with precise error pinpointing
(line, column and the offending line), recursive key search that
returns JSON paths like $.a.b[0].name, and flattening to a
(path, value) tree table. Pure stdlib. Port 8937.
"""
import html
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = 8937
_state = {"servers": [], "running": False, "last": None}
_lock = threading.Lock()


def search_paths(obj, query, path="$"):
    """All paths whose KEY contains query (case-insensitive)."""
    found = []
    q = str(query).lower()
    if isinstance(obj, dict):
        for key, val in obj.items():
            p = f"{path}.{key}"
            if q in str(key).lower():
                found.append(p)
            found.extend(search_paths(val, query, p))
    elif isinstance(obj, list):
        for i, val in enumerate(obj):
            found.extend(search_paths(val, query, f"{path}[{i}]"))
    return found


def flatten_json(obj, path="$"):
    """Flatten to leaf rows: [{path, value}, ...]."""
    rows = []
    if isinstance(obj, dict):
        if not obj:
            rows.append({"path": path, "value": "{}"})
        for key, val in obj.items():
            rows.extend(flatten_json(val, f"{path}.{key}"))
    elif isinstance(obj, list):
        if not obj:
            rows.append({"path": path, "value": "[]"})
        for i, val in enumerate(obj):
            rows.extend(flatten_json(val, f"{path}[{i}]"))
    else:
        rows.append({"path": path, "value": obj})
    return rows


def process_json(text, action="validate", query=""):
    """Run one action on JSON text. Never raises for bad JSON:
    returns {ok: False, error, line, col, line_text} instead."""
    action = str(action).lower()
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        lines = str(text).splitlines()
        line_text = lines[exc.lineno - 1] if 0 < exc.lineno <= len(lines) else ""
        return {"ok": False, "action": action, "error": exc.msg,
                "line": exc.lineno, "col": exc.colno,
                "line_text": line_text}
    except Exception as exc:
        return {"ok": False, "action": action, "error": str(exc),
                "line": None, "col": None, "line_text": ""}
    out = {"ok": True, "action": action, "error": None}
    if action == "format":
        out["result"] = json.dumps(obj, indent=2, ensure_ascii=False)
    elif action == "minify":
        out["result"] = json.dumps(obj, separators=(",", ":"),
                                   ensure_ascii=False)
    elif action == "search":
        out["paths"] = search_paths(obj, query)
        out["result"] = "\n".join(out["paths"])
    elif action == "flatten":
        out["rows"] = flatten_json(obj)
        out["result"] = "\n".join(
            f"{r['path']} = {json.dumps(r['value'], ensure_ascii=False)}"
            for r in out["rows"])
    else:  # validate
        out["result"] = "Valid JSON ✓"
        out["rows"] = flatten_json(obj)
    return out


# ------------------------------------------------------------------- UI
_HEAD = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>JSON Studio</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;
margin:0;padding:16px}
.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;
max-width:860px}
h1{font-size:22px} h2{font-size:18px;margin-top:0}
input,select,button,textarea{padding:9px;margin:4px 0;border-radius:6px;
border:1px solid #475569}
input,select,textarea{background:#0f172a;color:#e2e8f0}
textarea{width:100%;box-sizing:border-box}
button{background:#2563eb;color:#fff;border:0;cursor:pointer}
table{border-collapse:collapse;width:100%;font-size:14px}
td,th{border-bottom:1px solid #334155;padding:6px 8px;text-align:left}
.ok{color:#4ade80}.bad{color:#f87171}.dim{color:#94a3b8}
pre{background:#0f172a;padding:10px;border-radius:8px;overflow:auto}
code{background:#0f172a;padding:1px 5px;border-radius:4px}
</style></head><body>"""


def _ui_page():
    parts = [_HEAD, "<div class='card'><h1>🧩 JSON Studio</h1>",
             "<p>Validate, pretty-print, minify, search keys and flatten "
             "JSON — with the exact line and column when it breaks. "
             "JSON যাচাই, সাজানো আর key খোঁজা — ভুল হলে ঠিক কোন লাইনে "
             "তা-ও দেখায়।</p>",
             "<form method='post' action='/process'>"
             "<textarea name='text' rows='8' placeholder='{\"a\": 1}'>"
             "</textarea><br>"
             "<select name='action'><option>validate</option>"
             "<option>format</option><option>minify</option>"
             "<option>search</option><option>flatten</option></select> "
             "<input name='query' placeholder='key to search'> "
             "<button type='submit'>Run / চালান</button></form>"]
    last = _state["last"]
    if last:
        if last["ok"]:
            parts.append("<p class='ok'>✅ OK</p>")
            if last.get("rows") and last["action"] in ("validate", "flatten"):
                parts.append("<table><tr><th>Path</th><th>Value</th></tr>")
                for r in last["rows"]:
                    parts.append(
                        f"<tr><td><code>{html.escape(r['path'])}</code></td>"
                        f"<td>{html.escape(json.dumps(r['value'], ensure_ascii=False))}</td></tr>")
                parts.append("</table>")
            else:
                parts.append(f"<pre>{html.escape(last.get('result', ''))}</pre>")
        else:
            parts.append(
                f"<p class='bad'>❌ {html.escape(str(last['error']))} "
                f"(line {last['line']}, column {last['col']})</p>"
                f"<pre>{html.escape(str(last['line_text']))}</pre>")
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
        if urlparse(self.path).path == "/process":
            _state["last"] = process_json(
                fields.get("text", [""])[0],
                fields.get("action", ["validate"])[0],
                fields.get("query", [""])[0])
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
        "<div class='card'><h2>🧩 JSON Studio</h2>"
        "<p>Validate, format, minify and search JSON, with exact "
        "line/column error pinpointing and a flattened tree table.</p>"
        f"<form method='post' action='/module/jsonstudio/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button></form>"
        f"<p>Open the full UI: <a class='btn primary' "
        f"href='http://127.0.0.1:{PORT}/' target='_blank'>"
        f"JSON Studio UI :{PORT}</a></p></div>")


MODULE = {
    "id": "jsonstudio",
    "name": "JSON Studio",
    "icon": "🧩",
    "description": "Validate/format/minify/search/flatten JSON with "
                   "precise error pinpointing.",
    "start": start, "stop": stop, "is_running": is_running, "page": page,
}
