"""Duplicate Finder — একই ফাইলের ডুপ্লিকেট কপি খোঁজা (শুধু রিপোর্ট)।

Walks a folder, groups files first by size and then by SHA-256 hash,
and reports which files are exact duplicates of each other and how
much space the extra copies waste. REPORT ONLY — this module has no
delete functionality at all, by design. Pure stdlib. Port 8940.
"""
import hashlib
import html
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

PORT = 8940

_state = {"servers": [], "running": False, "last": None, "msg": ""}
_lock = threading.Lock()

CHUNK = 1024 * 256


def _hash_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(CHUNK)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def scan_folder(path):
    """Find exact duplicate files under `path`.

    Returns {"groups": [{"hash", "size", "paths": [...]}, ...],
    "wasted_bytes": int, "files_scanned": int}. Files are grouped by
    size first (cheap), and only same-size files are hashed. Nothing
    is ever deleted or modified.
    """
    root = Path(path)
    by_size = {}
    scanned = 0
    if root.is_dir():
        for dirpath, _dirs, names in os.walk(root):
            for name in names:
                p = Path(dirpath) / name
                try:
                    size = p.stat().st_size
                except OSError:
                    continue
                scanned += 1
                by_size.setdefault(size, []).append(p)
    groups = []
    wasted = 0
    for size, paths in by_size.items():
        if len(paths) < 2 or size == 0:
            continue
        by_hash = {}
        for p in paths:
            try:
                digest = _hash_file(p)
            except OSError:
                continue
            by_hash.setdefault(digest, []).append(str(p))
        for digest, same in by_hash.items():
            if len(same) >= 2:
                groups.append({"hash": digest, "size": size,
                               "paths": sorted(same)})
                wasted += size * (len(same) - 1)
    groups.sort(key=lambda g: -g["size"] * (len(g["paths"]) - 1))
    return {"groups": groups, "wasted_bytes": wasted,
            "files_scanned": scanned}


def _fmt_bytes(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


# ------------------------------------------------------------------- UI
_HEAD = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Duplicate Finder</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;
margin:0;padding:16px}
.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;
max-width:860px}
h1{font-size:22px} h2{font-size:18px;margin-top:0}
input,button{padding:9px;margin:4px 0;border-radius:6px;border:1px solid #475569}
input{background:#0f172a;color:#e2e8f0;width:70%}
button{background:#2563eb;color:#fff;border:0;cursor:pointer}
.ok{color:#4ade80}.bad{color:#f87171}.dim{color:#94a3b8}
code{background:#0f172a;padding:1px 5px;border-radius:4px}
.stat{display:inline-block;background:#0f172a;border-radius:8px;
padding:8px 14px;margin:4px 8px 4px 0}.stat b{display:block;font-size:20px}
</style></head><body>"""


def _ui_page():
    parts = [_HEAD,
             "<div class='card'><h1>👯 Duplicate Finder</h1>",
             "<p>Find exact duplicate files in a folder (grouped by "
             "size, confirmed by SHA-256) and see how much space the "
             "extra copies waste. <b>Report only — this tool never "
             "deletes anything.</b> শুধু রিপোর্ট — কোনো ফাইল মোছা হয় "
             "না।</p>",
             "<form method='post' action='/scan'>"
             "<input name='path' placeholder='Folder path — ফোল্ডারের "
             "পথ'> <button type='submit'>Scan folder</button></form>"]
    if _state["msg"]:
        parts.append(f"<p>{_state['msg']}</p>")
    last = _state["last"]
    if last:
        parts.append(
            f"<span class='stat'>Files scanned<b>"
            f"{last['files_scanned']}</b></span>"
            f"<span class='stat'>Duplicate groups<b>"
            f"{len(last['groups'])}</b></span>"
            f"<span class='stat'>Wasted space<b>"
            f"{_fmt_bytes(last['wasted_bytes'])}</b></span>")
        if not last["groups"]:
            parts.append("<p class='ok'>✅ No duplicates found.</p>")
        for g in last["groups"]:
            parts.append(
                f"<h2>Hash <code>{html.escape(g['hash'][:16])}…</code>"
                f" — {len(g['paths'])} copies × "
                f"{_fmt_bytes(g['size'])}</h2><ul>")
            for p in g["paths"]:
                parts.append(f"<li><code>{html.escape(p)}</code></li>")
            parts.append("</ul>")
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
        if urlparse(self.path).path == "/scan":
            path = fields.get("path", [""])[0].strip()
            if not path or not Path(path).is_dir():
                _state["msg"] = ("<span class='bad'>❌ That folder "
                                 "does not exist. ফোল্ডারটি পাওয়া "
                                 "যায়নি।</span>")
                _state["last"] = None
            else:
                _state["last"] = scan_folder(path)
                _state["msg"] = ""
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
        "<div class='card'><h2>👯 Duplicate Finder</h2>"
        "<p>Scan a folder for exact duplicate files (size + SHA-256) "
        "and see the wasted space. Report only — nothing is ever "
        "deleted. শুধু রিপোর্ট, কোনো ফাইল মোছা হয় না।</p>"
        f"<form method='post' action='/module/dupfinder/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button>"
        "</form>"
        f"<p>Open the full UI: <a class='btn primary' "
        f"href='http://127.0.0.1:{PORT}/' target='_blank'>"
        f"Duplicate Finder UI :{PORT}</a></p></div>")


MODULE = {
    "id": "dupfinder",
    "name": "Duplicate Finder",
    "icon": "👯",
    "description": "Find exact duplicate files by size + SHA-256 and "
                   "report wasted space. Report only, never deletes.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
