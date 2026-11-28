"""File Shredder — ফাইল নিরাপদে মুছে ফেলা (শুধু demo ফোল্ডারে)।

Overwrites a file with random bytes several times (fsync after every
pass) and then unlinks it. SAFETY FIRST: this module only ever
touches files inside its own demo folder (data/shred_demo/) — or an
explicit allowed root handed in by code/tests. Arbitrary user paths
are refused. The UI also needs an explicit confirm word.

HONEST NOTE: on flash/SSD storage (every phone!), wear levelling
means overwriting may NOT erase every physical copy of the data —
the OS writes the new bytes to fresh cells and the old cells can
survive until the controller reuses them. Shredding still raises the
bar a lot for ordinary recovery tools, but it is not a guarantee.
Pure stdlib. Port 8939.
"""
import html
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from core.db import data_path

PORT = 8939

_state = {"servers": [], "running": False, "msg": ""}
_lock = threading.Lock()

CHUNK = 1024 * 256


def demo_root():
    """The one folder this module is allowed to shred inside."""
    root = data_path("shred_demo")
    root.mkdir(parents=True, exist_ok=True)
    return root


def _inside(path, root):
    try:
        Path(path).resolve().relative_to(Path(root).resolve())
        return True
    except (ValueError, OSError):
        return False


def shred_file(path, passes=3, allowed_root=None):
    """Overwrite `path` with random bytes `passes` times, then unlink.

    Returns {"path", "size", "passes", "done": True}.
    Raises PermissionError when the path is outside the allowed root
    (default: this module's data/shred_demo/ folder) and ValueError
    for a missing file / bad pass count.
    """
    root = Path(allowed_root) if allowed_root else demo_root()
    target = Path(path)
    if not _inside(target, root):
        raise PermissionError(
            f"Refused: {target} is outside the allowed shred folder "
            f"({root}). This tool only shreds files inside its demo "
            "folder — নিরাপত্তার জন্য demo ফোল্ডারের বাইরের ফাইল "
            "ছোঁয়া হয় না।")
    if not target.is_file():
        raise ValueError(f"Not a file: {target}")
    passes = int(passes)
    if passes < 1 or passes > 10:
        raise ValueError("passes must be between 1 and 10")
    size = target.stat().st_size
    with open(target, "r+b", buffering=0) as fh:
        for _ in range(passes):
            fh.seek(0)
            left = size
            while left > 0:
                block = os.urandom(min(CHUNK, left))
                fh.write(block)
                left -= len(block)
            fh.flush()
            os.fsync(fh.fileno())
    os.unlink(target)
    return {"path": str(target), "size": size, "passes": passes,
            "done": True}


def make_demo_file(name="secret-note.txt"):
    """Create a sample file inside the demo folder, ready to shred."""
    root = demo_root()
    safe = Path(name).name or "secret-note.txt"
    p = root / safe
    p.write_text(
        "DEMO secret — this file only exists so you can shred it.\n"
        "এটা শুধু demo ফাইল, ছিঁড়ে ফেলার অনুশীলনের জন্য।\n",
        encoding="utf-8")
    return p


def list_demo_files():
    root = demo_root()
    return sorted(p for p in root.iterdir() if p.is_file())


# ------------------------------------------------------------------- UI
_HEAD = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>File Shredder</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;
margin:0;padding:16px}
.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;
max-width:860px}
h1{font-size:22px} h2{font-size:18px;margin-top:0}
input,button{padding:9px;margin:4px 0;border-radius:6px;border:1px solid #475569}
input{background:#0f172a;color:#e2e8f0}
button{background:#2563eb;color:#fff;border:0;cursor:pointer}
button.warn{background:#b45309}
table{border-collapse:collapse;width:100%;font-size:14px}
td,th{border-bottom:1px solid #334155;padding:6px 8px;text-align:left}
.alert{background:#7f1d1d;border:1px solid #ef4444;border-radius:8px;
padding:12px;margin:10px 0}
.ok{color:#4ade80}.bad{color:#f87171}.dim{color:#94a3b8}
code{background:#0f172a;padding:1px 5px;border-radius:4px}
</style></head><body>"""

NOTE_EN = ("Honest note: on flash/SSD storage — every phone and most "
           "modern drives — wear levelling may keep old data in spare "
           "cells the OS cannot reach, so overwriting cannot guarantee "
           "every copy is gone. Shredding still defeats ordinary "
           "undelete tools.")
NOTE_BN = ("সৎ সতর্কবার্তা: ফোনের flash/SSD storage-এ wear levelling-এর "
           "কারণে পুরনো data অতিরিক্ত cell-এ থেকে যেতে পারে — তাই "
           "overwrite করলেও সব copy মুছবেই এমন নিশ্চয়তা নেই। তবু সাধারণ "
           "undelete tool দিয়ে ফাইল ফেরত পাওয়া অনেক কঠিন হয়ে যায়।")


def _ui_page():
    files = list_demo_files()
    parts = [_HEAD,
             "<div class='card'><h1>🗑️ File Shredder</h1>",
             "<p>Overwrite a file with random bytes, pass after pass, "
             "then delete it — so simple undelete tools find only "
             "noise. <b>Safety:</b> this tool ONLY shreds files "
             "inside its own demo folder "
             f"<code>{html.escape(str(demo_root()))}</code>. "
             "ফাইল random bytes দিয়ে overwrite করে তারপর মুছে ফেলা "
             "হয় — শুধু demo ফোল্ডারের ভিতরে।</p>",
             f"<div class='alert'>⚠️ {NOTE_EN}<br>{NOTE_BN}</div>"]
    if _state["msg"]:
        parts.append(f"<p>{_state['msg']}</p>")
    parts.append(
        "<form method='post' action='/make'>"
        "<button type='submit'>📄 Create a demo file to shred"
        "</button></form>")
    if files:
        parts.append("<h2>Files in the demo folder</h2><table>"
                     "<tr><th>File</th><th>Size</th><th>Shred</th></tr>")
        for p in files:
            parts.append(
                f"<tr><td><code>{html.escape(p.name)}</code></td>"
                f"<td>{p.stat().st_size} bytes</td>"
                "<td><form method='post' action='/shred'>"
                f"<input type='hidden' name='name' "
                f"value='{html.escape(p.name)}'>"
                "Passes <input name='passes' size='2' value='3'> "
                "Type SHRED to confirm "
                "<input name='confirm' size='7' placeholder='SHRED'> "
                "<button class='warn' type='submit'>Shred it</button>"
                "</form></td></tr>")
        parts.append("</table>")
    else:
        parts.append("<p class='dim'>The demo folder is empty — "
                     "create a demo file above. Demo ফোল্ডার খালি।</p>")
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
        from urllib.parse import urlparse
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        fields = parse_qs(raw)
        path = urlparse(self.path).path
        if path == "/make":
            p = make_demo_file()
            _state["msg"] = (f"<span class='ok'>Demo file created: "
                             f"<code>{html.escape(p.name)}</code>"
                             f"</span>")
        elif path == "/shred":
            name = Path(fields.get("name", [""])[0]).name
            confirm = fields.get("confirm", [""])[0].strip()
            try:
                passes = int(fields.get("passes", ["3"])[0])
            except ValueError:
                passes = 3
            if confirm != "SHRED":
                _state["msg"] = ("<span class='bad'>Not shredded — "
                                 "type SHRED in the confirm box first. "
                                 "নিশ্চিত করতে SHRED লিখতে হবে।</span>")
            else:
                try:
                    res = shred_file(demo_root() / name, passes=passes)
                    _state["msg"] = (
                        f"<span class='ok'>✅ Shredded "
                        f"<code>{html.escape(name)}</code> — "
                        f"{res['size']} bytes overwritten "
                        f"{res['passes']}×, then deleted.</span>")
                except (PermissionError, ValueError, OSError) as exc:
                    _state["msg"] = (f"<span class='bad'>❌ "
                                     f"{html.escape(str(exc))}</span>")
        self._send(_ui_page())


def start():
    with _lock:
        if _state["running"]:
            return
        demo_root()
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
    count = len(list_demo_files())
    return (
        "<div class='card'><h2>🗑️ File Shredder</h2>"
        "<p>Overwrite files with random bytes (multiple passes, fsync "
        "each pass) and delete them. Safety-locked to its own demo "
        "folder only — arbitrary paths are refused. Honest note "
        "included: on flash/SSD, wear levelling may keep spare-cell "
        "copies. Demo ফোল্ডারের বাইরে কোনো ফাইল ছোঁয়া হয় না।</p>"
        f"<form method='post' action='/module/fileshredder/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button>"
        "</form>"
        f"<p>Files waiting in the demo folder: <b>{count}</b></p>"
        f"<p>Open the full UI: <a class='btn primary' "
        f"href='http://127.0.0.1:{PORT}/' target='_blank'>"
        f"File Shredder UI :{PORT}</a></p></div>")


MODULE = {
    "id": "fileshredder",
    "name": "File Shredder",
    "icon": "🗑️",
    "description": "Multi-pass random overwrite + delete, locked to "
                   "its own demo folder; honest SSD/flash caveat.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
