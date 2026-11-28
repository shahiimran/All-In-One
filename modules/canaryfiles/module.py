"""Canary Files — ফাঁদ ফাইল পেতে রাখা; কেউ ছুঁলেই ধরা পড়বে।

Plant tempting fake files (passwords, bank notes, ...) that nobody
should ever open. Any read / change / delete is logged as a trip
event. Pure stdlib only. Own web UI on port 8913.
"""
import hashlib
import html
import io
import os
import threading
import zipfile
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from core.db import connect

PORT = 8913

_state = {"servers": [], "running": False, "msg": ""}
_lock = threading.Lock()
_stop_event = threading.Event()
_thread = None


def _db():
    conn = connect("canaryfiles.db")
    conn.execute("CREATE TABLE IF NOT EXISTS canaries (path TEXT PRIMARY KEY, sha256 TEXT, size INTEGER, atime REAL, mtime REAL, planted_ts TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, path TEXT, kind TEXT, detail TEXT)")
    conn.commit()
    return conn


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ------------------------------------------------------------- templates
# All content is clearly fictional / DEMO data — never real credentials.
TEMPLATES = {
    "passwords.txt": ("passwords.txt",
                      "DEMO FILE - fictional data only, not real accounts\n"
                      "site: wifi-demo.example.com\nuser: demo\npass: demo-pass-123\n"
                      "site: mail.example.com\nuser: demo-user\npass: demo-pass-456\n"),
    "bank-info.txt": ("bank-info.txt",
                      "DEMO FILE - fictional data only\n"
                      "Bank: Example Bank (example.com)\nAccount name: Demo User\n"
                      "Account no: 0000-DEMO-0000\nNote: this is a canary test file.\n"),
    "secret-notes.txt": ("secret-notes.txt",
                         "DEMO FILE - fictional secret notes\n"
                         "Project codename: example-project\n"
                         "Reminder: these notes are fictional and planted as a tripwire.\n"),
    "bank-info.docx": ("bank-info.docx", None),  # built as a real .docx below
}

_DOCX_TEXT = ("DEMO FILE - fictional data only. "
              "Example Bank account notes for Demo User, account 0000-DEMO-0000. "
              "This document is a canary tripwire file.")


def _docx_bytes():
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        '</Types>')
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
        '</Relationships>')
    document = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        '<w:body><w:p><w:r><w:t>' + html.escape(_DOCX_TEXT) + '</w:t></w:r></w:p></w:body></w:document>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", content_types)
        z.writestr("_rels/.rels", rels)
        z.writestr("word/document.xml", document)
    return buf.getvalue()


def _hash_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def plant_canary(folder, template_name):
    """Create a canary file from a template and record its baseline."""
    if template_name not in TEMPLATES:
        return False, f"Unknown template: {template_name}"
    filename, content = TEMPLATES[template_name]
    folder_path = Path(str(folder).strip())
    if not str(folder).strip():
        return False, "Folder path is empty."
    try:
        folder_path.mkdir(parents=True, exist_ok=True)
    except Exception as exc:
        return False, f"Could not create folder: {exc}"
    target = folder_path / filename
    try:
        if template_name.endswith(".docx"):
            target.write_bytes(_docx_bytes())
        else:
            target.write_text(content, encoding="utf-8")
        digest = _hash_file(target)
        # Stat AFTER hashing: reading the file to hash it can itself move
        # atime, and that self-read must not look like a trip later.
        st = os.stat(target)
    except Exception as exc:
        return False, f"Could not plant canary: {exc}"
    conn = _db()
    try:
        with conn:
            conn.execute(
                "INSERT OR REPLACE INTO canaries (path, sha256, size, atime, mtime, planted_ts) VALUES (?,?,?,?,?,?)",
                (str(target), digest, st.st_size, st.st_atime, st.st_mtime, _now()))
    finally:
        conn.close()
    return True, f"Planted canary: {target}"


def _log_event(conn, path, kind, detail):
    conn.execute("INSERT INTO events (ts, path, kind, detail) VALUES (?,?,?,?)",
                 (_now(), path, kind, detail))


def check_now():
    """Compare every canary with its baseline; log one event per touch.

    Returns the number of new trip events logged.
    """
    conn = _db()
    rows = conn.execute("SELECT * FROM canaries ORDER BY path").fetchall()
    new_events = 0
    try:
        with conn:
            for r in rows:
                path = r["path"]
                if not os.path.exists(path):
                    _log_event(conn, path, "DELETED", "Canary file is missing.")
                    conn.execute("DELETE FROM canaries WHERE path=?", (path,))
                    new_events += 1
                    continue
                try:
                    st = os.stat(path)
                    digest = _hash_file(path)
                    # Re-stat after hashing: our own hash read can move
                    # atime, so the stored baseline must use the post-hash
                    # stat, otherwise every check would trip itself.
                    st_after = os.stat(path)
                except Exception as exc:
                    _log_event(conn, path, "CHANGED", f"Could not read canary: {exc}")
                    new_events += 1
                    continue
                if digest != r["sha256"] or st.st_size != r["size"] or st.st_mtime != r["mtime"]:
                    _log_event(conn, path, "CHANGED",
                               f"Content changed (size {r['size']} -> {st.st_size}).")
                    conn.execute(
                        "UPDATE canaries SET sha256=?, size=?, atime=?, mtime=? WHERE path=?",
                        (digest, st_after.st_size, st_after.st_atime, st_after.st_mtime, path))
                    new_events += 1
                elif st.st_atime != r["atime"]:
                    _log_event(conn, path, "READ",
                               "Access time changed — file was likely opened/read.")
                    conn.execute(
                        "UPDATE canaries SET sha256=?, size=?, atime=?, mtime=? WHERE path=?",
                        (digest, st_after.st_size, st_after.st_atime, st_after.st_mtime, path))
                    new_events += 1
                else:
                    # No trip: silently refresh atime so our own hash
                    # read above never accumulates into a false READ.
                    conn.execute(
                        "UPDATE canaries SET atime=? WHERE path=?",
                        (st_after.st_atime, path))
    finally:
        conn.close()
    return new_events


def _loop():
    while not _stop_event.wait(10):
        try:
            check_now()
        except Exception:
            pass  # a failed check must never kill the background thread


# ---------------------------------------------------------------- web UI
CSS = "body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;margin:0}main{max-width:760px;margin:0 auto;padding:16px}.card{background:#1e293b;border-radius:12px;padding:16px;margin-bottom:12px}input,select{padding:8px}button{background:#2563eb;color:#fff;border:0;padding:8px 14px;border-radius:8px;cursor:pointer}table{width:100%;border-collapse:collapse}td,th{padding:6px 8px;border-bottom:1px solid #334155;text-align:left;word-break:break-all}a{color:#7dd3fc}"

def _ui_page():
    conn = _db()
    canaries = conn.execute("SELECT * FROM canaries ORDER BY path").fetchall()
    events = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 50").fetchall()
    conn.close()
    msg = html.escape(_state.get("msg") or "")
    options = "".join(f"<option value='{html.escape(k)}'>{html.escape(k)}</option>" for k in TEMPLATES)
    crows = ""
    for r in canaries:
        exists = os.path.exists(r["path"])
        status = "🟢 in place" if exists else "🔴 missing"
        crows += f"<tr><td>{html.escape(r['path'])}</td><td>{r['size']}</td><td>{html.escape(r['planted_ts'] or '')}</td><td>{status}</td></tr>"
    erows = "".join(
        f"<tr><td>{html.escape(r['ts'])}</td><td>{html.escape(r['path'])}</td><td>{html.escape(r['kind'])}</td><td>{html.escape(r['detail'] or '')}</td></tr>"
        for r in events)
    body = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><title>Canary Files</title><style>{CSS}</style></head><body><main>
<div class='card'><h2>🐤 Canary Files</h2>
<p>Plant a tempting fake file that nobody should ever touch. If someone (or some app) opens, edits or deletes it, a trip event is logged here. This is the same idea as a <b>canary token / tripwire</b>: the file itself is the alarm.</p>
<p>Note: READ detection uses the file access time (atime), which depends on your filesystem mount options — some systems update atime lazily (relatime) or not at all (noatime), so a read may not always register. CHANGED and DELETED detection (hash + size + mtime) is reliable.</p>
<p>{msg}</p>
<form method='post' action='/plant'><input name='folder' placeholder='/path/to/folder' style='width:55%'> <select name='template'>{options}</select> <button type='submit'>Plant canary</button></form>
<form method='post' action='/check'><button type='submit'>Check now</button></form></div>
<div class='card'><h2>Planted canaries ({len(canaries)})</h2><table><tr><th>Path</th><th>Size</th><th>Planted</th><th>Status</th></tr>{crows or '<tr><td>None yet</td></tr>'}</table></div>
<div class='card'><h2>Trip events (latest 50)</h2><table><tr><th>Time</th><th>Path</th><th>Kind</th><th>Detail</th></tr>{erows or '<tr><td>No trips yet</td></tr>'}</table></div>
</main></body></html>"""
    return body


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
        self.send_response(303); self.send_header("Location", "/"); self.end_headers()
    def do_GET(self):
        self._send(_ui_page())
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        fields = parse_qs(raw)
        path = urlparse(self.path).path
        if path == "/plant":
            ok, msg = plant_canary(fields.get("folder", [""])[0], fields.get("template", [""])[0])
            _state["msg"] = msg
        elif path == "/check":
            n = check_now(); _state["msg"] = f"Check done: {n} new trip event(s)."
        self._redirect()


def start():
    global _thread
    with _lock:
        if _state["running"]:
            return
        _db().close()
        _stop_event.clear()
        srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        _state["servers"] = [srv]
        _thread = threading.Thread(target=_loop, daemon=True)
        _thread.start()
        _state["running"] = True


def stop():
    global _thread
    with _lock:
        _stop_event.set()
        for srv in _state["servers"]:
            try:
                srv.shutdown(); srv.server_close()
            except Exception:
                pass
        _state["servers"] = []
        _state["running"] = False
        thread = _thread
        _thread = None
    if thread is not None:
        thread.join(timeout=5)


def is_running():
    return _state["running"]


def page():
    conn = _db()
    ccount = conn.execute("SELECT COUNT(*) c FROM canaries").fetchone()["c"]
    ecount = conn.execute("SELECT COUNT(*) c FROM events").fetchone()["c"]
    last = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 1").fetchone()
    conn.close()
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop" if running else "▶ Start"
    last_html = "No trip events yet."
    if last:
        last_html = f"{html.escape(last['ts'])} — {html.escape(last['kind'])}: {html.escape(last['path'])}"
    return (
        f"<div class='card'><h2>🐤 Canary Files</h2>"
        f"<p>Plant tempting fake files that log any touch — a tripwire for snoops and malware.</p>"
        f"<form method='post' action='/module/canaryfiles/{action}'><button class='btn primary' type='submit'>{label}</button></form>"
        f"<p>Canaries planted: <b>{ccount}</b> · Total trip events: <b>{ecount}</b></p>"
        f"<p>Last event: {last_html}</p>"
        f"<p>Open the full UI: <a class='btn primary' href='http://127.0.0.1:{PORT}/' target='_blank'>Canary Files UI :{PORT}</a></p></div>"
    )


MODULE = {
    "id": "canaryfiles",
    "name": "Canary Files",
    "icon": "🐤",
    "description": "Plant tempting fake files that log any read, change or delete as a trip event.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
