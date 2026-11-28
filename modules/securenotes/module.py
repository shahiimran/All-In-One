"""Secure Notes — password দিয়ে encrypt করা নোট।

Notes live in data/securenotes.db, but every body is stored ONLY as
core.crypto encrypt_blob ciphertext (base64). The master password is
held in module memory after unlock() and never written anywhere;
a stored verifier blob lets unlock() tell a right password from a
wrong one without keeping the password itself. Pure stdlib.
Port 8936.
"""
import base64
import html
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from core.crypto import decrypt_blob, encrypt_blob
from core.db import connect

PORT = 8936
_VERIFIER_PLAIN = b"AIO-SECURENOTES-VERIFIER-v1"
_state = {"servers": [], "running": False, "pw": None, "msg": ""}
_lock = threading.Lock()


def _db():
    conn = connect("securenotes.db")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS notes ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT,"
        " body_b64 TEXT, created TEXT)")
    conn.commit()
    return conn


def _now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _get_verifier():
    conn = _db()
    row = conn.execute(
        "SELECT value FROM meta WHERE key='verifier'").fetchone()
    conn.close()
    return row["value"] if row else None


def is_unlocked():
    return _state["pw"] is not None


def unlock(password):
    """Set/verify the master password. First run creates the verifier.
    Returns True on success, False on a wrong password."""
    if not password:
        return False
    verifier = _get_verifier()
    if verifier is None:
        blob = base64.b64encode(encrypt_blob(password, _VERIFIER_PLAIN))
        conn = _db()
        with conn:
            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES"
                " ('verifier', ?)", (blob.decode(),))
        conn.close()
        _state["pw"] = password
        return True
    try:
        plain = decrypt_blob(password, base64.b64decode(verifier))
    except Exception:
        return False
    if plain != _VERIFIER_PLAIN:
        return False
    _state["pw"] = password
    return True


def lock():
    _state["pw"] = None


def _require_unlocked():
    if _state["pw"] is None:
        raise PermissionError("locked — unlock with the master password first")


def add_note(title, body):
    """Encrypt and store a note. Returns the new note id. Locked -> raises."""
    _require_unlocked()
    blob = base64.b64encode(
        encrypt_blob(_state["pw"], str(body).encode("utf-8"))).decode()
    conn = _db()
    with conn:
        cur = conn.execute(
            "INSERT INTO notes (title, body_b64, created) VALUES (?, ?, ?)",
            (str(title), blob, _now_str()))
        nid = cur.lastrowid
    conn.close()
    return nid


def list_notes():
    """Titles + metadata only — never bodies, works while locked too."""
    conn = _db()
    rows = conn.execute(
        "SELECT id, title, created FROM notes ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def read_note(note_id):
    """Decrypt one note body. Locked -> PermissionError."""
    _require_unlocked()
    conn = _db()
    row = conn.execute(
        "SELECT id, title, body_b64, created FROM notes WHERE id = ?",
        (note_id,)).fetchone()
    conn.close()
    if row is None:
        raise KeyError(f"no note with id {note_id}")
    body = decrypt_blob(
        _state["pw"], base64.b64decode(row["body_b64"])).decode("utf-8")
    return {"id": row["id"], "title": row["title"],
            "created": row["created"], "body": body}


def search_notes(query):
    """Decrypt in memory and return notes whose title/body match."""
    _require_unlocked()
    q = str(query).lower()
    out = []
    for meta in list_notes():
        note = read_note(meta["id"])
        if q in note["title"].lower() or q in note["body"].lower():
            out.append(note)
    return out


# ------------------------------------------------------------------- UI
_HEAD = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Secure Notes</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;
margin:0;padding:16px}
.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;
max-width:860px}
h1{font-size:22px} h2{font-size:18px;margin-top:0}
input,button,textarea{padding:9px;margin:4px 0;border-radius:6px;
border:1px solid #475569}
input,textarea{background:#0f172a;color:#e2e8f0}
button{background:#2563eb;color:#fff;border:0;cursor:pointer}
button.grey{background:#475569}
.ok{color:#4ade80}.bad{color:#f87171}.dim{color:#94a3b8}
pre{background:#0f172a;padding:10px;border-radius:8px;white-space:pre-wrap}
</style></head><body>"""


def _ui_page(view=None):
    parts = [_HEAD, "<div class='card'><h1>🔐 Secure Notes</h1>",
             "<p>Notes encrypted with your master password — the "
             "database only ever holds ciphertext. Password শুধু "
             "memory-তে থাকে, database-এ থাকে শুধু ciphertext।</p>"]
    if _state["msg"]:
        parts.append(f"<p class='ok'>{html.escape(_state['msg'])}</p>")
    if not is_unlocked():
        parts.append(
            "<form method='post' action='/unlock'>"
            "<input name='password' type='password' "
            "placeholder='Master password'> "
            "<button type='submit'>Unlock / খুলুন</button></form>"
            "<p class='dim'>First unlock sets the master password.</p>")
    else:
        parts.append(
            "<p class='ok'>🔓 Unlocked</p>"
            "<form method='post' action='/lock'>"
            "<button class='grey' type='submit'>Lock / বন্ধ করুন</button>"
            "</form>"
            "<h2>➕ New note</h2>"
            "<form method='post' action='/add'>"
            "<input name='title' placeholder='Title' size='32'><br>"
            "<textarea name='body' rows='4' cols='48' "
            "placeholder='Secret note body…'></textarea><br>"
            "<button type='submit'>Save encrypted</button></form>"
            "<h2>🔍 Search</h2>"
            "<form method='post' action='/search'>"
            "<input name='query' placeholder='word to find'> "
            "<button type='submit'>Search</button></form>")
    if view:
        parts.append(
            f"<h2>{html.escape(view['title'])}</h2>"
            f"<pre>{html.escape(view['body'])}</pre>")
    notes = list_notes()
    if notes:
        parts.append("<h2>📝 Notes (titles only)</h2><ul>")
        for n in notes:
            link = (f" <a href='/read?id={n['id']}'>read</a>"
                    if is_unlocked() else "")
            parts.append(f"<li>{html.escape(n['title'])} "
                         f"<span class='dim'>{html.escape(n['created'])}"
                         f"</span>{link}</li>")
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

    def _redirect(self):
        self.send_response(303)
        self.send_header("Location", "/")
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/read" and is_unlocked():
            try:
                nid = int(parse_qs(parsed.query).get("id", ["0"])[0])
                self._send(_ui_page(view=read_note(nid)))
                return
            except Exception as exc:
                _state["msg"] = f"Could not read note: {exc}"
        self._send(_ui_page())

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        fields = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        path = urlparse(self.path).path
        view = None
        if path == "/unlock":
            ok = unlock(fields.get("password", [""])[0])
            _state["msg"] = ("Unlocked 🔓" if ok
                             else "Wrong password — still locked.")
            if ok:
                self._send(_ui_page())
                return
        elif path == "/lock":
            lock()
            _state["msg"] = "Locked 🔐"
        elif path == "/add":
            try:
                add_note(fields.get("title", ["untitled"])[0],
                         fields.get("body", [""])[0])
                _state["msg"] = "Note saved (encrypted)."
            except PermissionError as exc:
                _state["msg"] = str(exc)
        elif path == "/search":
            try:
                hits = search_notes(fields.get("query", [""])[0])
                _state["msg"] = f"{len(hits)} note(s) matched."
                if hits:
                    view = hits[0]
            except PermissionError as exc:
                _state["msg"] = str(exc)
        self._send(_ui_page(view=view))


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
    total = len(list_notes())
    state = "unlocked 🔓" if is_unlocked() else "locked 🔐"
    return (
        "<div class='card'><h2>🔐 Secure Notes</h2>"
        "<p>Password-encrypted notes: bodies are stored only as "
        "ciphertext; the master password lives only in memory while "
        "unlocked.</p>"
        f"<form method='post' action='/module/securenotes/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button></form>"
        f"<p>Notes: <b>{total}</b> · State: <b>{state}</b></p>"
        f"<p>Open the full UI: <a class='btn primary' "
        f"href='http://127.0.0.1:{PORT}/' target='_blank'>"
        f"Secure Notes UI :{PORT}</a></p></div>")


MODULE = {
    "id": "securenotes",
    "name": "Secure Notes",
    "icon": "🔐",
    "description": "Password-encrypted notes (ciphertext-only storage, "
                   "master password kept only in memory).",
    "start": start, "stop": stop, "is_running": is_running, "page": page,
}
