"""TOTP Authenticator — দুই-ধাপের যাচাইকরণ (2FA) কোড।

A small RFC 6238 TOTP authenticator, the same math as Google
Authenticator: HMAC-SHA1 over a 30-second counter, dynamic
truncation, 6 digits. Secrets are stored ONLY encrypted — the vault
password (kept in memory after unlock, never on disk) encrypts each
base32 secret with core.crypto.encrypt_blob into SQLite
(data/totpauth.db). While the vault is locked, no codes can be
generated. Pure stdlib. Port 8942.
"""
import base64
import hashlib
import hmac
import html
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from core.crypto import decrypt_blob, encrypt_blob
from core.db import connect

PORT = 8942

_state = {"servers": [], "running": False, "password": None,
          "msg": ""}
_lock = threading.Lock()


# ---------------------------------------------------------------- TOTP
def decode_secret(base32_text):
    """Base32 secret -> raw bytes. Accepts spaces and any case."""
    s = "".join(str(base32_text).split()).upper()
    if not s:
        raise ValueError("Empty secret — খালি secret")
    s += "=" * ((8 - len(s) % 8) % 8)
    try:
        return base64.b32decode(s)
    except Exception as exc:
        raise ValueError(f"Not valid base32: {exc}")


def totp(secret_bytes, for_time=None, digits=6, period=30):
    """RFC 6238 TOTP code (zero-padded string) for `for_time`
    (epoch seconds; default: now)."""
    if for_time is None:
        for_time = time.time()
    counter = int(for_time) // int(period)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(bytes(secret_bytes), msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset:offset + 4])[0]
                & 0x7FFFFFFF)
    return str(code_int % (10 ** digits)).zfill(digits)


def remaining_seconds(for_time=None, period=30):
    """Seconds left before the current code changes."""
    if for_time is None:
        for_time = time.time()
    return int(period - (for_time % period))


# --------------------------------------------------------------- vault
def _db():
    conn = connect("totpauth.db")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS secrets ("
        " label TEXT PRIMARY KEY, blob BLOB, created TEXT)")
    conn.commit()
    return conn


def unlock(password):
    """Keep the vault password in memory (never stored on disk)."""
    if not password:
        raise ValueError("Password must not be empty")
    _state["password"] = password


def lock():
    _state["password"] = None


def is_unlocked():
    return _state["password"] is not None


def save_secret(label, base32_secret):
    """Encrypt and store a base32 secret under `label`.
    Requires an unlocked vault."""
    if not is_unlocked():
        raise PermissionError("Vault is locked — unlock it first. "
                              "Vault lock করা আছে, আগে unlock করো।")
    raw = decode_secret(base32_secret)  # validate before storing
    blob = encrypt_blob(_state["password"], raw)
    from datetime import datetime
    conn = _db()
    with conn:
        conn.execute(
            "INSERT OR REPLACE INTO secrets (label, blob, created)"
            " VALUES (?, ?, ?)",
            (label, blob, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    conn.close()


def list_labels():
    conn = _db()
    rows = [r["label"] for r in
            conn.execute("SELECT label FROM secrets ORDER BY label")]
    conn.close()
    return rows


def delete_secret(label):
    conn = _db()
    with conn:
        conn.execute("DELETE FROM secrets WHERE label = ?", (label,))
    conn.close()


def get_code(label, for_time=None, digits=6):
    """Current TOTP code for a stored label. Locked vault -> error."""
    if not is_unlocked():
        raise PermissionError("Vault is locked — codes are unavailable. "
                              "Vault lock — code পাওয়া যাবে না।")
    conn = _db()
    row = conn.execute("SELECT blob FROM secrets WHERE label = ?",
                       (label,)).fetchone()
    conn.close()
    if row is None:
        raise ValueError(f"No secret stored under label {label!r}")
    raw = decrypt_blob(_state["password"], bytes(row["blob"]))
    return totp(raw, for_time=for_time, digits=digits)


# ------------------------------------------------------------------- UI
_HEAD = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TOTP Authenticator</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;
margin:0;padding:16px}
.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;
max-width:860px}
h1{font-size:22px} h2{font-size:18px;margin-top:0}
input,button{padding:9px;margin:4px 0;border-radius:6px;border:1px solid #475569}
input{background:#0f172a;color:#e2e8f0}
button{background:#2563eb;color:#fff;border:0;cursor:pointer}
button.grey{background:#475569}
.ok{color:#4ade80}.bad{color:#f87171}.dim{color:#94a3b8}
code{background:#0f172a;padding:2px 8px;border-radius:4px;font-size:20px;
letter-spacing:3px}
</style></head><body>"""


def _ui_page():
    parts = [_HEAD,
             "<div class='card'><h1>🔑 TOTP Authenticator</h1>",
             "<p>The same 30-second 2FA codes as Google Authenticator "
             "(RFC 6238). Secrets are stored <b>only encrypted</b> "
             "under your vault password, which lives in memory only. "
             "Secret শুধু encrypted অবস্থায় থাকে; password শুধু "
             "মেমরিতে থাকে।</p>"]
    if _state["msg"]:
        parts.append(f"<p>{_state['msg']}</p>")
    if not is_unlocked():
        parts.append(
            "<h2>🔒 Vault locked</h2>"
            "<form method='post' action='/unlock'>"
            "<input name='password' type='password' "
            "placeholder='Vault password'> "
            "<button type='submit'>Unlock</button></form></div>")
        return "".join(parts)
    parts.append(
        "<p class='ok'>🔓 Vault unlocked</p>"
        "<form method='post' action='/lock'>"
        "<button class='grey' type='submit'>Lock vault</button></form>"
        "<h2>➕ Add a secret</h2>"
        "<form method='post' action='/add'>"
        "<input name='label' placeholder='Label (e.g. example.com)'> "
        "<input name='secret' placeholder='Base32 secret'> "
        "<button type='submit'>Save encrypted</button></form>"
        "<h2>Your codes — তোমার কোড</h2>")
    labels = list_labels()
    if not labels:
        parts.append("<p class='dim'>No secrets yet. কোনো secret "
                     "যোগ করা হয়নি।</p>")
    remain = remaining_seconds()
    for label in labels:
        try:
            code = get_code(label)
            parts.append(
                f"<p><b>{html.escape(label)}</b> — <code>{code}</code>"
                f" <span class='dim'>(changes in {remain}s)</span> "
                "<form method='post' action='/delete' "
                "style='display:inline'>"
                f"<input type='hidden' name='label' "
                f"value='{html.escape(label)}'>"
                "<button class='grey' type='submit'>Delete</button>"
                "</form></p>")
        except Exception as exc:
            parts.append(f"<p class='bad'>{html.escape(label)}: "
                         f"{html.escape(str(exc))}</p>")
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
        if path == "/unlock":
            try:
                unlock(fields.get("password", [""])[0])
                _state["msg"] = ("<span class='ok'>Vault unlocked."
                                 "</span>")
            except ValueError as exc:
                _state["msg"] = (f"<span class='bad'>"
                                 f"{html.escape(str(exc))}</span>")
        elif path == "/lock":
            lock()
            _state["msg"] = "Vault locked. 🔒"
        elif path == "/add":
            try:
                save_secret(fields.get("label", [""])[0].strip(),
                            fields.get("secret", [""])[0])
                _state["msg"] = ("<span class='ok'>Secret saved "
                                 "(encrypted).</span>")
            except (PermissionError, ValueError) as exc:
                _state["msg"] = (f"<span class='bad'>❌ "
                                 f"{html.escape(str(exc))}</span>")
        elif path == "/delete":
            delete_secret(fields.get("label", [""])[0])
            _state["msg"] = "Secret deleted."
        self._send(_ui_page())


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
    try:
        count = len(list_labels())
    except Exception:
        count = 0
    vault = "unlocked 🔓" if is_unlocked() else "locked 🔒"
    return (
        "<div class='card'><h2>🔑 TOTP Authenticator</h2>"
        "<p>RFC 6238 two-factor codes (like Google Authenticator). "
        "Secrets are stored only encrypted under a vault password "
        "kept in memory; locked vault = no codes. Secret শুধু "
        "encrypted অবস্থায় সংরক্ষিত।</p>"
        f"<form method='post' action='/module/totpauth/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button>"
        "</form>"
        f"<p>Vault: <b>{vault}</b> · Stored secrets: <b>{count}</b></p>"
        f"<p>Open the full UI: <a class='btn primary' "
        f"href='http://127.0.0.1:{PORT}/' target='_blank'>"
        f"TOTP Authenticator UI :{PORT}</a></p></div>")


MODULE = {
    "id": "totpauth",
    "name": "TOTP Authenticator",
    "icon": "🔑",
    "description": "RFC 6238 2FA codes; secrets stored only "
                   "encrypted under an in-memory vault password.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
