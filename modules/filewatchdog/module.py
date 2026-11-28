"""File Watchdog — ফাইলের পরিবর্তন পাহারা দেওয়া।

Watch folders/files, take a SHA-256 baseline, then scan again to
see what was Added / Changed / Deleted. Pure stdlib only.
Own web UI on port 8909.
"""
import hashlib
import html
import os
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from core.db import connect, DATA_DIR

PORT = 8909
ROOT = Path(__file__).resolve().parent.parent.parent
MAX_FILES = 2000

_state = {"servers": [], "running": False, "last_diff": None, "msg": ""}
_lock = threading.Lock()


def _db():
    conn = connect("filewatchdog.db")
    conn.execute("CREATE TABLE IF NOT EXISTS watched (path TEXT PRIMARY KEY, added_ts TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY, sha256 TEXT, size INTEGER, mtime REAL, baseline_ts TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, added INTEGER, changed INTEGER, deleted INTEGER, unchanged INTEGER)")
    conn.commit()
    return conn


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _resolve(p):
    p = p.strip()
    if not p:
        return None
    path = Path(p)
    if not path.is_absolute():
        path = (ROOT / path).resolve()
    else:
        path = path.resolve()
    return path


def _collect_files():
    """Return sorted list of file paths (str) from all watched paths."""
    conn = _db()
    rows = conn.execute("SELECT path FROM watched ORDER BY path").fetchall()
    conn.close()
    files = []
    seen = set()
    data_resolved = str(DATA_DIR.resolve())
    for r in rows:
        wp = Path(r["path"])
        candidates = []
        if wp.is_file():
            candidates = [wp]
        elif wp.is_dir():
            for dirpath, dirnames, filenames in os.walk(wp):
                # skip __pycache__ and project's data/
                dirnames[:] = [d for d in dirnames if d != "__pycache__"]
                # skip data dir
                # if dirpath is inside data, skip
                try:
                    if os.path.commonpath([os.path.abspath(dirpath), data_resolved]) == data_resolved:
                        dirnames[:] = []
                        continue
                except Exception:
                    pass
                for fn in filenames:
                    candidates.append(Path(dirpath) / fn)
        for c in candidates:
            s = str(c)
            if s in seen:
                continue
            # also skip any file under data/
            try:
                if os.path.commonpath([os.path.abspath(s), data_resolved]) == data_resolved:
                    continue
            except Exception:
                pass
            if "__pycache__" in Path(s).parts:
                continue
            seen.add(s)
            files.append(s)
            if len(files) >= MAX_FILES:
                return sorted(files)
    return sorted(files)


def _hash_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def add_watched(path_str):
    path = _resolve(path_str)
    if path is None or not path.exists():
        return False, "Path does not exist."
    conn = _db()
    try:
        with conn:
            conn.execute("INSERT OR IGNORE INTO watched (path, added_ts) VALUES (?,?)", (str(path), _now()))
    finally:
        conn.close()
    return True, f"Added watched path: {path}"


def remove_watched(path_str):
    conn = _db()
    with conn:
        conn.execute("DELETE FROM watched WHERE path=?", (path_str,))
    conn.close()
    return True


def take_baseline():
    files = _collect_files()
    ts = _now()
    conn = _db()
    with conn:
        conn.execute("DELETE FROM files")
        for fp in files:
            try:
                st = os.stat(fp)
                digest = _hash_file(fp)
                conn.execute("INSERT OR REPLACE INTO files (path, sha256, size, mtime, baseline_ts) VALUES (?,?,?,?,?)",
                             (fp, digest, st.st_size, st.st_mtime, ts))
            except Exception:
                continue
    conn.close()
    return len(files)


def scan_now():
    current_files = _collect_files()
    current = {}
    for fp in current_files:
        try:
            st = os.stat(fp)
            current[fp] = (_hash_file(fp), st.st_size, st.st_mtime)
        except Exception:
            continue
    conn = _db()
    baseline = {r["path"]: r["sha256"] for r in conn.execute("SELECT path, sha256 FROM files").fetchall()}
    conn.close()
    added = sorted(set(current.keys()) - set(baseline.keys()))
    deleted = sorted(set(baseline.keys()) - set(current.keys()))
    changed = []
    unchanged = 0
    for p in set(current.keys()) & set(baseline.keys()):
        if current[p][0] != baseline[p]:
            changed.append(p)
        else:
            unchanged += 1
    changed = sorted(changed)
    ts = _now()
    conn = _db()
    with conn:
        conn.execute("INSERT INTO scans (ts, added, changed, deleted, unchanged) VALUES (?,?,?,?,?)",
                     (ts, len(added), len(changed), len(deleted), unchanged))
    conn.close()
    diff = {"ts": ts, "added": added, "changed": changed, "deleted": deleted, "unchanged": unchanged,
            "added_n": len(added), "changed_n": len(changed), "deleted_n": len(deleted)}
    with _lock:
        _state["last_diff"] = diff
    return diff


# ---------------------------------------------------------------- web UI
CSS = "body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;margin:0}main{max-width:760px;margin:0 auto;padding:16px}.card{background:#1e293b;border-radius:12px;padding:16px;margin-bottom:12px}input{padding:8px;width:70%}button{background:#2563eb;color:#fff;border:0;padding:8px 14px;border-radius:8px;cursor:pointer}button.danger{background:#b91c1c}table{width:100%;border-collapse:collapse}td,th{padding:6px 8px;border-bottom:1px solid #334155;text-align:left;word-break:break-all}a{color:#7dd3fc}"

def _ui_page():
    conn = _db()
    watched = conn.execute("SELECT path FROM watched ORDER BY path").fetchall()
    bcount = conn.execute("SELECT COUNT(*) c FROM files").fetchone()["c"]
    scans = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 10").fetchall()
    conn.close()
    msg = html.escape(_state.get("msg") or "")
    wrows = ""
    for r in watched:
        p = html.escape(r["path"])
        wrows += f"<tr><td>{p}</td><td><form method='post' action='/remove'><input type='hidden' name='path' value=\"{p}\"><button class='danger' type='submit'>Remove</button></form></td></tr>"
    srows = "".join(f"<tr><td>{html.escape(r['ts'])}</td><td>{r['added']}</td><td>{r['changed']}</td><td>{r['deleted']}</td><td>{r['unchanged']}</td></tr>" for r in scans)
    diff_html = ""
    diff = _state.get("last_diff")
    if diff:
        def lst(title, items):
            lis = "".join(f"<li>{html.escape(x)}</li>" for x in items) or "<li>—</li>"
            return f"<h3>{html.escape(title)} ({len(items)})</h3><ul>{lis}</ul>"
        diff_html = f"<div class='card'><h2>Latest scan — {html.escape(diff['ts'])}</h2><p>Added {diff['added_n']} / Changed {diff['changed_n']} / Deleted {diff['deleted_n']} / Unchanged {diff['unchanged']}</p>{lst('Added', diff['added'])}{lst('Changed', diff['changed'])}{lst('Deleted', diff['deleted'])}</div>"
    body = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><title>File Watchdog</title><style>{CSS}</style></head><body><main>
<div class='card'><h2>🐶 File Watchdog</h2><p>Baseline files: {bcount} · Watched: {len(watched)}</p><p>{msg}</p>
<form method='post' action='/add'><input name='path' placeholder='/absolute/or/relative/path'><button type='submit'>Add watched path</button></form>
<form method='post' action='/baseline'><button type='submit'>Take baseline</button></form>
<form method='post' action='/scan'><button type='submit'>Scan now</button></form></div>
<div class='card'><h2>Watched paths</h2><table>{wrows or '<tr><td>None yet</td></tr>'}</table></div>
{diff_html}
<div class='card'><h2>Scan history</h2><table><tr><th>Time</th><th>Added</th><th>Changed</th><th>Deleted</th><th>Unchanged</th></tr>{srows}</table></div>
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
        if path == "/add":
            ok, msg = add_watched(fields.get("path", [""])[0])
            _state["msg"] = msg
        elif path == "/remove":
            remove_watched(fields.get("path", [""])[0]); _state["msg"] = "Removed."
        elif path == "/baseline":
            n = take_baseline(); _state["msg"] = f"Baseline taken: {n} files."
        elif path == "/scan":
            d = scan_now(); _state["msg"] = f"Scan done: Added {d['added_n']} Changed {d['changed_n']} Deleted {d['deleted_n']} Unchanged {d['unchanged']}"
        self._redirect()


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
    conn = _db()
    wcount = conn.execute("SELECT COUNT(*) c FROM watched").fetchone()["c"]
    bcount = conn.execute("SELECT COUNT(*) c FROM files").fetchone()["c"]
    last = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    conn.close()
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop" if running else "▶ Start"
    last_html = "No scan yet."
    if last:
        last_html = f"{html.escape(last['ts'])} — Added {last['added']} / Changed {last['changed']} / Deleted {last['deleted']} / Unchanged {last['unchanged']}"
    return (
        f"<div class='card'><h2>🐶 File Watchdog</h2>"
        f"<p>Watches files/folders, SHA-256 baseline, detects added/changed/deleted files.</p>"
        f"<form method='post' action='/module/filewatchdog/{action}'><button class='btn primary' type='submit'>{label}</button></form>"
        f"<p>Watched paths: <b>{wcount}</b> · Baseline files: <b>{bcount}</b></p>"
        f"<p>Last scan: {last_html}</p>"
        f"<p>Open the full UI: <a class='btn primary' href='http://127.0.0.1:{PORT}/' target='_blank'>File Watchdog UI :{PORT}</a></p></div>"
    )


MODULE = {
    "id": "filewatchdog",
    "name": "File Watchdog",
    "icon": "🐶",
    "description": "Watch files/folders with SHA-256 baseline and detect added, changed or deleted files.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
