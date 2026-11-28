"""Backup Manager. Pure stdlib. Port 8929."""
import html, threading, hashlib, json, zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
from pathlib import Path
from datetime import datetime
from core.db import connect, data_path
PORT=8929
_state={"servers":[],"running":False,"msg":""}
_lock=threading.Lock()
def _db():
    c=connect("backupmgr.db"); c.execute("CREATE TABLE IF NOT EXISTS backups (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, zip_path TEXT, manifest TEXT)"); c.commit(); return c
def _backups_dir():
    d=data_path("backups"); d.mkdir(parents=True,exist_ok=True); return d
def _demo_dir():
    d=data_path("backup_demo"); d.mkdir(parents=True,exist_ok=True)
    if not any(d.iterdir()):
        (d/"hello.txt").write_text("Hello from All In One backup demo\n",encoding="utf-8")
        (d/"notes.txt").write_text("Sample notes for backup testing.\n",encoding="utf-8")
    return d
def _hash(data): return hashlib.sha256(data).hexdigest()
def create_backup(folder):
    src=Path(folder)
    if not src.exists() or not src.is_dir():
        # fall back to demo folder per spec when given folder empty/invalid handled by caller; here raise
        raise ValueError("folder does not exist or is not a directory")
    if not any(src.rglob("*")):
        src=_demo_dir()
    ts=datetime.now().strftime("%Y%m%d-%H%M%S")
    out=_backups_dir()/f"backup-{ts}.zip"
    manifest={}
    files=[]
    for p in sorted(src.rglob("*")):
        if p.is_file():
            rel=str(p.relative_to(src)); manifest[rel]=_hash(p.read_bytes()); files.append((p,rel))
    with zipfile.ZipFile(out,"w",zipfile.ZIP_DEFLATED) as z:
        for p,rel in files: z.write(p,rel)
        z.writestr("MANIFEST.json",json.dumps(manifest,indent=2))
    try:
        c=_db()
        with c: c.execute("INSERT INTO backups (ts,zip_path,manifest) VALUES (?,?,?)",(ts,str(out),json.dumps(manifest)))
        c.close()
    except Exception: pass
    return str(out)
def verify_manifest(manifest, reader):
    """reader(rel)->bytes or None. Returns {ok,bad}"""
    bad=[]
    for rel,expected in manifest.items():
        data=reader(rel)
        if data is None or _hash(data)!=expected: bad.append(rel)
    return {"ok":len(bad)==0,"bad":bad}
def verify_backup(zip_path):
    zp=Path(zip_path)
    with zipfile.ZipFile(zp,"r") as z:
        names=set(z.namelist())
        if "MANIFEST.json" not in names: return {"ok":False,"bad":["MANIFEST.json missing"]}
        manifest=json.loads(z.read("MANIFEST.json").decode("utf-8"))
        def reader(rel):
            return z.read(rel) if rel in names else None
        return verify_manifest(manifest, reader)
def list_backups():
    d=_backups_dir(); return sorted([str(p) for p in d.glob("*.zip")],reverse=True)
_HEAD="""<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Backup Manager</title><style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:16px}.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;max-width:860px}input,button{padding:9px;margin:4px 0;border-radius:6px;border:1px solid #475569}input{background:#0f172a;color:#e2e8f0}button{background:#2563eb;color:#fff;border:0;cursor:pointer}</style></head><body>"""
def _ui():
    demo=str(_demo_dir()); lst="<br>".join(html.escape(x) for x in list_backups()) or "No backups yet"
    msg=f"<p>{html.escape(_state['msg'])}</p>" if _state["msg"] else ""
    return _HEAD+f"<div class='card'><h1>💾 Backup Manager</h1><p>Zip a folder with a SHA-256 manifest and verify it later. ফোল্ডারের ব্যাকআপ নাও ও যাচাই করো।</p>{msg}<form method='post' action='/backup'><input name='folder' value='{html.escape(demo)}' style='width:90%'><br><button type='submit'>Create backup</button></form><h3>Backups</h3><p>{lst}</p><form method='post' action='/verify'><input name='zip_path' placeholder='Zip path to verify' style='width:90%'><br><button type='submit'>Verify backup</button></form></div></body></html>"
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def _send(self,b):
        d=b.encode(); self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Content-Length",str(len(d))); self.end_headers(); self.wfile.write(d)
    def do_GET(self): self._send(_ui())
    def do_POST(self):
        from urllib.parse import urlparse
        length=int(self.headers.get("Content-Length",0) or 0)
        fields=parse_qs(self.rfile.read(length).decode("utf-8","replace"))
        path=urlparse(self.path).path
        try:
            if path=="/backup":
                folder=fields.get("folder",[""])[0]
                if not folder or not Path(folder).exists(): folder=str(_demo_dir())
                out=create_backup(folder); _state["msg"]=f"✅ Backup created: {out}"
            elif path=="/verify":
                zp=fields.get("zip_path",[""])[0]; r=verify_backup(zp); _state["msg"]=f"Verify: ok={r['ok']} bad={r['bad']}"
        except Exception as e: _state["msg"]=f"❌ Error: {e}"
        self.send_response(303); self.send_header("Location","/"); self.end_headers()
def start():
    with _lock:
        if _state["running"]: return
        _db().close(); srv=ThreadingHTTPServer(("0.0.0.0",PORT),Handler); srv.daemon_threads=True
        threading.Thread(target=srv.serve_forever,daemon=True).start(); _state["servers"]=[srv]; _state["running"]=True
def stop():
    with _lock:
        for s in _state["servers"]:
            try: s.shutdown(); s.server_close()
            except Exception: pass
        _state["servers"]=[]; _state["running"]=False
def is_running(): return _state["running"]
def page():
    running=is_running(); action="stop" if running else "start"; label="⏹ Stop" if running else "▶ Start"
    return (f"<div class='card'><h2>💾 Backup Manager</h2><p>Zip backups with SHA-256 manifest + verify. ফোল্ডারের ব্যাকআপ নাও।</p><form method='post' action='/module/backupmgr/{action}'><button class='btn primary' type='submit'>{label}</button></form><p>Backups: <b>{len(list_backups())}</b></p><p>Open the full UI: <a class='btn primary' href='http://127.0.0.1:{PORT}/' target='_blank'>Backup Manager UI :{PORT}</a></p></div>")
MODULE={"id":"backupmgr","name":"Backup Manager","icon":"💾","description":"Folder zip backups with SHA-256 manifest and verification.","start":start,"stop":stop,"is_running":is_running,"page":page}
