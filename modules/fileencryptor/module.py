"""File Encryptor — password-encrypt any file. Pure stdlib. Port 8926."""
import html, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
from pathlib import Path
from core.crypto import encrypt_blob, decrypt_blob
PORT=8926
_state={"servers":[],"running":False,"msg":""}
_lock=threading.Lock()
def encrypt_file(path, password):
    p=Path(path)
    data=p.read_bytes()
    blob=encrypt_blob(password, data)
    out=p.with_name(p.name+".aioenc")
    out.write_bytes(blob)
    return str(out)
def decrypt_file(path, password):
    p=Path(path)
    blob=p.read_bytes()
    data=decrypt_blob(password, blob)  # raises ValueError on tamper/wrong pw
    name=p.name
    if name.endswith(".aioenc"):
        name=name[:-7]
    else:
        name=name+".dec"
    out=p.with_name(name)
    out.write_bytes(data)
    return str(out)
_HEAD="""<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>File Encryptor</title><style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:16px}.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;max-width:860px}input,button{padding:9px;margin:4px 0;border-radius:6px;border:1px solid #475569}input{background:#0f172a;color:#e2e8f0}button{background:#2563eb;color:#fff;border:0;cursor:pointer}.ok{color:#4ade80}.bad{color:#f87171}</style></head><body>"""
def _ui():
    msg=f"<p>{html.escape(_state['msg'])}</p>" if _state["msg"] else ""
    return _HEAD+f"<div class='card'><h1>🔐 File Encryptor</h1><p>Encrypt a file with a password (PBKDF2 + authenticated encryption). পাসওয়ার্ড দিয়ে ফাইল এনক্রিপ্ট করো — ভুল পাসওয়ার্ড বা টেম্পার হলে decrypt ব্যর্থ হবে।</p>{msg}<form method='post' action='/run'><input name='path' placeholder='File path' style='width:90%'><br><input name='password' type='password' placeholder='Password'><br><button name='action' value='encrypt' type='submit'>Encrypt</button> <button name='action' value='decrypt' type='submit'>Decrypt</button></form></div></body></html>"
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def _send(self,b):
        d=b.encode(); self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Content-Length",str(len(d))); self.end_headers(); self.wfile.write(d)
    def do_GET(self): self._send(_ui())
    def do_POST(self):
        length=int(self.headers.get("Content-Length",0) or 0)
        fields=parse_qs(self.rfile.read(length).decode("utf-8","replace"))
        path=fields.get("path",[""])[0]; pw=fields.get("password",[""])[0]; act=fields.get("action",["encrypt"])[0]
        try:
            if act=="encrypt": out=encrypt_file(path,pw); _state["msg"]=f"✅ Encrypted -> {out}"
            else: out=decrypt_file(path,pw); _state["msg"]=f"✅ Decrypted -> {out}"
        except Exception as e: _state["msg"]=f"❌ Error: {e}"
        self.send_response(303); self.send_header("Location","/"); self.end_headers()
def start():
    with _lock:
        if _state["running"]: return
        srv=ThreadingHTTPServer(("0.0.0.0",PORT),Handler); srv.daemon_threads=True
        threading.Thread(target=srv.serve_forever,daemon=True).start()
        _state["servers"]=[srv]; _state["running"]=True
def stop():
    with _lock:
        for s in _state["servers"]:
            try: s.shutdown(); s.server_close()
            except Exception: pass
        _state["servers"]=[]; _state["running"]=False
def is_running(): return _state["running"]
def page():
    running=is_running(); action="stop" if running else "start"; label="⏹ Stop" if running else "▶ Start"
    return (f"<div class='card'><h2>🔐 File Encryptor</h2><p>Password-encrypt files to .aioenc with integrity check. পাসওয়ার্ড দিয়ে ফাইল লক করো।</p><form method='post' action='/module/fileencryptor/{action}'><button class='btn primary' type='submit'>{label}</button></form><p>Open the full UI: <a class='btn primary' href='http://127.0.0.1:{PORT}/' target='_blank'>File Encryptor UI :{PORT}</a></p></div>")
MODULE={"id":"fileencryptor","name":"File Encryptor","icon":"🔐","description":"Password-encrypt files to .aioenc with PBKDF2 + integrity verification.","start":start,"stop":stop,"is_running":is_running,"page":page}
