"""Network Speed Test. Pure stdlib. Port 8927."""
import html, threading, time, statistics, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
from datetime import datetime
from core.db import connect
PORT=8927
_state={"servers":[],"running":False,"msg":"","last":None}
_lock=threading.Lock()
def _db():
    c=connect("speedtest.db"); c.execute("CREATE TABLE IF NOT EXISTS results (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, url TEXT, latency_ms REAL, download_mbps REAL, error TEXT)"); c.commit(); return c
def measure_speed(test_url="https://example.com/"):
    result={"latency_ms":None,"download_mbps":None,"error":None,"url":test_url}
    try:
        lat=[]
        for _ in range(3):
            t0=time.time()
            req=urllib.request.Request(test_url, method="HEAD")
            try:
                with urllib.request.urlopen(req, timeout=5) as r: r.read(1)
            except urllib.error.HTTPError:
                pass
            lat.append((time.time()-t0)*1000)
        result["latency_ms"]=round(statistics.median(lat),2)
        t0=time.time(); total=0
        with urllib.request.urlopen(test_url, timeout=10) as r:
            while total<2*1024*1024:
                chunk=r.read(65536)
                if not chunk: break
                total+=len(chunk)
        elapsed=time.time()-t0
        if elapsed>0 and total>0: result["download_mbps"]=round((total*8)/(elapsed*1_000_000),3)
    except Exception as e:
        result["error"]=str(e) or e.__class__.__name__
        result["latency_ms"]=None; result["download_mbps"]=None
    try:
        c=_db()
        with c: c.execute("INSERT INTO results (ts,url,latency_ms,download_mbps,error) VALUES (?,?,?,?,?)",(datetime.now().strftime("%Y-%m-%d %H:%M:%S"),test_url,result["latency_ms"],result["download_mbps"],result["error"]))
        c.close()
    except Exception: pass
    _state["last"]=result
    return result
_HEAD="""<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Speed Test</title><style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:16px}.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;max-width:860px}input,button{padding:9px;margin:4px 0;border-radius:6px;border:1px solid #475569}input{background:#0f172a;color:#e2e8f0}button{background:#2563eb;color:#fff;border:0;cursor:pointer}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #334155;padding:6px;text-align:left}</style></head><body>"""
def _ui():
    rows=""
    try:
        c=_db(); rec=c.execute("SELECT ts,url,latency_ms,download_mbps,error FROM results ORDER BY id DESC LIMIT 10").fetchall(); c.close()
        rows="".join(f"<tr><td>{html.escape(str(r['ts']))}</td><td>{html.escape(str(r['url']))}</td><td>{html.escape(str(r['latency_ms']))}</td><td>{html.escape(str(r['download_mbps']))}</td><td>{html.escape(str(r['error'] or ''))}</td></tr>" for r in rec)
    except Exception: pass
    msg=f"<p>{html.escape(_state['msg'])}</p>" if _state["msg"] else ""
    return _HEAD+f"<div class='card'><h1>🚀 Network Speed Test</h1><p>Measure latency &amp; download speed. ইন্টারনেটের গতি মাপো।</p>{msg}<form method='post' action='/run'><input name='url' value='https://example.com/' style='width:90%'><br><button type='submit'>Run test</button></form><table><tr><th>Time</th><th>URL</th><th>Latency ms</th><th>Mbps</th><th>Error</th></tr>{rows}</table></div></body></html>"
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def _send(self,b):
        d=b.encode(); self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Content-Length",str(len(d))); self.end_headers(); self.wfile.write(d)
    def do_GET(self): self._send(_ui())
    def do_POST(self):
        length=int(self.headers.get("Content-Length",0) or 0)
        fields=parse_qs(self.rfile.read(length).decode("utf-8","replace"))
        url=fields.get("url",["https://example.com/"])[0] or "https://example.com/"
        r=measure_speed(url); _state["msg"]=f"Result: latency={r['latency_ms']} ms, download={r['download_mbps']} Mbps, error={r['error']}"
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
    return (f"<div class='card'><h2>🚀 Network Speed Test</h2><p>Latency + download speed, history in SQLite. ইন্টারনেটের গতি মাপো।</p><form method='post' action='/module/speedtest/{action}'><button class='btn primary' type='submit'>{label}</button></form><p>Open the full UI: <a class='btn primary' href='http://127.0.0.1:{PORT}/' target='_blank'>Speed Test UI :{PORT}</a></p></div>")
MODULE={"id":"speedtest","name":"Network Speed Test","icon":"🚀","description":"Measure latency and download speed with history.","start":start,"stop":stop,"is_running":is_running,"page":page}
