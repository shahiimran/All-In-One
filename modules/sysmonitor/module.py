"""System Monitor. Pure stdlib. Port 8928."""
import html, threading, time, shutil, subprocess, json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from datetime import datetime
from core.db import connect
PORT=8928
_state={"servers":[],"running":False}
_lock=threading.Lock()
def _db():
    c=connect("sysmonitor.db"); c.execute("CREATE TABLE IF NOT EXISTS snapshots (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, data TEXT)"); c.commit(); return c
def _cpu_times():
    try:
        parts=open("/proc/stat").readline().split()[1:]
        vals=[int(x) for x in parts]; return sum(vals), vals[3]+ (vals[4] if len(vals)>4 else 0)
    except Exception: return 0,0
def snapshot():
    mem={}
    try:
        for line in open("/proc/meminfo"):
            k,v=line.split(":",1); mem[k.strip()]=int(v.strip().split()[0])
    except Exception: pass
    try: load=[float(x) for x in open("/proc/loadavg").read().split()[:3]]
    except Exception: load=[0,0,0]
    t1,i1=_cpu_times(); time.sleep(0.2); t2,i2=_cpu_times()
    cpu_pct=0.0
    if t2>t1: cpu_pct=round(100*(1-(i2-i1)/(t2-t1)),2)
    du=shutil.disk_usage("/")
    battery=None
    try:
        out=subprocess.run(["termux-battery-status"],capture_output=True,text=True,timeout=3)
        if out.returncode==0 and out.stdout.strip(): battery=json.loads(out.stdout)
    except Exception: battery=None
    snap={"ts":datetime.now().strftime("%Y-%m-%d %H:%M:%S"),"mem_total_kb":mem.get("MemTotal",0),"mem_available_kb":mem.get("MemAvailable",0),"mem_free_kb":mem.get("MemFree",0),"loadavg":load,"cpu_percent":cpu_pct,"disk_total":du.total,"disk_used":du.used,"disk_free":du.free,"battery":battery}
    try:
        c=_db()
        with c: c.execute("INSERT INTO snapshots (ts,data) VALUES (?,?)",(snap["ts"],json.dumps(snap)))
        c.close()
    except Exception: pass
    return snap
_HEAD="""<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>System Monitor</title><style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:16px}.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;max-width:860px}button{padding:9px;border-radius:6px;background:#2563eb;color:#fff;border:0;cursor:pointer}table{border-collapse:collapse;width:100%;font-size:13px}td,th{border-bottom:1px solid #334155;padding:6px;text-align:left}</style></head><body>"""
def _ui():
    snap=snapshot(); rows=""
    try:
        c=_db(); rec=c.execute("SELECT ts,data FROM snapshots ORDER BY id DESC LIMIT 10").fetchall(); c.close()
        for r in rec:
            d=json.loads(r["data"]); rows+=f"<tr><td>{html.escape(r['ts'])}</td><td>{d.get('cpu_percent')}</td><td>{d.get('mem_total_kb')}</td><td>{d.get('disk_free')}</td></tr>"
    except Exception: pass
    return _HEAD+f"<div class='card'><h1>📊 System Monitor</h1><p>CPU, memory, disk &amp; battery snapshot. সিস্টেমের অবস্থা দেখো।</p><p>Latest: CPU {snap['cpu_percent']}% · MemTotal {snap['mem_total_kb']} kB · Disk free {snap['disk_free']} · Load {html.escape(str(snap['loadavg']))} · Battery {html.escape(str(snap['battery']))}</p><form method='post' action='/'><button type='submit'>Refresh snapshot</button></form><table><tr><th>Time</th><th>CPU%</th><th>MemTotal kB</th><th>DiskFree</th></tr>{rows}</table></div></body></html>"
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def _send(self,b):
        d=b.encode(); self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Content-Length",str(len(d))); self.end_headers(); self.wfile.write(d)
    def do_GET(self): self._send(_ui())
    def do_POST(self): self._send(_ui())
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
    return (f"<div class='card'><h2>📊 System Monitor</h2><p>CPU/memory/disk/battery snapshots stored in SQLite. সিস্টেমের অবস্থা দেখো।</p><form method='post' action='/module/sysmonitor/{action}'><button class='btn primary' type='submit'>{label}</button></form><p>Open the full UI: <a class='btn primary' href='http://127.0.0.1:{PORT}/' target='_blank'>System Monitor UI :{PORT}</a></p></div>")
MODULE={"id":"sysmonitor","name":"System Monitor","icon":"📊","description":"CPU, memory, disk and battery snapshots with history.","start":start,"stop":stop,"is_running":is_running,"page":page}
