"""Firewall Simulator — pure stdlib, port 8944."""
import html, ipaddress, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
from core.db import connect
PORT=8944
_state={"servers":[],"running":False}
_lock=threading.Lock()
PRESETS={
 "Block Telnet, allow web":[{"action":"deny","proto":"tcp","port":23,"src":"any"},{"action":"allow","proto":"tcp","port":80,"src":"any"},{"action":"allow","proto":"tcp","port":443,"src":"any"}],
 "Block all, allow trusted net":[{"action":"allow","proto":"any","port":"any","src":"203.0.113.0/24"},{"action":"deny","proto":"any","port":"any","src":"any"}],
 "Allow DNS and web only":[{"action":"allow","proto":"udp","port":53,"src":"any"},{"action":"allow","proto":"tcp","port":80,"src":"any"},{"action":"allow","proto":"tcp","port":443,"src":"any"}],
}
def _db():
    c=connect("firewallsim.db"); c.execute("CREATE TABLE IF NOT EXISTS rules (id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT, proto TEXT, port TEXT, src TEXT)"); c.commit(); return c
def load_rules():
    c=_db(); rows=c.execute("SELECT action,proto,port,src FROM rules ORDER BY id").fetchall(); c.close()
    out=[]
    for r in rows:
        p=r["port"]; out.append({"action":r["action"],"proto":r["proto"],"port": int(p) if str(p).isdigit() else "any","src":r["src"]})
    return out
def save_rules(rules):
    c=_db()
    with c: c.execute("DELETE FROM rules"); c.executemany("INSERT INTO rules (action,proto,port,src) VALUES (?,?,?,?)",[(r["action"],r["proto"],str(r["port"]),r["src"]) for r in rules])
    c.close()
def add_rule(rule):
    rules=load_rules(); rules.append(rule); save_rules(rules); return rules
def simulate_packet(rules, packet, default_policy="deny"):
    src_ip=packet.get("src_ip",""); proto=str(packet.get("proto","")).lower(); port=packet.get("port")
    try: ip=ipaddress.ip_address(src_ip)
    except Exception: return {"verdict":default_policy,"matched_rule_index":None,"reason":f"Invalid IP / অবৈধ IP: {src_ip}"}
    for i,rule in enumerate(rules):
        if rule.get("proto","any")!="any" and str(rule["proto"]).lower()!=proto: continue
        if rule.get("port","any")!="any" and int(rule["port"])!=int(port): continue
        src=rule.get("src","any")
        if src!="any":
            try:
                if ip not in ipaddress.ip_network(src, strict=False): continue
            except Exception: continue
        v=rule["action"]
        return {"verdict":v,"matched_rule_index":i,"reason":f"Matched rule {i}: {v} {rule.get('proto')} port {rule.get('port')} from {src} / নিয়ম {i} মিলেছে: {v}"}
    return {"verdict":default_policy,"matched_rule_index":None,"reason":f"No rule matched, default policy {default_policy} applied / কোনো নিয়ম মেলেনি, ডিফল্ট নীতি {default_policy} প্রয়োগ হয়েছে"}
_HEAD="""<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Firewall Simulator</title><style>body{font-family:system-ui;background:#0f172a;color:#e2e8f0;margin:0;padding:16px}.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;max-width:860px}input,select,button{padding:9px;margin:4px;border-radius:6px}button{background:#2563eb;color:#fff;border:0}table{width:100%;border-collapse:collapse}td,th{border-bottom:1px solid #334155;padding:6px}</style></head><body>"""
def _ui():
    rules=load_rules()
    rows="".join(f"<tr><td>{i}</td><td>{html.escape(str(r['action']))}</td><td>{html.escape(str(r['proto']))}</td><td>{html.escape(str(r['port']))}</td><td>{html.escape(str(r['src']))}</td></tr>" for i,r in enumerate(rules))
    presets="".join(f"<form method='post' action='/preset'><button name='name' value='{html.escape(k)}'>{html.escape(k)}</button></form>" for k in PRESETS)
    return _HEAD+f"<div class='card'><h1>🔥 Firewall Simulator</h1><p>Test packets against rules. / প্যাকেট পরীক্ষা করো।</p><h2>Rules</h2><table><tr><th>#</th><th>Action</th><th>Proto</th><th>Port</th><th>Src</th></tr>{rows}</table><form method='post' action='/add'><select name='action'><option>allow</option><option>deny</option></select><select name='proto'><option>any</option><option>tcp</option><option>udp</option></select><input name='port' placeholder='port or any' value='any'><input name='src' placeholder='CIDR or any' value='any'><button>Add rule / নিয়ম যোগ</button></form><form method='post' action='/clear'><button>Clear rules</button></form>{presets}<h2>Simulate Packet</h2><form method='post' action='/simulate'><input name='src_ip' value='203.0.113.5'><select name='proto'><option>tcp</option><option>udp</option></select><input name='port' value='443'><button>Simulate</button></form></div></body></html>"
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def _send(self,b):
        d=b.encode(); self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Content-Length",str(len(d))); self.end_headers(); self.wfile.write(d)
    def do_GET(self): self._send(_ui())
    def do_POST(self):
        length=int(self.headers.get("Content-Length",0) or 0); f=parse_qs(self.rfile.read(length).decode()); path=urlparse(self.path).path
        if path=="/add":
            p=f.get("port",["any"])[0]; add_rule({"action":f.get("action",["deny"])[0],"proto":f.get("proto",["any"])[0],"port":int(p) if p.isdigit() else "any","src":f.get("src",["any"])[0]})
            self._send(_ui())
        elif path=="/clear": save_rules([]); self._send(_ui())
        elif path=="/preset": save_rules(PRESETS.get(f.get("name",[""])[0],[])); self._send(_ui())
        elif path=="/simulate":
            pkt={"src_ip":f.get("src_ip",[""])[0],"proto":f.get("proto",["tcp"])[0],"port":int(f.get("port",["0"])[0] or 0)}
            r=simulate_packet(load_rules(),pkt)
            self._send(_HEAD+f"<div class='card'><h1>Result</h1><p>Verdict: <b>{html.escape(r['verdict'])}</b></p><p>Rule: {html.escape(str(r['matched_rule_index']))}</p><p>{html.escape(r['reason'])}</p><p>Packet: {html.escape(str(pkt))}</p><a href='/'>Back</a></div></body></html>")
        else: self._send(_ui())
def start():
    with _lock:
        if _state["running"]: return
        _db().close(); srv=ThreadingHTTPServer(("0.0.0.0",PORT),Handler); srv.daemon_threads=True; threading.Thread(target=srv.serve_forever,daemon=True).start(); _state["servers"]=[srv]; _state["running"]=True
def stop():
    with _lock:
        for s in _state["servers"]:
            try: s.shutdown(); s.server_close()
            except Exception: pass
        _state["servers"]=[]; _state["running"]=False
def is_running(): return _state["running"]
def page():
    return f"<div class='card'><h2>🔥 Firewall Simulator</h2><p>Learn firewall rules by simulating packets against allow/deny rules. / ফায়ারওয়াল নিয়ম শেখো প্যাকেট সিমুলেশন দিয়ে। Rules saved: {len(load_rules())}</p><p>Open the full UI: <a class='btn primary' href='http://127.0.0.1:{PORT}/' target='_blank'>Firewall Simulator UI :{PORT}</a></p></div>"
MODULE={"id":"firewallsim","name":"Firewall Simulator","icon":"🔥","description":"Simulate packets against allow/deny firewall rules with CIDR matching and presets.","start":start,"stop":stop,"is_running":is_running,"page":page}
