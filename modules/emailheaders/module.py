"""Email Header Analyzer. Pure stdlib. Port 8931."""
import html, threading, re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
from email.parser import Parser
from email.utils import parseaddr
PORT=8931
_state={"servers":[],"running":False,"report":None}
_lock=threading.Lock()
def _domain(addr_header):
    if not addr_header: return ""
    _,addr=parseaddr(addr_header)
    if "@" in addr: return addr.rsplit("@",1)[-1].strip().lower()
    # fallback regex
    m=re.search(r"@([\w\.-]+)",addr_header); return m.group(1).lower() if m else ""
def parse_headers(raw):
    msg=Parser().parsestr(raw)
    received=msg.get_all("Received",[]) or []
    hops=list(reversed(received))  # path order: first hop first
    auth_raw=msg.get("Authentication-Results","") or ""
    auth={}
    for key in ("spf","dkim","dmarc"):
        m=re.search(rf"\b{key}=(\w+)",auth_raw,re.I)
        auth[key]=m.group(1).lower() if m else None
    return {"from":msg.get("From",""),"reply_to":msg.get("Reply-To",""),"return_path":msg.get("Return-Path",""),"message_id":msg.get("Message-ID",""),"subject":msg.get("Subject",""),"from_domain":_domain(msg.get("From","")),"reply_to_domain":_domain(msg.get("Reply-To","")),"return_path_domain":_domain(msg.get("Return-Path","")),"hops":hops,"hop_count":len(hops),"auth":auth,"authentication_results":auth_raw}
def red_flags(parsed):
    flags=[]
    if parsed.get("reply_to_domain") and parsed.get("from_domain") and parsed["reply_to_domain"]!=parsed["from_domain"]:
        flags.append({"flag":"reply_to_mismatch","en":"Reply-To domain differs from From domain — replies go elsewhere.","bn":"Reply-To ডোমেইন From-এর থেকে আলাদা — রিপ্লাই অন্য জায়গায় যাবে।"})
    if parsed.get("auth",{}).get("spf")=="fail":
        flags.append({"flag":"spf_fail","en":"SPF failed — sender IP not authorised for this domain.","bn":"SPF fail — এই ডোমেইনের জন্য প্রেরকের IP অনুমোদিত নয়।"})
    if parsed.get("auth",{}).get("dmarc")=="fail":
        flags.append({"flag":"dmarc_fail","en":"DMARC failed — message fails domain alignment policy.","bn":"DMARC fail — মেসেজটি ডোমেইন নীতিমালা মানেনি।"})
    if parsed.get("auth",{}).get("dkim")=="fail":
        flags.append({"flag":"dkim_fail","en":"DKIM failed — signature did not verify.","bn":"DKIM fail — স্বাক্ষর যাচাই হয়নি।"})
    if not parsed.get("message_id"):
        flags.append({"flag":"missing_message_id","en":"Missing Message-ID header.","bn":"Message-ID হেডার নেই।"})
    if parsed.get("hop_count",0)==0:
        flags.append({"flag":"no_received_hops","en":"No Received hops — unusual for real mail.","bn":"কোনো Received hop নেই — আসল মেইলের জন্য অস্বাভাবিক।"})
    elif parsed.get("hop_count",0)>15:
        flags.append({"flag":"too_many_hops","en":"Unusually many Received hops — possible loop or obfuscation.","bn":"অস্বাভাবিক বেশি hop — লুপ বা লুকানোর চেষ্টা হতে পারে।"})
    return flags
def analyze(raw):
    p=parse_headers(raw); return {"parsed":p,"flags":red_flags(p)}
_HEAD="""<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Email Header Analyzer</title><style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:16px}.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;max-width:860px}textarea,button{padding:9px;margin:4px 0;border-radius:6px;border:1px solid #475569}textarea{background:#0f172a;color:#e2e8f0;width:95%}button{background:#2563eb;color:#fff;border:0;cursor:pointer}.bad{color:#f87171}</style></head><body>"""
def _ui():
    rep=""
    if _state["report"]:
        r=_state["report"]; p=r["parsed"]
        flags="".join(f"<li class='bad'>{html.escape(f['flag'])}: {html.escape(f['en'])} / {html.escape(f['bn'])}</li>" for f in r["flags"]) or "<li>No red flags</li>"
        hops="".join(f"<li>{html.escape(h)}</li>" for h in p["hops"])
        rep=f"<p>From: {html.escape(p['from'])} ({html.escape(p['from_domain'])})<br>Reply-To: {html.escape(p['reply_to'])}<br>SPF={html.escape(str(p['auth'].get('spf')))} DKIM={html.escape(str(p['auth'].get('dkim')))} DMARC={html.escape(str(p['auth'].get('dmarc')))}<br>Hops: {p['hop_count']}</p><h3>Red flags</h3><ul>{flags}</ul><h3>Path (hops)</h3><ol>{hops}</ol>"
    return _HEAD+f"<div class='card'><h1>📧 Email Header Analyzer</h1><p>Paste raw headers to check SPF/DKIM/DMARC &amp; spoofing signs. ইমেইল হেডার যাচাই করে জালিয়াতির লক্ষণ ধরো।</p><form method='post' action='/run'><textarea name='raw' rows='10' placeholder='Paste raw headers here'></textarea><br><button type='submit'>Analyze</button></form>{rep}</div></body></html>"
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def _send(self,b):
        d=b.encode(); self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Content-Length",str(len(d))); self.end_headers(); self.wfile.write(d)
    def do_GET(self): self._send(_ui())
    def do_POST(self):
        length=int(self.headers.get("Content-Length",0) or 0)
        fields=parse_qs(self.rfile.read(length).decode("utf-8","replace"))
        raw=fields.get("raw",[""])[0]; _state["report"]=analyze(raw)
        self.send_response(303); self.send_header("Location","/"); self.end_headers()
def start():
    with _lock:
        if _state["running"]: return
        srv=ThreadingHTTPServer(("0.0.0.0",PORT),Handler); srv.daemon_threads=True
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
    return (f"<div class='card'><h2>📧 Email Header Analyzer</h2><p>Check SPF/DKIM/DMARC, Received path and spoofing red flags. ইমেইল হেডার যাচাই করো।</p><form method='post' action='/module/emailheaders/{action}'><button class='btn primary' type='submit'>{label}</button></form><p>Open the full UI: <a class='btn primary' href='http://127.0.0.1:{PORT}/' target='_blank'>Email Headers UI :{PORT}</a></p></div>")
MODULE={"id":"emailheaders","name":"Email Header Analyzer","icon":"📧","description":"Parse email headers, check SPF/DKIM/DMARC and spoofing red flags.","start":start,"stop":stop,"is_running":is_running,"page":page}
