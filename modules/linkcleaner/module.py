"""Link Cleaner. Pure stdlib. Port 8930."""
import html, threading, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse, parse_qsl, urlencode, urlunparse
PORT=8930
_state={"servers":[],"running":False,"msg":"","result":None}
_lock=threading.Lock()
TRACKING_EXACT={"fbclid","gclid","dclid","msclkid","mc_cid","mc_eid","igshid","ref_src","yclid","twclid"}
def _is_tracking(k):
    lk=k.lower()
    return lk.startswith("utm_") or lk in TRACKING_EXACT
def clean_url(url):
    p=urlparse(url)
    pairs=parse_qsl(p.query,keep_blank_values=True)
    kept=[]; removed=[]
    for k,v in pairs:
        if _is_tracking(k): removed.append(k)
        else: kept.append((k,v))
    cleaned=urlunparse((p.scheme,p.netloc,p.path,p.params,urlencode(kept),p.fragment))
    return cleaned, removed
def expand_url(url, max_hops=5):
    chain=[url]; current=url
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*a,**k): return None
    opener=urllib.request.build_opener(NoRedirect)
    for _ in range(max_hops):
        try:
            req=urllib.request.Request(current,method="HEAD",headers={"User-Agent":"AllInOne-LinkCleaner"})
            try:
                with opener.open(req,timeout=5) as r: break
            except urllib.error.HTTPError as e:
                loc=e.headers.get("Location") if e.headers else None
                if e.code in (301,302,303,307,308) and loc:
                    from urllib.parse import urljoin
                    current=urljoin(current,loc); chain.append(current); continue
                else: break
        except Exception as e:
            chain.append(f"error: {e}"); break
    return chain
_HEAD="""<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Link Cleaner</title><style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:16px}.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;max-width:860px}input,button{padding:9px;margin:4px 0;border-radius:6px;border:1px solid #475569}input{background:#0f172a;color:#e2e8f0}button{background:#2563eb;color:#fff;border:0;cursor:pointer}</style></head><body>"""
def _ui():
    res=""
    if _state["result"]:
        r=_state["result"]; res=f"<p>Before: {html.escape(r['before'])}</p><p>After: {html.escape(r['after'])}</p><p>Removed: {html.escape(', '.join(r['removed']))}</p><p>Chain: {html.escape(' -> '.join(r['chain']))}</p>"
    return _HEAD+f"<div class='card'><h1>🧹 Link Cleaner</h1><p>Strip tracking parameters &amp; expand redirects. ট্র্যাকিং প্যারামিটার মুছে পরিষ্কার লিংক নাও।</p><form method='post' action='/run'><input name='url' placeholder='https://example.com/...' style='width:90%'><br><button type='submit'>Clean &amp; Expand</button></form>{res}</div></body></html>"
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def _send(self,b):
        d=b.encode(); self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Content-Length",str(len(d))); self.end_headers(); self.wfile.write(d)
    def do_GET(self): self._send(_ui())
    def do_POST(self):
        length=int(self.headers.get("Content-Length",0) or 0)
        fields=parse_qs(self.rfile.read(length).decode("utf-8","replace"))
        url=fields.get("url",[""])[0]
        cleaned,removed=clean_url(url); chain=expand_url(url) if url else []
        _state["result"]={"before":url,"after":cleaned,"removed":removed,"chain":chain}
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
    return (f"<div class='card'><h2>🧹 Link Cleaner</h2><p>Strip utm/fbclid tracking params and expand short links. ট্র্যাকিং মুছে ফেলো।</p><form method='post' action='/module/linkcleaner/{action}'><button class='btn primary' type='submit'>{label}</button></form><p>Open the full UI: <a class='btn primary' href='http://127.0.0.1:{PORT}/' target='_blank'>Link Cleaner UI :{PORT}</a></p></div>")
MODULE={"id":"linkcleaner","name":"Link Cleaner","icon":"🧹","description":"Strip tracking parameters and expand redirect chains.","start":start,"stop":stop,"is_running":is_running,"page":page}
