"""Passphrase Generator — pure stdlib, port 8946."""
import html, math, secrets, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
PORT=8946
_state={"servers":[],"running":False}; _lock=threading.Lock()
WORDLIST=["apple","river","tiger","cloud","sun","moon","star","tree","book","house","water","fire","earth","wind","rain","snow","bird","fish","cat","dog","horse","lion","bear","wolf","deer","frog","king","queen","road","bridge","garden","forest","mountain","ocean","island","desert","valley","stone","wood","iron","gold","silver","happy","brave","clever","gentle","bright","swift","quiet","strong","young","green","blue","red","white","black","morning","evening","night","day","spring","summer","winter","autumn","friend","family","school","teacher","student","doctor","farmer","singer","dancer","writer","painter","baker","driver","sailor","pilot","music","song","dance","story","dream","smile","laugh","peace","hope","love","trust","faith","courage","wisdom","honor","glory","victory","freedom","justice","truth","beauty","power","energy","light","shadow","wave","storm","thunder","rainbow","flower","leaf","fruit","bread","rice","milk","honey","sugar","salt","tea","coffee",
"bagan","nodi","megh","pahar","chand","surjo","tara","batas","brishti","ful","gach","pakh","mach","gram","shohor","bari","rasta","nouka","khela","boi","kagoj","kolom","alo","ondhokar","shokal","bikel","raat","din","maa","baba","bhai","bon","bondhu"]
def generate(count_words=4, separator="-", capitalize=False, add_digit=False):
    count_words=max(1,int(count_words))
    words=[secrets.choice(WORDLIST) for _ in range(count_words)]
    if capitalize: words=[w.capitalize() for w in words]
    phrase=separator.join(words)
    if add_digit: phrase=phrase+separator+str(secrets.randbelow(10))
    entropy=count_words*math.log2(len(WORDLIST))
    return {"phrase":phrase,"entropy_bits":round(entropy,2),"words_used":words,"wordlist_size":len(WORDLIST)}
_HEAD="""<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Passphrase Generator</title><style>body{font-family:system-ui;background:#0f172a;color:#e2e8f0;margin:0;padding:16px}.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;max-width:860px}input,select,button{padding:9px;margin:4px;border-radius:6px}button{background:#2563eb;color:#fff;border:0}</style></head><body>"""
def _ui(extra=""):
    return _HEAD+f"<div class='card'><h1>🔑 Passphrase Generator</h1><p>Strong, memorable passphrases. / শক্তিশালী, মনে রাখার মতো পাসফ্রেজ। Wordlist: {len(WORDLIST)} words</p><form method='post' action='/gen'><label>Words <input name='count' value='4' size='3'></label><label>Separator <input name='sep' value='-' size='3'></label><label><input type='checkbox' name='cap' value='1'> Capitalize</label><label><input type='checkbox' name='digit' value='1'> Add digit (+~3.3 bits)</label><button>Generate</button></form>{extra}</div></body></html>"
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def _send(self,b):
        d=b.encode(); self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Content-Length",str(len(d))); self.end_headers(); self.wfile.write(d)
    def do_GET(self): self._send(_ui())
    def do_POST(self):
        length=int(self.headers.get("Content-Length",0) or 0); f=parse_qs(self.rfile.read(length).decode())
        try: r=generate(int(f.get("count",["4"])[0]), f.get("sep",["-"])[0], "cap" in f, "digit" in f)
        except Exception as e: r={"phrase":"","entropy_bits":0,"words_used":[],"error":str(e)}
        self._send(_ui(f"<p><b>{html.escape(r['phrase'])}</b></p><p>Entropy: {r['entropy_bits']} bits</p>"))
def start():
    with _lock:
        if _state["running"]: return
        srv=ThreadingHTTPServer(("0.0.0.0",PORT),Handler); srv.daemon_threads=True; threading.Thread(target=srv.serve_forever,daemon=True).start(); _state["servers"]=[srv]; _state["running"]=True
def stop():
    with _lock:
        for s in _state["servers"]:
            try: s.shutdown(); s.server_close()
            except Exception: pass
        _state["servers"]=[]; _state["running"]=False
def is_running(): return _state["running"]
def page(): return f"<div class='card'><h2>🔑 Passphrase Generator</h2><p>Generate memorable passphrases from {len(WORDLIST)} words with entropy estimate. / শব্দ দিয়ে শক্তিশালী পাসফ্রেজ বানাও।</p><p>Open the full UI: <a class='btn primary' href='http://127.0.0.1:{PORT}/' target='_blank'>Passphrase Generator UI :{PORT}</a></p></div>"
MODULE={"id":"passphrasegen","name":"Passphrase Generator","icon":"🔑","description":"Memorable passphrase generator with entropy estimate.","start":start,"stop":stop,"is_running":is_running,"page":page}
