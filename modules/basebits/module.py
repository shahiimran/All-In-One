"""Base & Bits Lab — pure stdlib, port 8945."""
import html, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
PORT=8945
_state={"servers":[],"running":False}; _lock=threading.Lock()
def convert(value_str, from_base):
    try:
        base=int(from_base)
        if base not in (2,8,10,16): return {"error":f"Unsupported base {base} / অসমর্থিত বেস"}
        s=str(value_str).strip()
        if not s: return {"error":"Empty value / খালি মান"}
        # reject incomplete prefixes like "0b", "0x"
        low=s.lower()
        if low in ("0b","0o","0x"): return {"error":f"Invalid number '{value_str}' for base {base} / অবৈধ সংখ্যা"}
        digits={2:"01",8:"01234567",10:"0123456789",16:"0123456789abcdefABCDEF"}[base]
        body=s[2:] if low.startswith(("0b","0o","0x")) else s
        if not body or any(c not in digits for c in body): return {"error":f"Invalid number '{value_str}' for base {base} / অবৈধ সংখ্যা"}
        dec=int(s, base)
        return {"dec":dec,"bin":format(dec,"b"),"hex":format(dec,"X"),"oct":format(dec,"o"),"error":None}
    except Exception as e: return {"error":str(e)}
def bitwise(a,b,op):
    a=int(a); b=int(b) if b is not None else 0; op=str(op).upper()
    if op=="AND": res=a&b
    elif op=="OR": res=a|b
    elif op=="XOR": res=a^b
    elif op=="NOT": res=~a; b=0
    elif op=="SHL": res=a<<b
    elif op=="SHR": res=a>>b
    else: return {"error":f"Unknown op {op}"}
    # width: at least 8, padded to max bit length among a,b,result (unsigned view)
    vals=[a,b,res if res>=0 else res & 0xFFFFFFFF]
    width=max(8, max(v.bit_length() for v in vals))
    width=((width+7)//8)*8 if width>8 else 8
    fmt=lambda v: format(v & ((1<<width)-1) if v<0 else v, f"0{width}b")
    a_bin,b_bin,r_bin=fmt(a),fmt(b),fmt(res)
    if op=="NOT": visual=f"  {a_bin}\nNOT\n= {r_bin}"; rows=[a_bin,r_bin]
    elif op in ("SHL","SHR"): visual=f"{a_bin} {op} {b}\n= {r_bin}"; rows=[a_bin,r_bin]
    else: visual=f"{a_bin}\n{b_bin}\n{'='*width}\n{r_bin}"; rows=[a_bin,b_bin,r_bin]
    return {"result":res,"result_dec":res,"dec":res,"a_bin":a_bin,"b_bin":b_bin,"result_bin":r_bin,"visual":visual,"rows":rows,"width":width,"error":None}
_HEAD="""<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Base & Bits Lab</title><style>body{font-family:system-ui;background:#0f172a;color:#e2e8f0;margin:0;padding:16px}.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;max-width:860px}input,select,button{padding:9px;margin:4px;border-radius:6px}button{background:#2563eb;color:#fff;border:0}pre{background:#0f172a;padding:12px;overflow:auto}</style></head><body>"""
def _ui(extra=""):
    return _HEAD+f"<div class='card'><h1>🔢 Base &amp; Bits Lab</h1><p>Convert bases and see bitwise operations. / বেস রূপান্তর ও বিট অপারেশন দেখো।</p><form method='post' action='/convert'><input name='value' value='FF'><select name='base'><option>2</option><option>8</option><option>10</option><option selected>16</option></select><button>Convert</button></form><form method='post' action='/bitwise'><input name='a' value='12'><input name='b' value='10'><select name='op'><option>AND</option><option>OR</option><option>XOR</option><option>NOT</option><option>SHL</option><option>SHR</option></select><button>Run</button></form>{extra}</div></body></html>"
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def _send(self,b):
        d=b.encode(); self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Content-Length",str(len(d))); self.end_headers(); self.wfile.write(d)
    def do_GET(self): self._send(_ui())
    def do_POST(self):
        length=int(self.headers.get("Content-Length",0) or 0); f=parse_qs(self.rfile.read(length).decode()); path=urlparse(self.path).path
        if path=="/convert":
            r=convert(f.get("value",[""])[0], int(f.get("base",["10"])[0])); self._send(_ui(f"<pre>{html.escape(str(r))}</pre>"))
        elif path=="/bitwise":
            try: r=bitwise(int(f.get("a",["0"])[0]), int(f.get("b",["0"])[0] or 0), f.get("op",["AND"])[0])
            except Exception as e: r={"error":str(e)}
            self._send(_ui(f"<pre>{html.escape(str(r.get('visual','')))}\nResult: {html.escape(str(r.get('result_dec','')))} {html.escape(str(r.get('error') or ''))}</pre>"))
        else: self._send(_ui())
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
def page(): return f"<div class='card'><h2>🔢 Base &amp; Bits Lab</h2><p>Convert between binary, octal, decimal and hex, and visualise bitwise AND/OR/XOR/NOT/shifts. / বাইনারি-হেক্স রূপান্তর ও বিট অপারেশন শেখো।</p><p>Open the full UI: <a class='btn primary' href='http://127.0.0.1:{PORT}/' target='_blank'>Base &amp; Bits Lab UI :{PORT}</a></p></div>"
MODULE={"id":"basebits","name":"Base & Bits Lab","icon":"🔢","description":"Base conversion (2/8/10/16) and bitwise operation visualiser.","start":start,"stop":stop,"is_running":is_running,"page":page}
