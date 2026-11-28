"""Privacy Settings Guide — pure stdlib, port 8948."""
import html, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
from core.db import connect
PORT=8948
_state={"servers":[],"running":False}; _lock=threading.Lock()
def _items(cat, data): return [{"id":f"{cat.lower()}-{i+1}","title":t,"why":w,"steps":s} for i,(t,w,s) in enumerate(data)]
CATEGORIES={
 "Android":_items("Android",[
  ("Turn off ad personalisation","Stops cross-app ad tracking / অ্যাপ জুড়ে বিজ্ঞাপন ট্র্যাকিং বন্ধ করে","Settings > Privacy > Ads > Delete advertising ID"),
  ("Review app permissions","Apps only get data they need / অ্যাপ শুধু প্রয়োজনীয় ডেটা পায়","Settings > Privacy > Permission manager, revoke unused"),
  ("Turn off location history","Less location data stored / অবস্থানের ইতিহাস কম জমে","Google Account > Data & privacy > Location History off"),
  ("Enable Find My Device safely","Recover a lost phone / হারানো ফোন খুঁজে পেতে","Settings > Security > Find My Device on, with lock screen"),
  ("Auto-update apps","Patches security holes / নিরাপত্তা ছিদ্র বন্ধ হয়","Play Store > Settings > Auto-update apps on"),
  ("Lock screen & biometrics","Protects data if phone is lost / ফোন হারালে ডেটা সুরক্ষিত","Settings > Security > set PIN + fingerprint")]),
 "Facebook":_items("Facebook",[
  ("Turn on two-factor authentication","Blocks password-only logins / শুধু পাসওয়ার্ডে লগইন আটকায়","Settings > Password and security > Two-factor on"),
  ("Set posts to Friends only","Limits who sees posts / কে পোস্ট দেখবে তা সীমিত করে","Settings > Privacy > Who can see your posts > Friends"),
  ("Review logged-in devices","Spot unknown sessions / অচেনা লগইন চেনা যায়","Settings > Password and security > Where you're logged in"),
  ("Turn off face recognition / off-Facebook activity","Less tracking / কম ট্র্যাকিং","Settings > Off-Facebook activity > Clear & disconnect"),
  ("Limit profile search by phone/email","Harder to find you / খুঁজে পাওয়া কঠিন হয়","Settings > Privacy > How people find you > Friends"),
  ("Check third-party apps","Old apps may keep data access / পুরনো অ্যাপ ডেটা রাখতে পারে","Settings > Apps and websites > remove unused")]),
 "Google":_items("Google",[
  ("Run Security Checkup","Finds weak spots fast / দুর্বলতা দ্রুত ধরা পড়ে","myaccount.google.com > Security Checkup"),
  ("Turn on 2-Step Verification","Strong login protection / শক্তিশালী লগইন সুরক্ষা","Google Account > Security > 2-Step Verification"),
  ("Pause Web & App Activity","Less activity stored / কম কার্যকলাপ জমা হয়","Data & privacy > Web & App Activity > Pause"),
  ("Auto-delete history","Old data removes itself / পুরনো ডেটা নিজে মুছে যায়","Data & privacy > History settings > Auto-delete 3 months"),
  ("Review third-party access","Remove apps you don't use / অব্যবহৃত অ্যাপ সরাও","Security > Third-party access > remove unused"),
  ("Check recovery info","Helps you regain account / অ্যাকাউন্ট ফেরত পেতে সাহায্য করে","Personal info > recovery email/phone up to date")]),
 "WhatsApp":_items("WhatsApp",[
  ("Turn on two-step verification","Protects your number / নম্বর সুরক্ষিত থাকে","Settings > Account > Two-step verification"),
  ("Set profile photo to My Contacts","Strangers can't see your photo / অচেনা লোক ছবি দেখতে পারে না","Settings > Privacy > Profile photo > My Contacts"),
  ("Turn off read receipts (optional)","More private reading / গোপনে পড়া যায়","Settings > Privacy > Read receipts off"),
  ("Use disappearing messages","Chats don't pile up forever / চ্যাট চিরকাল জমে না","Open chat > Disappearing messages > 7 days"),
  ("Check linked devices","Spot unknown WhatsApp Web / অচেনা লিঙ্কড ডিভাইস চেনা যায়","Settings > Linked devices > review & log out"),
  ("Lock WhatsApp with fingerprint","App-level lock / অ্যাপে আলাদা লক","Settings > Privacy > Fingerprint lock on")]),
}
def _db():
    c=connect("privacyguide.db"); c.execute("CREATE TABLE IF NOT EXISTS progress (item_id TEXT PRIMARY KEY, checked INTEGER)"); c.commit(); return c
def get_checked():
    c=_db(); s={r["item_id"] for r in c.execute("SELECT item_id FROM progress WHERE checked=1")}; c.close(); return s
def save_progress(item_id, checked=True):
    c=_db()
    with c: c.execute("INSERT OR REPLACE INTO progress (item_id,checked) VALUES (?,?)",(item_id,1 if checked else 0))
    c.close()
def set_checked(item_id, checked): save_progress(item_id, checked)
def category_percent(cat):
    items=CATEGORIES.get(cat,[]); 
    if not items: return 0.0
    checked=get_checked(); done=sum(1 for i in items if i["id"] in checked); return round(done/len(items)*100,1)
def overall_percent():
    total=sum(len(v) for v in CATEGORIES.values()); checked=get_checked(); all_ids={i["id"] for v in CATEGORIES.values() for i in v}; return round(len(checked & all_ids)/total*100,1) if total else 0.0
def progress_summary():
    return {"categories":{k:category_percent(k) for k in CATEGORIES},"overall":overall_percent()}
def reset_progress():
    c=_db()
    with c: c.execute("DELETE FROM progress")
    c.close()
_HEAD="""<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Privacy Settings Guide</title><style>body{font-family:system-ui;background:#0f172a;color:#e2e8f0;margin:0;padding:16px}.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;max-width:860px}button{padding:9px;margin:4px;border-radius:6px;background:#2563eb;color:#fff;border:0}.dim{color:#94a3b8}</style></head><body>"""
def _ui():
    checked=get_checked(); parts=[_HEAD,f"<div class='card'><h1>🔒 Privacy Settings Guide</h1><p>Overall progress: {overall_percent()}% / সামগ্রিক অগ্রগতি</p><form method='post' action='/reset'><button>Reset / রিসেট</button></form>"]
    for cat,items in CATEGORIES.items():
        parts.append(f"<h2>{html.escape(cat)} — {category_percent(cat)}%</h2>")
        for it in items:
            chk="checked" if it["id"] in checked else ""
            parts.append(f"<form method='post' action='/toggle'><label><input type='checkbox' name='checked' value='1' {chk} onchange='this.form.submit()'> <b>{html.escape(it['title'])}</b></label><input type='hidden' name='item_id' value='{html.escape(it['id'])}'><p class='dim'>{html.escape(it['why'])}</p><p>{html.escape(it['steps'])}</p></form>")
    parts.append("</div></body></html>"); return "".join(parts)
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def _send(self,b):
        d=b.encode(); self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Content-Length",str(len(d))); self.end_headers(); self.wfile.write(d)
    def do_GET(self): self._send(_ui())
    def do_POST(self):
        length=int(self.headers.get("Content-Length",0) or 0); f=parse_qs(self.rfile.read(length).decode()); path=urlparse(self.path).path
        if path=="/toggle": save_progress(f.get("item_id",[""])[0], "checked" in f)
        elif path=="/reset": reset_progress()
        self._send(_ui())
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
def page(): return f"<div class='card'><h2>🔒 Privacy Settings Guide</h2><p>Step-by-step privacy checklists for Android, Facebook, Google and WhatsApp, with progress tracking. / ধাপে ধাপে প্রাইভেসি চেকলিস্ট ও অগ্রগতি। Overall: {overall_percent()}%</p><p>Open the full UI: <a class='btn primary' href='http://127.0.0.1:{PORT}/' target='_blank'>Privacy Guide UI :{PORT}</a></p></div>"
MODULE={"id":"privacyguide","name":"Privacy Settings Guide","icon":"🔒","description":"Privacy checklists for Android/Facebook/Google/WhatsApp with progress tracking.","start":start,"stop":stop,"is_running":is_running,"page":page}
