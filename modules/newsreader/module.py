"""Cyber News Reader — pure stdlib, port 8947."""
import html, threading, urllib.request, xml.etree.ElementTree as ET
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
from core.db import connect
PORT=8947
_state={"servers":[],"running":False}; _lock=threading.Lock()
DEFAULT_FEEDS=[("Krebs on Security","https://krebsonsecurity.com/feed/"),("The Hacker News","https://feeds.feedburner.com/TheHackersNews"),("BleepingComputer","https://www.bleepingcomputer.com/feed/")]
def _db():
    c=connect("newsreader.db")
    c.execute("CREATE TABLE IF NOT EXISTS feeds (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, url TEXT UNIQUE)")
    c.execute("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY AUTOINCREMENT, feed_url TEXT, title TEXT, link TEXT, published TEXT, fetched_at TEXT)")
    for n,u in DEFAULT_FEEDS: c.execute("INSERT OR IGNORE INTO feeds (name,url) VALUES (?,?)",(n,u))
    c.commit(); return c
def list_feeds():
    c=_db(); rows=[dict(r) for r in c.execute("SELECT name,url FROM feeds ORDER BY id")]; c.close(); return rows
def add_feed(name,url):
    c=_db()
    with c: c.execute("INSERT OR IGNORE INTO feeds (name,url) VALUES (?,?)",(name,url))
    c.close()
def remove_feed(url):
    c=_db()
    with c: c.execute("DELETE FROM feeds WHERE url=?",(url,))
    c.close()
def parse_feed(data):
    if isinstance(data,str): data=data.encode()
    root=ET.fromstring(data); items=[]
    # RSS
    for it in root.iter("item"):
        items.append({"title":(it.findtext("title") or "").strip(),"link":(it.findtext("link") or "").strip(),"published":(it.findtext("pubDate") or it.findtext("date") or "").strip()})
    if items: return items
    # Atom
    ns={"a":"http://www.w3.org/2005/Atom"}
    for e in root.iter("{http://www.w3.org/2005/Atom}entry"):
        title=e.findtext("a:title",default="",namespaces=ns); link=""
        for l in e.findall("a:link",ns):
            if l.get("href"): link=l.get("href"); break
        pub=e.findtext("a:published",default="",namespaces=ns) or e.findtext("a:updated",default="",namespaces=ns)
        items.append({"title":title.strip(),"link":link.strip(),"published":pub.strip()})
    return items
# alias
parse_rss=parse_feed
def _cached(url):
    try:
        c=_db(); rows=[{"title":r["title"],"link":r["link"],"published":r["published"]} for r in c.execute("SELECT title,link,published FROM items WHERE feed_url=? ORDER BY id DESC LIMIT 50",(url,))]; c.close(); return rows
    except Exception: return []
def fetch_feed(url):
    try:
        req=urllib.request.Request(url, headers={"User-Agent":"AllInOne NewsReader"})
        with urllib.request.urlopen(req, timeout=8) as resp: data=resp.read()
        items=parse_feed(data)
        try:
            c=_db()
            with c:
                c.execute("DELETE FROM items WHERE feed_url=?",(url,)); c.executemany("INSERT INTO items (feed_url,title,link,published,fetched_at) VALUES (?,?,?,?,?)",[(url,i["title"],i["link"],i["published"],datetime.now().isoformat()) for i in items])
            c.close()
        except Exception: pass
        return {"items":items,"stale":False,"error":None}
    except Exception as e:
        cached=_cached(url)
        if cached: return {"items":cached,"stale":True,"error":str(e)}
        return {"items":[],"stale":True,"error":f"Fetch failed and no cache: {e} / ফেচ ব্যর্থ, ক্যাশ নেই"}
_HEAD="""<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Cyber News Reader</title><style>body{font-family:system-ui;background:#0f172a;color:#e2e8f0;margin:0;padding:16px}.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;max-width:860px}input,button{padding:9px;margin:4px;border-radius:6px}button{background:#2563eb;color:#fff;border:0}a{color:#93c5fd}</style></head><body>"""
def _ui(extra=""):
    feeds=list_feeds(); lst="".join(f"<li>{html.escape(f['name'])} — {html.escape(f['url'])} <form method='post' action='/fetch' style='display:inline'><button name='url' value='{html.escape(f['url'])}'>Fetch</button></form> <form method='post' action='/remove' style='display:inline'><button name='url' value='{html.escape(f['url'])}'>Remove</button></form></li>" for f in feeds)
    return _HEAD+f"<div class='card'><h1>📰 Cyber News Reader</h1><p>Read security news from RSS/Atom feeds, cached offline. / নিরাপত্তা সংবাদ পড়ো, অফলাইনে ক্যাশসহ।</p><ul>{lst}</ul><form method='post' action='/add'><input name='name' placeholder='Feed name'><input name='url' placeholder='https://example.com/feed/'><button>Add feed</button></form>{extra}</div></body></html>"
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def _send(self,b):
        d=b.encode(); self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Content-Length",str(len(d))); self.end_headers(); self.wfile.write(d)
    def do_GET(self): self._send(_ui())
    def do_POST(self):
        length=int(self.headers.get("Content-Length",0) or 0); f=parse_qs(self.rfile.read(length).decode()); path=urlparse(self.path).path
        if path=="/add": add_feed(f.get("name",[""])[0], f.get("url",[""])[0]); self._send(_ui())
        elif path=="/remove": remove_feed(f.get("url",[""])[0]); self._send(_ui())
        elif path=="/fetch":
            r=fetch_feed(f.get("url",[""])[0]); items="".join(f"<li><a href='{html.escape(i['link'])}'>{html.escape(i['title'])}</a> <small>{html.escape(i['published'])}</small></li>" for i in r["items"]); extra=f"<p>Stale: {r['stale']} Error: {html.escape(str(r['error'] or ''))}</p><ul>{items}</ul>"; self._send(_ui(extra))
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
def page(): return f"<div class='card'><h2>📰 Cyber News Reader</h2><p>Fetch and cache RSS/Atom cyber-security feeds, works offline from cache. / সাইবার সংবাদ ফিড পড়ো ও ক্যাশ করো। Feeds: {len(list_feeds())}</p><p>Open the full UI: <a class='btn primary' href='http://127.0.0.1:{PORT}/' target='_blank'>Cyber News Reader UI :{PORT}</a></p></div>"
MODULE={"id":"newsreader","name":"Cyber News Reader","icon":"📰","description":"RSS/Atom cyber news reader with SQLite cache and editable feeds.","start":start,"stop":stop,"is_running":is_running,"page":page}
