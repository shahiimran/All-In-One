"""Digital Footprint Scanner — check a public username across well-known sites.

Own UI on port 8906. Pure stdlib. Detection: mostly HTTP 200=found / 404=not found.
Some sites (instagram, facebook, twitter/x, tiktok, spotify) often return 200 or
redirects for missing profiles too, so for those a content-marker check is noted:
we treat them as best-effort and may report Unknown when markers are inconclusive.
Only check your own username / public info.
"""
import html
import re
import threading
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse, quote

from core.db import connect

PORT = 8906
_state = {"servers": [], "running": False}
_lock = threading.Lock()
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.\-]{2,40}$")

# name, url template with {u}
SITES = [
    ("GitHub", "https://github.com/{u}"),
    ("GitLab", "https://gitlab.com/{u}"),
    ("Twitter/X", "https://x.com/{u}"),
    ("Instagram", "https://www.instagram.com/{u}/"),
    ("Facebook", "https://www.facebook.com/{u}"),
    ("YouTube", "https://www.youtube.com/@{u}"),
    ("TikTok", "https://www.tiktok.com/@{u}"),
    ("Reddit", "https://www.reddit.com/user/{u}"),
    ("Pinterest", "https://www.pinterest.com/{u}/"),
    ("Medium", "https://medium.com/@{u}"),
    ("Dev.to", "https://dev.to/{u}"),
    ("StackOverflow", "https://stackoverflow.com/users/{u}"),
    ("Twitch", "https://www.twitch.tv/{u}"),
    ("Steam", "https://steamcommunity.com/id/{u}"),
    ("Spotify", "https://open.spotify.com/user/{u}"),
    ("SoundCloud", "https://soundcloud.com/{u}"),
    ("Vimeo", "https://vimeo.com/{u}"),
    ("Flickr", "https://www.flickr.com/people/{u}/"),
    ("Tumblr", "https://{u}.tumblr.com/"),
    ("WordPress", "https://{u}.wordpress.com/"),
    ("Blogger", "https://{u}.blogspot.com/"),
    ("Patreon", "https://www.patreon.com/{u}"),
    ("Keybase", "https://keybase.io/{u}"),
    ("HackerNews", "https://news.ycombinator.com/user?id={u}"),
    ("ProductHunt", "https://www.producthunt.com/@{u}"),
    ("Dribbble", "https://dribbble.com/{u}"),
    ("Behance", "https://www.behance.net/{u}"),
]
# Sites needing content-marker checks (200 alone unreliable)
MARKER_SITES = {"Instagram", "Facebook", "Twitter/X", "TikTok", "Spotify", "HackerNews", "Steam"}
NOT_FOUND_MARKERS = {
    "HackerNews": ["No such user"],
    "Instagram": ["Sorry, this page isn't available", "Page Not Found"],
    "Facebook": ["This content isn't available"],
    # Steam returns 200 with an error page for missing profiles
    "Steam": ["Steam Community :: Error", "The specified profile could not be found"],
}

def _db():
    conn = connect("footprint.db")
    conn.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, username TEXT, found INTEGER, not_found INTEGER, unknown INTEGER, total INTEGER)")
    conn.commit()
    return conn

def check_site(name, template, username):
    url = template.format(u=quote(username, safe="._-"))
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; AllInOne-Footprint/1.0)"}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            # Facebook redirects unknown / login-walled profiles to /login
            if name == "Facebook" and "/login" in resp.geturl():
                return (name, "Unknown", url)
            status = resp.getcode()
            body = ""
            if name in MARKER_SITES:
                try: body = resp.read(20000).decode("utf-8", "replace")
                except Exception: body = ""
            if status == 200:
                markers = NOT_FOUND_MARKERS.get(name, [])
                if any(m in body for m in markers):
                    return (name, "Not found", url)
                return (name, "Found", url)
            if status == 404:
                return (name, "Not found", url)
            return (name, "Unknown", url)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return (name, "Not found", url)
        return (name, "Unknown", url)
    except Exception:
        return (name, "Unknown", url)

def scan(username):
    results = []
    with ThreadPoolExecutor(max_workers=10) as ex:
        futs = {ex.submit(check_site, n, t, username): n for n, t in SITES}
        for f in as_completed(futs, timeout=40):
            try: results.append(f.result())
            except Exception: results.append((futs[f], "Unknown", SITES[[s[0] for s in SITES].index(futs[f])][1].format(u=username)))
    results.sort(key=lambda r: r[0].lower())
    found = sum(1 for _, s, _ in results if s == "Found")
    nf = sum(1 for _, s, _ in results if s == "Not found")
    unk = sum(1 for _, s, _ in results if s == "Unknown")
    try:
        conn = _db()
        with conn: conn.execute("INSERT INTO scans(ts,username,found,not_found,unknown,total) VALUES(?,?,?,?,?,?)", (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), username, found, nf, unk, len(results)))
        conn.close()
    except Exception: pass
    return results, found, nf, unk

CSS = "body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;margin:20px} a{color:#38bdf8} .card{background:#1e293b;padding:16px;border-radius:10px;margin:12px 0} input{padding:8px;width:280px} button{padding:8px 14px;background:#2563eb;color:#fff;border:0;border-radius:6px;cursor:pointer} table{border-collapse:collapse;width:100%} td,th{border-bottom:1px solid #334155;padding:6px;text-align:left} .ok{color:#4ade80}.bad{color:#94a3b8}.unk{color:#facc15}"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def _send(self, body, code=200):
        b=body.encode(); self.send_response(code); self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)
    def _form(self, msg="", results_html=""):
        self._send(f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>Digital Footprint Scanner</title><style>{CSS}</style></head><body><h1>👣 Digital Footprint Scanner</h1><div class='card'><p><b>Ethics note:</b> Only check your own username or public information. This tool only looks at public profile pages.</p><form method='POST' action='/scan'><input name='username' placeholder='Username e.g. aio_demo_user_zz' autocomplete='off'> <button>Scan</button></form>{msg}</div>{results_html}</body></html>")
    def do_GET(self):
        if urlparse(self.path).path in ("/","/index"): self._form()
        else: self._send("Not found",404)
    def do_POST(self):
        if urlparse(self.path).path!="/scan": self._send("Not found",404); return
        try: length=int(self.headers.get("Content-Length",0))
        except ValueError: length=0
        fields=parse_qs(self.rfile.read(length).decode("utf-8","replace"))
        username=fields.get("username",[""])[0].strip()
        if not USERNAME_RE.match(username):
            self._form("<p class='unk'>Invalid username — only letters, numbers, _ . - (2-40 chars) allowed.</p>"); return
        results,found,nf,unk=scan(username)
        if unk==len(results) and found==0:
            summary=f"<p class='unk'>Network unavailable or all sites unreachable — {unk} Unknown. Try again later.</p>"
        else:
            summary=f"<p>Found: <b>{found}</b> · Not found: <b>{nf}</b> · Unknown/error: <b>{unk}</b> · Total: <b>{len(results)}</b></p>"
        rows=""
        for name,status,url in results:
            cls="ok" if status=="Found" else ("bad" if status=="Not found" else "unk")
            rows+=f"<tr><td>{html.escape(name)}</td><td class='{cls}'>{html.escape(status)}</td><td><a href='{html.escape(url)}' target='_blank'>{html.escape(url)}</a></td></tr>"
        self._form(summary, f"<div class='card'><h2>Results for {html.escape(username)}</h2><table><tr><th>Site</th><th>Status</th><th>URL</th></tr>{rows}</table></div>")

def start():
    with _lock:
        if _state["running"]: return
        _db().close()
        srv=ThreadingHTTPServer(("0.0.0.0",PORT),Handler); srv.daemon_threads=True
        threading.Thread(target=srv.serve_forever,daemon=True).start()
        _state["servers"]=[srv]; _state["running"]=True
def stop():
    with _lock:
        for srv in _state["servers"]:
            try: srv.shutdown(); srv.server_close()
            except Exception: pass
        _state["servers"]=[]; _state["running"]=False
def is_running(): return _state["running"]
def page():
    conn=_db(); recent=conn.execute("SELECT ts,username,found,not_found,unknown,total FROM scans ORDER BY id DESC LIMIT 10").fetchall(); conn.close()
    rows="".join(f"<tr><td>{html.escape(r['ts'])}</td><td>{html.escape(r['username'])}</td><td>{r['found']}</td><td>{r['not_found']}</td><td>{r['unknown']}</td><td>{r['total']}</td></tr>" for r in recent) or "<tr><td colspan='6'>No scans yet.</td></tr>"
    running=is_running(); action="stop" if running else "start"; label="⏹ Stop Footprint Scanner" if running else "▶ Start Footprint Scanner"
    return (f"<div class='card'><h2>👣 Digital Footprint Scanner</h2><p>Check a public username across ~{len(SITES)} well-known sites. Ethics: only check your own username / public info.</p>"
            f"<form method='post' action='/module/footprint/{action}'><button class='btn primary' type='submit'>{label}</button></form></div>"
            f"<div class='card'><h2>🕵️ Recent scans</h2><p>Status: {'running' if running else 'stopped'} — <a href='http://127.0.0.1:{PORT}/' target='_blank'>Open Footprint Scanner on :{PORT}</a></p>"
            f"<table><tr><th>Time</th><th>Username</th><th>Found</th><th>Not found</th><th>Unknown</th><th>Total</th></tr>{rows}</table></div>")
MODULE={"id":"footprint","name":"Digital Footprint Scanner","icon":"👣","description":"Check a public username across well-known sites — see your digital footprint.","start":start,"stop":stop,"is_running":is_running,"page":page}
