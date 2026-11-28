"""CTF Practice Bot — fictional practice challenges, answers checked server-side.

Own UI on port 8905. Progress in data/ctfbot.db.
Pure stdlib only. All challenge content is fictional.
"""
import hashlib
import html
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from core.db import connect

PORT = 8905
_state = {"servers": [], "running": False}
_lock = threading.Lock()

# md5("sunshine") == 0571749e2ac330a7455809c6b0e7af90  (verified with hashlib)
WORDLIST = ["password", "letmein", "qwerty", "dragon", "sunshine", "monkey", "football", "shadow"]

LOG_LINES = [
    "2026-01-01 08:01:12 203.0.113.10 GET /index.html 200",
    "2026-01-01 08:02:03 203.0.113.11 GET /style.css 200",
    "2026-01-01 08:03:44 203.0.113.12 POST /login 401",
    "2026-01-01 08:04:19 203.0.113.13 GET /about 200",
    "2026-01-01 08:05:55 203.0.113.10 GET /missing 404",
    "2026-01-01 08:06:21 203.0.113.14 GET /api/status 200",
    "2026-01-01 08:07:09 203.0.113.15 POST /login 401",
    "2026-01-01 08:08:31 203.0.113.16 GET /images/logo.png 200",
    "2026-01-01 08:09:02 203.0.113.17 GET /robots.txt 200",
    "2026-01-01 08:10:47 203.0.113.18 GET /admin 403",
    "2026-01-01 08:11:15 203.0.113.19 GET /index.html 200",
    "2026-01-01 08:12:58 203.0.113.20 DEBUG backup note flag{found_in_the_logs} archived",
    "2026-01-01 08:13:22 203.0.113.21 GET /contact 200",
    "2026-01-01 08:14:40 203.0.113.22 POST /api/data 201",
    "2026-01-01 08:15:11 203.0.113.23 GET /favicon.ico 404",
    "2026-01-01 08:16:36 203.0.113.24 GET /index.html 200",
    "2026-01-01 08:17:04 203.0.113.25 POST /login 200 user=aio_demo_user_zz",
    "2026-01-01 08:18:29 203.0.113.26 GET /dashboard 200",
    "2026-01-01 08:19:51 203.0.113.27 GET /logout 302",
    "2026-01-01 08:20:13 203.0.113.28 GET /api/status 200",
    "2026-01-01 08:21:45 203.0.113.29 GET /sitemap.xml 200",
    "2026-01-01 08:22:08 203.0.113.30 GET /index.html 200",
    "2026-01-01 08:23:33 203.0.113.31 POST /feedback 201",
    "2026-01-01 08:24:57 203.0.113.32 GET /health 200",
    "2026-01-01 08:25:20 203.0.113.33 GET /index.html 200",
]

CHALLENGES = [
    {"id": "base64", "title": "1. Base64 Decode", "points": 100,
     "prompt": "Decode this Base64 string and submit the flag: <code>ZmxhZ3tiYXNlNjRfaXNfbm90X2VuY3J5cHRpb259</code>",
     "hint": "Base64 is encoding, not encryption. Try a Base64 decoder.",
     "answers": ["flag{base64_is_not_encryption}"]},
    {"id": "hex", "title": "2. Hex Decode", "points": 100,
     "prompt": "Decode this hex string: <code>666c61677b6865785f737065616b735f6e756d626572737d</code>",
     "hint": "Each pair of hex digits is one byte / character.",
     "answers": ["flag{hex_speaks_numbers}"]},
    {"id": "rot13", "title": "3. ROT13 Decode", "points": 100,
     "prompt": "Decode this ROT13 text: <code>synt{ebg13_pynffvp_fuvsg}</code>",
     "hint": "ROT13 shifts every letter by 13 places.",
     "answers": ["flag{rot13_classic_shift}"]},
    {"id": "hashid", "title": "4. Identify the Hash Type", "points": 100,
     "prompt": "What hash type is this (answer md5, sha1, or sha256)? <code>12504562c8ae70e92d8d253ac47c5d1dce6eb7c59f831515db8b3b3caf4a6fed</code> (64 hex chars)",
     "hint": "Count the characters: MD5=32, SHA1=40, SHA256=64 hex chars.",
     "answers": ["sha256", "sha-256", "sha 256"]},
    {"id": "md5crack", "title": "5. Crack a Weak MD5", "points": 100,
     "prompt": "This MD5 hash <code>0571749e2ac330a7455809c6b0e7af90</code> has a plaintext in this wordlist: " + ", ".join(WORDLIST) + ". Submit the plaintext word (not a flag).",
     "hint": "Hash each wordlist word with MD5 and compare.",
     "answers": ["sunshine"]},
    {"id": "loghunt", "title": "6. Log Hunt", "points": 100,
     "prompt": "Find the flag hidden in this fictional server log:<pre>" + "\n".join(LOG_LINES) + "</pre>",
     "hint": "Scan for the unusual DEBUG / backup line.",
     "answers": ["flag{found_in_the_logs}"]},
    {"id": "xor", "title": "7. XOR Decode", "points": 100,
     "prompt": "These hex bytes are a flag XORed with single-byte key 42 (0x2A). XOR them again with 42 to recover it: <code>4c464b4d51524558755d435e4275414f53751e1857</code>",
     "hint": "XOR is its own inverse: byte ^ 42 gives the original character.",
     "answers": ["flag{xor_with_key_42}"]},
    {"id": "caesar", "title": "8. Caesar Cipher (Unknown Shift)", "points": 100,
     "prompt": "This Caesar cipher was shifted by an unknown amount. Brute-force all 25 shifts: <code>mshn{jhlzhy_iybal_mvyjl}</code>",
     "hint": "Try shifts until the text reads like a flag{...}. The shift used was 7.",
     "answers": ["flag{caesar_brute_force}"]},
    {"id": "binary", "title": "9. Binary to ASCII", "points": 100,
     "prompt": "Convert this binary (each 8 bits = one ASCII character): <code>01100110 01101100 01100001 01100111 01111011 01100010 01101001 01101110 01100001 01110010 01111001 01011111 01110100 01100001 01101100 01101011 01110011 01111101</code>",
     "hint": "01100110 is 'f' — a good sign you are on track.",
     "answers": ["flag{binary_talks}"]},
]
BY_ID = {c["id"]: c for c in CHALLENGES}

def _db():
    conn = connect("ctfbot.db")
    conn.execute("CREATE TABLE IF NOT EXISTS progress (challenge_id TEXT PRIMARY KEY, solved INTEGER DEFAULT 0, hints_used INTEGER DEFAULT 0, points INTEGER DEFAULT 0)")
    conn.commit()
    return conn

def _progress():
    conn = _db()
    rows = {r["challenge_id"]: dict(r) for r in conn.execute("SELECT * FROM progress").fetchall()}
    conn.close()
    return rows

def _total():
    p = _progress()
    return sum(v["points"] for v in p.values()), sum(1 for v in p.values() if v["solved"])

CSS = "body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;margin:20px} a{color:#38bdf8} .card{background:#1e293b;padding:16px;border-radius:10px;margin:12px 0} input{padding:8px;width:320px;max-width:90%} button{padding:8px 14px;background:#2563eb;color:#fff;border:0;border-radius:6px;cursor:pointer} .ok{color:#4ade80}.bad{color:#f87171} pre{white-space:pre-wrap;background:#020617;padding:10px;border-radius:6px;overflow:auto} code{word-break:break-all}"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def _send(self, body, code=200):
        b = body.encode()
        self.send_response(code); self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)
    def _page(self, msg=""):
        prog = _progress(); total, solved = _total()
        items=""
        for c in CHALLENGES:
            pr = prog.get(c["id"], {"solved":0,"hints_used":0,"points":0})
            status = "<span class='ok'>✅ Solved</span>" if pr["solved"] else "Unsolved"
            hint_html = f"<p><i>Hint: {html.escape(c['hint'])}</i></p>" if pr["hints_used"] else ""
            items += (f"<div class='card'><h3>{html.escape(c['title'])} — {c['points']} pts — {status}</h3>"
                      f"<p>{c['prompt']}</p>{hint_html}"
                      f"<form method='POST' action='/submit'><input type='hidden' name='challenge_id' value='{html.escape(c['id'])}'>"
                      f"<input name='answer' placeholder='Your answer' autocomplete='off'> <button>Submit</button></form>"
                      f"<form method='POST' action='/hint' style='margin-top:6px'><input type='hidden' name='challenge_id' value='{html.escape(c['id'])}'><button>Show hint (-20 pts on solve)</button></form></div>")
        self._send(f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>CTF Practice Bot</title><style>{CSS}</style></head><body><h1>🚩 CTF Practice Bot</h1><p>Score: <b>{total}</b> · Solved: <b>{solved}/{len(CHALLENGES)}</b></p>{msg}{items}</body></html>")
    def do_GET(self):
        if urlparse(self.path).path in ("/","/index"):
            self._page()
        else:
            self._send("Not found",404)
    def do_POST(self):
        path = urlparse(self.path).path
        try: length=int(self.headers.get("Content-Length",0))
        except ValueError: length=0
        fields=parse_qs(self.rfile.read(length).decode("utf-8","replace"))
        cid=fields.get("challenge_id",[""])[0]
        ch=BY_ID.get(cid)
        if not ch:
            self._page("<p class='bad'>Unknown challenge.</p>"); return
        conn=_db(); row=conn.execute("SELECT * FROM progress WHERE challenge_id=?",(cid,)).fetchone()
        solved=row["solved"] if row else 0; hints=row["hints_used"] if row else 0; pts=row["points"] if row else 0
        if path=="/hint":
            if not solved:
                hints+=1
                with conn: conn.execute("INSERT INTO progress(challenge_id,solved,hints_used,points) VALUES(?,?,?,?) ON CONFLICT(challenge_id) DO UPDATE SET hints_used=excluded.hints_used",(cid,solved,hints,pts))
            conn.close(); self._page(f"<p>Hint revealed for {html.escape(ch['title'])}. Penalty applies when solved.</p>"); return
        if path=="/submit":
            ans=fields.get("answer",[""])[0].strip().lower()
            correct = ans in [a.lower() for a in ch["answers"]]
            if correct:
                if not solved:
                    pts=max(20, ch["points"]-20*hints); solved=1
                    with conn: conn.execute("INSERT INTO progress(challenge_id,solved,hints_used,points) VALUES(?,?,?,?) ON CONFLICT(challenge_id) DO UPDATE SET solved=excluded.solved,points=excluded.points",(cid,solved,hints,pts))
                conn.close(); self._page(f"<p class='ok'>✅ Correct! {html.escape(ch['title'])} solved.</p>"); return
            else:
                conn.close(); self._page(f"<p class='bad'>❌ Wrong answer for {html.escape(ch['title'])} — try again.</p>"); return
        conn.close(); self._send("Not found",404)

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
    total,solved=_total(); running=is_running()
    action="stop" if running else "start"; label="⏹ Stop CTF Bot" if running else "▶ Start CTF Bot"
    return (f"<div class='card'><h2>🚩 CTF Practice Bot</h2><p>Practice challenges (Base64, hex, hashes, logs, ciphers) with hints and scoring. Runs on its own port.</p>"
            f"<form method='post' action='/module/ctfbot/{action}'><button class='btn primary' type='submit'>{label}</button></form></div>"
            f"<div class='card'><h2>📊 Score</h2><span class='stat'>Total score<b>{total}</b></span><span class='stat'>Solved<b>{solved}/{len(CHALLENGES)}</b></span>"
            f"<p>Status: {'running' if running else 'stopped'} — <a href='http://127.0.0.1:{PORT}/' target='_blank'>Open CTF Bot on :{PORT}</a></p></div>")
MODULE={"id":"ctfbot","name":"CTF Practice Bot","icon":"🚩","description":"Practice CTF challenges — decoding, hashes, ciphers and log hunting, with hints and scoring.","start":start,"stop":stop,"is_running":is_running,"page":page}
