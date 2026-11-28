"""Hash & Encode Lab — hash, encoding, আর weak hash কেন ভাঙে।

A hands-on lab for the encodings and hashes you meet everywhere:

    1. Hash — text, or a file on this device, with MD5, SHA-1,
       SHA-256 or SHA-512 (hashlib).
    2. Encode / Decode — Base64, Hex and URL encoding, both ways,
       with friendly explanations when the input cannot be decoded
       instead of a raw traceback.
    3. Hash identifier — paste a hash, get the likely algorithm(s)
       from its length and character set.
    4. "Why weak hashes fall" demo — paste YOUR OWN hash and the
       lab tries it against a small built-in list of common
       passwords, reporting found / not-found and how long it took.
       Unsalted MD5/SHA fall in microseconds per guess; the PBKDF2
       demo below hashes the same kind of password SLOWLY on
       purpose, to show what salting + a slow KDF changes.

Everything is local and fictional/test data only. Runs are logged
(hash, algorithm, outcome — of hashes YOU pasted) to
data/hashlab.db. Pure stdlib. Port 8925.
"""
import base64
import binascii
import hashlib
import html
import os
import re
import threading
import time
import urllib.parse
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from core.db import connect

PORT = 8925

ALGOS = ["md5", "sha1", "sha256", "sha512"]
PBKDF2_ITERATIONS = 200_000

_state = {
    "servers": [], "running": False,
    "hash_result": None, "codec_result": None, "ident_result": None,
    "crack_result": None, "pbkdf2_result": None, "msg": "",
}
_lock = threading.Lock()

# Small built-in list of very common passwords (the same public
# "worst passwords" knowledge used across this toolbox). The demo
# cracker only ever tries YOUR pasted hash against this list.
WORDLIST = [
    "123456", "password", "123456789", "12345", "12345678", "qwerty",
    "1234567", "111111", "1234567890", "123123", "abc123", "1234",
    "password1", "iloveyou", "1q2w3e4r", "000000", "qwerty123",
    "zaq12wsx", "dragon", "sunshine", "princess", "letmein",
    "654321", "monkey", "27653", "1qaz2wsx", "123321", "qwertyuiop",
    "superman", "asdfghjkl", "master", "hello", "freedom", "whatever",
    "qazwsx", "trustno1", "starwars", "football", "shadow", "michael",
    "cheese", "computer", "killer", "george", "samsung", "asdf",
    "charlie", "aa123456", "donald", "pokemon", "naruto", "lol123",
    "admin", "admin123", "root", "toor", "guest", "user", "test",
    "test123", "changeme", "default", "secret", "god", "sex",
    "123qwe", "zxcvbnm", "987654321", "987654", "555555", "7777777",
    "888888", "999999", "00000000", "11111111", "123456789a",
    "qwerty1", "abcd1234", "password123", "passw0rd", "p@ssw0rd",
    "welcome", "welcome1", "login", "logout", "internet", "server",
    "hacker", "anonymous", "bangladesh", "dhaka", "khulna",
    "rajshahi", "chittagong", "sylhet", "barisal", "comilla",
    "bangla", "bd123456", "shakib", "tamim", "mushfiq", "cricket",
    "football7", "messi", "ronaldo", "neymar", "barcelona", "madrid",
    "chelsea", "arsenal", "liverpool", "manchester", "batman",
    "spiderman", "avengers", "ironman", "supergirl", "joker",
    "harley", "pokemon1", "pikachu", "gaming", "gamer", "freefire",
    "pubg", "mobile", "samsung1", "iphone", "android", "windows",
    "linux", "python", "java", "programmer", "developer", "coding",
    "love", "lovely", "lover", "beautiful", "angel", "baby",
    "babygirl", "sweetheart", "honey", "darling", "princess1",
    "flower", "summer", "winter", "autumn", "spring", "happy",
    "smile", "sunshine1", "moonlight", "starlight", "rainbow",
    "chocolate", "coffee", "music", "rockstar", "dancer", "singer",
    "soccer", "tennis", "basket", "hockey", "baseball", "golf",
    "tiger", "lion", "dragon1", "wolf", "eagle", "shark",
    "king", "queen", "prince", "royal", "diamond", "golden",
    "silver", "black", "white", "green", "blue", "red123",
    "school", "college", "student", "teacher", "doctor", "police",
    "army", "soldier", "captain", "major", "general", "boss",
    "manager", "office", "company", "business", "money", "rich",
    "million", "dollar", "euro", "taka", "taka123", "bkash",
    "nagad", "rocket", "islam", "muslim", "allah", "mohammad",
    "hindu", "jesus", "church", "temple", "spirit", "angel1",
    "friend", "family", "mother", "father", "brother", "sister",
    "happy123", "goodluck", "lucky", "magic", "wizard", "witch",
    "vampire", "zombie", "ghost", "demon", "angel123", "devil",
    "killer1", "warrior", "ninja", "samurai", "viking", "spartan",
    "a123456", "aa12345678", "abc1234", "abcd123", "aaaaaa",
    "aaaa1111", "112233", "11223344", "121212", "123654", "147258",
    "159357", "123698", "102030", "135790", "246810", "111222",
    "777777", "666666", "333333", "222222", "444444", "99999999",
    "12344321", "1qazxsw2", "qaz123", "wsx123", "zxcv123", "asdf123",
    "qwer1234", "rewq1234", "poiuyt", "lkjhgf", "mnbvcx", "12345a",
    "a12345", "s123456", "p123456", "m123456", "k123456", "unknown",
    "nothing", "something", "anything", "everything", "someone",
    "nobody", "anybody", "everybody", "forever", "always", "never",
    "tomorrow", "yesterday", "today123", "morning", "evening",
    "midnight", "twilight", "sunrise", "sunset", "ocean", "river",
    "mountain", "forest", "desert", "island", "planet", "galaxy",
]
WORDSET = list(dict.fromkeys(WORDLIST))  # dedupe, keep order


def _now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------- storage
def _db():
    conn = connect("hashlab.db")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS runs ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, kind TEXT,"
        " detail TEXT, outcome TEXT)")
    conn.commit()
    return conn


def _log(kind, detail, outcome):
    try:
        conn = _db()
        with conn:
            conn.execute(
                "INSERT INTO runs (ts, kind, detail, outcome)"
                " VALUES (?, ?, ?, ?)",
                (_now_str(), kind, detail[:200], outcome))
        conn.close()
    except Exception:
        pass


# ---------------------------------------------------------------- hashing
def hash_text(text, algo):
    return hashlib.new(algo, text.encode("utf-8")).hexdigest()


def hash_all(text):
    return {a: hash_text(text, a) for a in ALGOS}


def hash_file(path_text, algo="sha256"):
    """Hash a file on this device, in chunks. Returns a result dict."""
    path = Path(path_text.strip()).expanduser()
    if not path.is_file():
        return {"ok": False,
                "error": f"File পাওয়া যায়নি: {path} — path ঠিক আছে "
                         "তো? (Termux-এ যেমন /sdcard/Download/...)"}
    h = hashlib.new(algo)
    size = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 256)
            if not chunk:
                break
            h.update(chunk)
            size += len(chunk)
    return {"ok": True, "path": str(path), "algo": algo,
            "size": size, "digest": h.hexdigest()}


# ------------------------------------------------------------------ codec
def encode_value(kind, text):
    raw = text.encode("utf-8")
    if kind == "base64":
        return base64.b64encode(raw).decode()
    if kind == "hex":
        return raw.hex()
    if kind == "url":
        return urllib.parse.quote(text, safe="")
    return text


def decode_value(kind, text):
    """Error-tolerant decode. Returns (value, error_message)."""
    s = text.strip()
    try:
        if kind == "base64":
            padded = s + "=" * (-len(s) % 4)
            return base64.b64decode(padded, validate=True).decode(
                "utf-8", "replace"), ""
        if kind == "hex":
            return bytes.fromhex(s).decode("utf-8", "replace"), ""
        if kind == "url":
            return urllib.parse.unquote_plus(s), ""
    except (binascii.Error, ValueError) as exc:
        tips = {
            "base64": "Base64-এ শুধু A–Z a–z 0–9 + / আর শেষে = থাকে। "
                      "মাঝে অন্য অক্ষর বা ভাঙা padding থাকলে decode "
                      "হয় না।",
            "hex": "Hex মানে প্রতি byte দুটো অক্ষর (0–9, a–f) — মোট "
                   "অক্ষর জোড় সংখ্যা হতে হবে।",
            "url": "URL encoding ভাঙা %XX sequence থাকতে পারে।",
        }
        return "", f"Decode করা গেল না ({exc}). {tips.get(kind, '')}"
    return text, ""


# -------------------------------------------------------------- identifier
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

_BY_LENGTH = {
    32: ["MD5", "NTLM", "MD4"],
    40: ["SHA-1", "RIPEMD-160"],
    56: ["SHA-224", "SHA3-224"],
    64: ["SHA-256", "SHA3-256", "BLAKE2s"],
    96: ["SHA-384", "SHA3-384"],
    128: ["SHA-512", "SHA3-512", "BLAKE2b"],
}


def identify_hash(value):
    """Guess the algorithm of a pasted hash from shape/length."""
    s = value.strip()
    if not s:
        return {"ok": False, "error": "আগে একটা hash paste করো।"}
    notes = []
    if s.startswith("$2a$") or s.startswith("$2b$") or \
            s.startswith("$2y$"):
        return {"ok": True, "candidates": ["bcrypt"],
                "notes": ["$2 দিয়ে শুরু — bcrypt-এর চিহ্ন। bcrypt "
                          "salted + slow, তাই এই lab-এর dictionary "
                          "দিয়ে ভাঙা যাবে না — সেটাই এর উদ্দেশ্য।"]}
    if s.startswith("$argon2"):
        return {"ok": True, "candidates": ["Argon2"],
                "notes": ["Argon2 — আধুনিক, memory-hard password "
                          "hashing।"]}
    if "pbkdf2" in s.lower() or s.startswith("$pbkdf2"):
        return {"ok": True, "candidates": ["PBKDF2"],
                "notes": ["PBKDF2 format — salted, iterated।"]}
    if s.startswith("$6$"):
        return {"ok": True, "candidates": ["SHA-512 crypt (Unix)"],
                "notes": ["Unix /etc/shadow-এর SHA-512 crypt।"]}
    if s.startswith("$5$"):
        return {"ok": True, "candidates": ["SHA-256 crypt (Unix)"],
                "notes": ["Unix /etc/shadow-এর SHA-256 crypt।"]}
    if _HEX_RE.match(s):
        cands = _BY_LENGTH.get(len(s))
        if cands:
            notes.append(f"{len(s)} hex অক্ষর = {len(s) // 2} byte।")
            return {"ok": True, "candidates": cands, "notes": notes}
        return {"ok": True, "candidates": [],
                "notes": [f"Hex ঠিকই, কিন্তু দৈর্ঘ্য {len(s)} — "
                          "MD5(32)/SHA-1(40)/SHA-256(64)/SHA-512(128) "
                          "কোনোটার সঙ্গেই মেলে না। হয়তো truncated "
                          "বা অন্য algorithm।"]}
    if re.fullmatch(r"[A-Za-z0-9+/=]+", s) and len(s) % 4 == 0:
        return {"ok": True, "candidates": [],
                "notes": ["Hex না — Base64-এর মতো দেখাচ্ছে। এটা hash "
                          "না হয়ে encoded data হতে পারে; উপরের "
                          "Decode অংশে চেষ্টা করো।"]}
    return {"ok": True, "candidates": [],
            "notes": ["চেনা কোনো hash-এর আকারের সঙ্গে মিলল না। "
                      "হতে পারে salted format, truncated hash, বা "
                      "শুধুই random text।"]}


# ------------------------------------------------------------- demo crack
_ALGO_BY_LENGTH = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}


def crack_demo(hash_text):
    """Try a pasted hash against the small built-in wordlist.

    Framed for checking YOUR OWN hashes: if your password is in a
    few-hundred-word list, an attacker with a leaked unsalted hash
    finds it essentially instantly.
    """
    s = hash_text.strip().lower()
    if not _HEX_RE.match(s or "") or len(s) not in _ALGO_BY_LENGTH:
        return {"ok": False,
                "error": "এই demo শুধু plain MD5 / SHA-1 / SHA-256 / "
                         "SHA-512 hex hash নেয় (32/40/64/128 অক্ষর)। "
                         "Salted hash (bcrypt ইত্যাদি) এতে ভাঙবে না — "
                         "সেটাই শিক্ষা।"}
    algo = _ALGO_BY_LENGTH[len(s)]
    t0 = time.time()
    for i, word in enumerate(WORDSET, 1):
        if hashlib.new(algo, word.encode()).hexdigest() == s:
            took = time.time() - t0
            _log("crack", s, f"found:{word}")
            return {"ok": True, "found": True, "word": word,
                    "algo": algo, "tries": i, "seconds": took,
                    "total": len(WORDSET)}
    took = time.time() - t0
    _log("crack", s, "not-found")
    return {"ok": True, "found": False, "algo": algo,
            "tries": len(WORDSET), "seconds": took,
            "total": len(WORDSET)}


def pbkdf2_demo(password):
    """Hash a password the SLOW way, for contrast with fast hashes."""
    salt = os.urandom(16)
    t0 = time.time()
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    took = time.time() - t0
    fast = hashlib.sha256(password.encode()).hexdigest()
    return {"salt_hex": salt.hex(), "digest": digest.hex(),
            "iterations": PBKDF2_ITERATIONS, "seconds": took,
            "fast_sha256": fast}


# ---------------------------------------------------------------- lessons
LESSONS = [
    ("Hash is not encryption",
     "A hash is one-way: you cannot decode SHA-256 back into the "
     "password. Encryption is two-way with a key. Sites should store "
     "passwords as hashes — so a leaked database does not hand out "
     "the passwords themselves… unless the hash is weak (next "
     "lesson).",
     "Hash একমুখী — SHA-256 থেকে password ফেরত পাওয়া যায় না। "
     "Encryption চাবি দিয়ে দুইমুখী। Site-রা password hash করে "
     "রাখে যাতে database leak হলেও password সরাসরি না মেলে।"),
    ("Why weak hashes fall",
     "MD5 and SHA-1/256 are FAST — built for checksums, not "
     "passwords. A normal computer tries millions per second, so a "
     "leaked unsalted hash of a common password falls instantly "
     "(you just did it above). Two fixes together: a unique SALT "
     "per password (kills precomputed tables) and a SLOW hash "
     "(bcrypt / Argon2 / PBKDF2) so each guess costs real time.",
     "MD5/SHA খুব দ্রুত — প্রতি সেকেন্ডে লক্ষ লক্ষ guess চলে, তাই "
     "common password-এর unsalted hash মুহূর্তে ভাঙে (উপরে নিজেই "
     "দেখলে)। প্রতিকার: প্রতি password-এ আলাদা SALT + ধীর hash "
     "(bcrypt/Argon2/PBKDF2)।"),
    ("Encoding is not security",
     "Base64, Hex and URL encoding just re-write the same bytes in "
     "a safer alphabet for transport. Anyone can decode them in one "
     "click — there is no key and no secret. Never 'protect' "
     "anything by merely encoding it.",
     "Base64/Hex/URL encoding শুধু লেখার ধরন বদলায় — কোনো চাবি "
     "নেই, গোপনীয়তা নেই। যে কেউ এক click-এ decode করতে পারে।"),
]

_HEAD = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hash &amp; Encode Lab</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;
margin:0;padding:16px}
.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;
max-width:860px}
h1{font-size:22px} h2{font-size:18px;margin-top:0}
input,button,textarea{padding:9px;margin:4px 0;border-radius:6px;
border:1px solid #475569}
input,textarea{background:#0f172a;color:#e2e8f0}
textarea{width:100%;box-sizing:border-box}
button{background:#2563eb;color:#fff;border:0;cursor:pointer}
button.warn{background:#b45309} button.grey{background:#475569}
table{border-collapse:collapse;width:100%;font-size:14px}
td,th{border-bottom:1px solid #334155;padding:6px 8px;text-align:left}
.ok{color:#4ade80}.bad{color:#f87171}.dim{color:#94a3b8}
code{background:#0f172a;padding:1px 5px;border-radius:4px;word-break:break-all}
.stat{display:inline-block;background:#0f172a;border-radius:8px;
padding:8px 14px;margin:4px 8px 4px 0}.stat b{display:block;font-size:20px}
</style></head><body>"""


# --------------------------------------------------------------------- UI
def _ui_page():
    parts = [_HEAD, "<div class='card'><h1>🧪 Hash &amp; Encode Lab</h1>",
             "<p>Hash text or a file, encode/decode Base64 · Hex · "
             "URL, identify mystery hashes — and watch a weak hash "
             "fall to a tiny dictionary, so you never store passwords "
             "that way.</p>"]
    if _state["msg"]:
        parts.append(f"<p class='ok'>{html.escape(_state['msg'])}</p>")

    # ---- hash text / file
    parts.append(
        "<h2>🔑 Hash</h2>"
        "<form method='post' action='/hash_text'>"
        "<textarea name='text' rows='2' placeholder='এখানে text লেখো — "
        "যেমন hello'></textarea>"
        "<button type='submit'>Hash text (all 4)</button></form>"
        "<form method='post' action='/hash_file'>"
        "<input name='path' size='38' placeholder='/sdcard/Download/file.zip'> "
        "<select name='algo'>"
        + "".join(f"<option value='{a}'>{a.upper()}</option>"
                  for a in ALGOS) + "</select> "
        "<button class='grey' type='submit'>Hash file</button></form>")
    res = _state["hash_result"]
    if res:
        if res.get("all"):
            rows = "".join(
                f"<tr><td><b>{a.upper()}</b></td>"
                f"<td><code>{d}</code></td></tr>"
                for a, d in res["all"].items())
            parts.append(f"<table>{rows}</table>")
        elif res.get("ok"):
            parts.append(
                f"<p>📄 <code>{html.escape(res['path'])}</code> "
                f"({res['size']} bytes) — {res['algo'].upper()}:<br>"
                f"<code>{res['digest']}</code></p>")
        else:
            parts.append(
                f"<p class='bad'>{html.escape(res.get('error', ''))}"
                "</p>")
    parts.append("</div>")

    # ---- encode / decode
    parts.append(
        "<div class='card'><h2>🔤 Encode / Decode</h2>"
        "<form method='post' action='/codec'>"
        "<textarea name='text' rows='2' placeholder='Text বা encoded "
        "মান লেখো'></textarea>"
        "<select name='kind'><option value='base64'>Base64</option>"
        "<option value='hex'>Hex</option><option value='url'>URL"
        "</option></select> "
        "<button type='submit' name='op' value='enc'>Encode</button> "
        "<button class='grey' type='submit' name='op' value='dec'>"
        "Decode</button></form>")
    res = _state["codec_result"]
    if res:
        if res["error"]:
            parts.append(
                f"<p class='bad'>❌ {html.escape(res['error'])}</p>")
        else:
            parts.append(
                f"<p>{'Encoded' if res['op'] == 'enc' else 'Decoded'} "
                f"({res['kind']}):<br><code>"
                f"{html.escape(res['value'])}</code></p>")
    parts.append("</div>")

    # ---- identify + crack
    parts.append(
        "<div class='card'><h2>🕵️ Identify &amp; test a hash</h2>"
        "<form method='post' action='/identify'>"
        "<textarea name='hash' rows='2' placeholder='একটা hash paste "
        "করো'></textarea>"
        "<button type='submit'>Identify</button> "
        "<button class='warn' type='submit' formaction='/crack'>"
        "⚔️ Try my wordlist against it</button></form>"
        "<p class='dim'>Cracker demo: শুধু <b>নিজের</b> hash "
        "পরীক্ষার জন্য — ছোট্ট built-in common-password list "
        f"({len(WORDSET)}টা) দিয়ে চেষ্টা করে। পাওয়া গেলে বুঝবে "
        "hash-টা কত দুর্বল ছিল।</p>")
    res = _state["ident_result"]
    if res:
        if res.get("ok"):
            cands = ", ".join(res["candidates"]) or "(নিশ্চিত না)"
            parts.append(f"<p>সম্ভাব্য algorithm: <b>{html.escape(cands)}"
                         "</b></p>")
            for n in res["notes"]:
                parts.append(f"<p class='dim'>{html.escape(n)}</p>")
        else:
            parts.append(
                f"<p class='bad'>{html.escape(res.get('error', ''))}"
                "</p>")
    res = _state["crack_result"]
    if res:
        if not res.get("ok"):
            parts.append(
                f"<p class='bad'>{html.escape(res.get('error', ''))}"
                "</p>")
        elif res["found"]:
            parts.append(
                f"<p class='bad'>💥 ভেঙে গেছে! Password ছিল: "
                f"<code>{html.escape(res['word'])}</code> — "
                f"{res['algo'].upper()} hash, মাত্র {res['tries']}টা "
                f"চেষ্টায়, {res['seconds']:.3f} সেকেন্ডে। Leak হওয়া "
                "database-এ তোমার hash থাকলে attacker-এরও ঠিক "
                "এতটুকুই সময় লাগত।</p>")
        else:
            parts.append(
                f"<p class='ok'>✅ এই ছোট্ট list-এ পাওয়া যায়নি "
                f"({res['tries']}টা চেষ্টা, {res['seconds']:.3f}s)। "
                "তবে সাবধান: আসল attacker-এর list কোটি কোটি শব্দের — "
                "শক্তি আসে salt + slow hash থেকে, শুধু অদ্ভুত "
                "password থেকে না।</p>")
    parts.append("</div>")

    # ---- PBKDF2 contrast
    parts.append(
        "<div class='card'><h2>🐌 The slow way: PBKDF2 demo</h2>"
        "<p>একই ধরনের password, কিন্তু ইচ্ছে করে <b>ধীরে</b> hash "
        f"করা ({PBKDF2_ITERATIONS:,} rounds + random salt) — যাতে "
        "প্রতিটা guess-এ attacker-এর আসল সময় খরচ হয়।</p>"
        "<form method='post' action='/pbkdf2'>"
        "<input name='password' size='22' placeholder='একটা password লেখো'> "
        "<button type='submit'>Hash it slowly</button></form>")
    res = _state["pbkdf2_result"]
    if res:
        parts.append(
            f"<p><span class='stat'>PBKDF2 সময়<b>"
            f"{res['seconds']:.2f}s</b></span>"
            "<span class='stat'>SHA-256 সময়<b>~0.00001s</b></span></p>"
            f"<p class='dim'>Salt: <code>{res['salt_hex']}</code><br>"
            f"PBKDF2 ({res['iterations']:,} rounds):<br><code>"
            f"{res['digest']}</code><br>Plain SHA-256:<br><code>"
            f"{res['fast_sha256']}</code></p>"
            "<p>একটা guess-এই যদি ০.২ সেকেন্ড লাগে, তাহলে এই lab-এর "
            f"{len(WORDSET)}-শব্দের list চালাতেই মিনিটখানেক — আর "
            "কোটি শব্দের list-এ বছর। এটাই slow hash-এর শক্তি।</p>")
    parts.append("</div>")

    # ---- lessons
    parts.append("<div class='card'><h2>📚 Lessons</h2>")
    for title, en, bn in LESSONS:
        parts.append(f"<h3>{html.escape(title)}</h3><p>{en}</p>"
                     f"<p class='dim'>{bn}</p>")
    parts.append("</div>")
    parts.append("</body></html>")
    return "".join(parts)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body):
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _redirect(self):
        self.send_response(303)
        self.send_header("Location", "/")
        self.end_headers()

    def do_GET(self):
        self._send(_ui_page())

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        fields = parse_qs(raw)
        path = urlparse(self.path).path
        if path == "/hash_text":
            text = fields.get("text", [""])[0]
            _state["hash_result"] = {"all": hash_all(text)}
            _log("hash_text", text[:40], "ok")
        elif path == "/hash_file":
            res = hash_file(fields.get("path", [""])[0],
                            fields.get("algo", ["sha256"])[0])
            _state["hash_result"] = res
            _log("hash_file", fields.get("path", [""])[0],
                 "ok" if res.get("ok") else "missing")
        elif path == "/codec":
            kind = fields.get("kind", ["base64"])[0]
            op = fields.get("op", ["enc"])[0]
            text = fields.get("text", [""])[0]
            if op == "enc":
                _state["codec_result"] = {
                    "op": "enc", "kind": kind,
                    "value": encode_value(kind, text), "error": ""}
            else:
                value, err = decode_value(kind, text)
                _state["codec_result"] = {
                    "op": "dec", "kind": kind, "value": value,
                    "error": err}
        elif path == "/identify":
            _state["ident_result"] = identify_hash(
                fields.get("hash", [""])[0])
            _state["crack_result"] = None
        elif path == "/crack":
            _state["crack_result"] = crack_demo(
                fields.get("hash", [""])[0])
            _state["ident_result"] = None
        elif path == "/pbkdf2":
            pw = fields.get("password", [""])[0]
            if pw:
                _state["pbkdf2_result"] = pbkdf2_demo(pw)
                _log("pbkdf2", "", "ok")
        self._redirect()


# -------------------------------------------------------------- lifecycle
def start():
    with _lock:
        if _state["running"]:
            return
        _db().close()
        srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        _state["servers"] = [srv]
        _state["running"] = True


def stop():
    with _lock:
        for srv in _state["servers"]:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        _state["servers"] = []
        _state["running"] = False


def is_running():
    return _state["running"]


# -------------------------------------------------------------- dashboard
def page():
    conn = _db()
    total = conn.execute(
        "SELECT COUNT(*) c FROM runs").fetchone()["c"]
    cracks = conn.execute(
        "SELECT COUNT(*) c FROM runs WHERE kind='crack'").fetchone()["c"]
    conn.close()
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop" if running else "▶ Start"
    return (
        "<div class='card'><h2>🧪 Hash &amp; Encode Lab</h2>"
        "<p>MD5/SHA hashing for text and files, Base64/Hex/URL "
        "encode-decode, a hash identifier, and a wordlist demo that "
        "shows why unsalted fast hashes fall — plus a slow PBKDF2 "
        "contrast.</p>"
        f"<form method='post' action='/module/hashlab/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button>"
        "</form>"
        f"<p>Lab runs logged: <b>{total}</b> · Hash tests run: "
        f"<b>{cracks}</b> · Built-in wordlist: <b>{len(WORDSET)}</b> "
        "common passwords</p>"
        f"<p>Open the full UI: <a class='btn primary' "
        f"href='http://127.0.0.1:{PORT}/' target='_blank'>"
        f"Hash &amp; Encode Lab UI :{PORT}</a></p></div>")


MODULE = {
    "id": "hashlab",
    "name": "Hash & Encode Lab",
    "icon": "🧪",
    "description": "MD5/SHA-1/SHA-256/SHA-512 for text and files, "
                   "Base64/Hex/URL encode-decode, hash-type "
                   "identifier, a wordlist demo showing why weak "
                   "hashes fall, and a slow PBKDF2 contrast.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
