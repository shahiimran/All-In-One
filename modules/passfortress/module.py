"""Password Fortress — strength checker, breach check, encrypted vault.

Three tools on this module's own web UI (port 8903):

    (a) Strength checker — entropy estimate + zxcvbn-style pattern checks
        against a built-in list of 200+ common passwords. The password
        is scored in memory and NEVER logged or stored.
    (b) Breach check — HaveIBeenPwned k-anonymity range API: only the
        first 5 hex chars of the password's SHA-1 leave this machine;
        the suffix match happens locally. Offline -> graceful message.
    (c) Encrypted vault — data/vault.json holds ONLY an encrypted blob
        (core.crypto.encrypt_blob, PBKDF2 + HMAC-SHA256 stream + MAC).
        The master password lives in a server-side session variable
        while unlocked and is cleared on Lock / module stop. Nothing
        plaintext is ever written to disk.

Honest crypto note: core.crypto is a home-grown stdlib construction
for learning — see its docstring. Prefer vetted libraries for real
high-value secrets.
"""
import hashlib
import html
import json
import math
import re
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from core import crypto
from core.db import data_path

UI_PORT = 8903

_state = {"servers": [], "running": False}
_lock = threading.Lock()
_vault_lock = threading.Lock()
_session = {"master": None}  # master password, memory only

# ------------------------------------------------------------ common list
# Top passwords (rockyou-style, from public knowledge) + local context.
COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345", "12345678", "qwerty",
    "1234567", "111111", "1234567890", "123123", "abc123", "1234",
    "password1", "iloveyou", "1q2w3e4r", "000000", "qwerty123", "zaq12wsx",
    "dragon", "sunshine", "princess", "letmein", "654321", "monkey",
    "27653", "1qaz2wsx", "123321", "qwertyuiop", "superman", "asdfghjkl",
    "master", "hello", "freedom", "whatever", "qazwsx", "trustno1",
    "football", "shadow", "michael", "cheese", "computer", "killer",
    "george", "samsung", "asdf", "charlie", "jordan", "jennifer",
    "hunter", "buster", "soccer", "harley", "batman", "andrew",
    "tigger", "sunny", "iloveyou2", "2000", "starwars", "pokemon",
    "naruto", "lol123", "admin", "admin123", "root", "toor", "pass",
    "passw0rd", "p@ssw0rd", "changeme", "default", "guest", "user",
    "test", "test123", "welcome", "welcome1", "login", "secret",
    "god", "sex", "love", "forever", "family", "music", "flower",
    "purple", "orange", "banana", "apple", "chocolate", "strawberry",
    "diamond", "golden", "silver", "summer", "winter", "autumn",
    "spring", "happy", "smile", "angels", "babygirl", "beautiful",
    "nicole", "jessica", "anthony", "justin", "andrea", "michelle",
    "kevin", "joshua", "daniel", "matthew", "robert", "thomas",
    "james", "john", "david", "richard", "charles", "joseph",
    "donald", "george1", "kenneth", "steven", "edward", "brian",
    "ronald", "anthony1", "kevin1", "jason", "matthew1", "gary",
    "timothy", "jose", "larry", "jeffrey", "frank", "scott", "eric",
    "stephen", "andrew1", "raymond", "gregory", "joshua1", "jerry",
    "dennis", "walter", "patrick", "peter", "harold", "douglas",
    "henry", "carl", "arthur", "ryan", "roger", "matrix", "mercedes",
    "pepper", "ginger", "maggie", "jasper", "compaq", "internet",
    "scooter", "hammer", "falcon", "golfer", "cookie", "snoopy",
    "boomer", "johnny", "dakota", "wilson", "viking", "access",
    "mustang", "yankees", "lakers", "cowboys", "raiders", "steelers",
    "packers", "arsenal", "chelsea", "liverpool", "barcelona",
    "madrid", "united", "rangers", "celtic", "password123", "qwerty1",
    "zxcvbn", "zxcvbnm", "asdfgh", "qaz123", "123qwe", "qwe123",
    "1q2w3e", "q1w2e3", "abcd1234", "aaaaaa", "aaaa1111", "11111111",
    "123456789a", "112233", "121212", "123654", "6543210", "987654321",
    "7777777", "88888888", "555555", "333333", "159357", "456789",
    "147258", "252525", "11223344", "102030", "010203", "12344321",
    "bangladesh", "dhaka", "dhaka123", "bangla", "bangladesh123",
    "bd123456", "khulna", "rajshahi", "chittagong", "sylhet",
    "allah", "islam", "muslim", "mohammad", "muhammad", "ahmed",
    "rahim", "karim", "hasan", "hossain", "islam123", "alhamdulillah",
    "bismillah", "786786", "123456786", "01712345678", "bangla123",
    "amar", "ami123", "tumi", "bhalobasha", "priya", "india",
    "india123", "delhi", "mumbai", "kolkata", "cricket", "sachin",
    "dhoni", "kohli", "bollywood", "salman", "shahrukh",
}

KEYBOARD_WALKS = ["qwerty", "asdfgh", "zxcvbn", "qazwsx", "12345",
                  "qwert", "asdfg", "zxcvb", "1qaz", "2wsx", "qweasd",
                  "poiuy", "lkjhg", "mnbvc"]


# ------------------------------------------------------------- strength
def check_strength(pw):
    """Return dict: bits, verdict, tips, in_common_list."""
    tips = []
    if not pw:
        return {"bits": 0.0, "verdict": "Empty", "tips": ["Type a password."],
                "in_common": False, "crack": "instant"}
    pool = 0
    if re.search(r"[a-z]", pw):
        pool += 26
    if re.search(r"[A-Z]", pw):
        pool += 26
    if re.search(r"[0-9]", pw):
        pool += 10
    if re.search(r"[^A-Za-z0-9]", pw):
        pool += 33
    if pool == 0:
        pool = 10
    bits = len(pw) * math.log2(pool)

    in_common = pw.lower() in COMMON_PASSWORDS
    if in_common:
        bits = min(bits, 5.0)
        tips.append("⛔ This is one of the most common passwords in the "
                    "world — attackers try it FIRST.")
    if len(pw) < 8:
        bits *= 0.6
        tips.append("Too short — use at least 12 characters.")
    elif len(pw) < 12:
        tips.append("12+ characters would be much stronger.")
    classes = sum(bool(re.search(p, pw)) for p in
                  (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    if classes < 3:
        tips.append("Mix lowercase, UPPERCASE, digits and symbols.")
    if re.search(r"(.)\1\1", pw):
        bits *= 0.8
        tips.append("Repeated characters (aaa, 111) are easy to guess.")
    low = pw.lower()
    if re.search(r"(abc|bcd|cde|def|123|234|345|456|567|678|789|890|"
                 r"xyz|zyx|987|876|765|654|543|432|321)", low):
        bits *= 0.85
        tips.append("Sequences like 123 / abc are guessed quickly.")
    for walk in KEYBOARD_WALKS:
        if walk in low or walk[::-1] in low:
            bits *= 0.8
            tips.append(f"Keyboard walk '{walk}' is a known pattern.")
            break
    if re.search(r"(19|20)\d\d", pw):
        tips.append("Avoid years / birthdays — easy to find online.")
    if not tips:
        tips.append("✅ Nice — long, mixed and not a known pattern.")

    bits = round(max(bits, 0.0), 1)
    if bits < 28:
        verdict = "Very weak 😖"
    elif bits < 45:
        verdict = "Weak 😐"
    elif bits < 65:
        verdict = "Fair 🙂"
    elif bits < 90:
        verdict = "Strong 💪"
    else:
        verdict = "Excellent 🏆"
    guesses = 2 ** bits
    secs = guesses / 1e10  # 10 billion guesses/sec, offline attack
    if secs < 1:
        crack = "instant"
    elif secs < 3600:
        crack = f"~{max(1, int(secs / 60))} minutes"
    elif secs < 86400 * 365:
        crack = f"~{max(1, int(secs / 86400))} days"
    elif secs < 86400 * 365 * 1e6:
        crack = f"~{int(secs / (86400 * 365)):,} years"
    else:
        crack = "millions of years"
    return {"bits": bits, "verdict": verdict, "tips": tips,
            "in_common": in_common, "crack": crack}


# --------------------------------------------------------------- breach
def check_breach(pw):
    """HIBP k-anonymity check. Returns (status, count_or_None).

    status: 'found', 'safe', or 'offline'. Only the first 5 hex chars
    of the SHA-1 ever leave this machine. The password is never logged.
    """
    digest = hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    try:
        req = urllib.request.Request(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={"User-Agent": "AllInOne-PasswordFortress"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            body = resp.read().decode("utf-8", "replace")
    except Exception:
        return ("offline", None)
    for line in body.splitlines():
        parts = line.strip().split(":")
        if len(parts) == 2 and parts[0].upper() == suffix:
            try:
                return ("found", int(parts[1]))
            except ValueError:
                return ("found", 0)
    return ("safe", 0)


# ---------------------------------------------------------------- vault
def _vault_path():
    return data_path("vault.json")


def vault_exists():
    return _vault_path().exists()


def _load_entries(master):
    raw = _vault_path().read_bytes()
    data = json.loads(crypto.decrypt_blob(master, raw).decode("utf-8"))
    return data.get("entries", [])


def _save_entries(master, entries):
    blob = crypto.encrypt_blob(
        master, json.dumps({"entries": entries}).encode("utf-8"))
    _vault_path().write_bytes(blob)


def vault_create(master):
    with _vault_lock:
        _save_entries(master, [])
    _session["master"] = master


def vault_unlock(master):
    """True if master decrypts the vault."""
    try:
        _load_entries(master)
    except Exception:
        return False
    _session["master"] = master
    return True


def vault_lock():
    _session["master"] = None


# ------------------------------------------------------------------ UI
CSS = ("body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;"
       "max-width:760px;margin:0 auto;padding:16px}"
       ".card{background:#1e293b;padding:18px;border-radius:10px;"
       "margin:14px 0}input,textarea{width:100%;padding:9px;margin:5px 0;"
       "box-sizing:border-box;border-radius:6px;border:1px solid #475569;"
       "background:#0f172a;color:#e2e8f0}button{padding:9px 16px;"
       "background:#2563eb;color:#fff;border:0;border-radius:6px;"
       "cursor:pointer;margin:4px 2px}.warn{color:#fbbf24}"
       ".bad{color:#f87171}.good{color:#4ade80}table{width:100%;"
       "border-collapse:collapse}td,th{padding:6px;border-bottom:"
       "1px solid #334155;text-align:left}a{color:#60a5fa}")


def _wrap(title, inner):
    return (f"<!DOCTYPE html><html><head><meta charset='utf-8'>"
            f"<meta name='viewport' content='width=device-width,"
            f"initial-scale=1'><title>{html.escape(title)}</title>"
            f"<style>{CSS}</style></head><body>{inner}</body></html>")


def _home(msg=""):
    parts = [f"<h1>🏰 Password Fortress</h1>{msg}",
             "<div class='card'><h2>1️⃣ Strength checker</h2>"
             "<form method='POST' action='/strength'>"
             "<input name='pw' type='text' autocomplete='off' "
             "placeholder='Password to test (never stored)'>"
             "<button>Check strength</button></form></div>",
             "<div class='card'><h2>2️⃣ Breach check (HaveIBeenPwned)</h2>"
             "<p>Only the first 5 characters of the SHA-1 hash are "
             "sent — the password itself never leaves this device "
             "(k-anonymity).</p>"
             "<form method='POST' action='/breach'>"
             "<input name='pw' type='password' autocomplete='off' "
             "placeholder='Password to check'>"
             "<button>Check breach database</button></form></div>"]
    master = _session["master"]
    if not vault_exists():
        parts.append(
            "<div class='card'><h2>3️⃣ Encrypted vault — create</h2>"
            "<p>No vault yet. Choose a STRONG master password — it "
            "encrypts everything and cannot be recovered if lost.</p>"
            "<form method='POST' action='/vault/create'>"
            "<input name='master' type='password' placeholder='Master "
            "password'><button>Create vault</button></form></div>")
    elif master is None:
        parts.append(
            "<div class='card'><h2>3️⃣ Encrypted vault — unlock</h2>"
            "<form method='POST' action='/vault/unlock'>"
            "<input name='master' type='password' placeholder='Master "
            "password'><button>Unlock</button></form></div>")
    else:
        try:
            entries = _load_entries(master)
        except Exception:
            vault_lock()
            entries = None
        if entries is None:
            parts.append("<div class='card'><p class='bad'>Vault could "
                         "not be decrypted — locked again.</p></div>")
        else:
            rows = ""
            for i, e in enumerate(entries):
                rows += (
                    f"<tr><td>{html.escape(e.get('title',''))}</td>"
                    f"<td>{html.escape(e.get('username',''))}</td>"
                    f"<td>•••••••• <form method='POST' "
                    f"action='/vault/reveal' style='display:inline'>"
                    f"<input type='hidden' name='idx' value='{i}'>"
                    f"<button>Reveal</button></form></td>"
                    f"<td>{html.escape(e.get('note',''))}</td>"
                    f"<td><form method='POST' action='/vault/delete'>"
                    f"<input type='hidden' name='idx' value='{i}'>"
                    f"<button>🗑</button></form></td></tr>")
            parts.append(
                "<div class='card'><h2>3️⃣ Encrypted vault (unlocked)</h2>"
                f"<table><tr><th>Title</th><th>Username</th>"
                f"<th>Password</th><th>Note</th><th></th></tr>"
                f"{rows}</table>"
                "<h3>Add entry</h3>"
                "<form method='POST' action='/vault/add'>"
                "<input name='title' placeholder='Title (e.g. Demo Bank)'>"
                "<input name='username' placeholder='Username'>"
                "<input name='password' type='password' "
                "placeholder='Password'>"
                "<input name='note' placeholder='Note (optional)'>"
                "<button>Add entry</button></form>"
                "<form method='POST' action='/vault/lock'>"
                "<button>🔒 Lock vault</button></form></div>")
    parts.append("<div class='card'><p class='warn'>⚠️ Honest note: the "
                 "vault uses this project's home-grown stdlib crypto "
                 "(PBKDF2 + HMAC-SHA256, see core/crypto.py) built for "
                 "learning. For very high-value secrets, also keep a "
                 "backup in a vetted password manager.</p></div>")
    return _wrap("Password Fortress", "".join(parts))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, status=200):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _fields(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = 0
        return parse_qs(self.rfile.read(length).decode("utf-8", "replace"))

    def do_GET(self):
        self._send(_home())

    def do_POST(self):
        f = self._fields()
        path = self.path.split("?")[0]
        if path == "/strength":
            r = check_strength(f.get("pw", [""])[0])
            tips = "".join(f"<li>{html.escape(t)}</li>" for t in r["tips"])
            self._send(_wrap("Strength result",
                             f"<h1>🏰 Strength result</h1><div class='card'>"
                             f"<p>Entropy: <b>{r['bits']} bits</b></p>"
                             f"<p>Verdict: <b>{r['verdict']}</b></p>"
                             f"<p>Offline crack time (10B guesses/s): "
                             f"<b>{html.escape(r['crack'])}</b></p>"
                             f"<ul>{tips}</ul>"
                             f"<a href='/'>← Back</a></div>"))
        elif path == "/breach":
            status, count = check_breach(f.get("pw", [""])[0])
            if status == "found":
                msg = (f"<p class='bad'>⛔ FOUND in breaches "
                       f"<b>{count:,}</b> times. Do NOT use this "
                       f"password anywhere.</p>")
            elif status == "safe":
                msg = ("<p class='good'>✅ Not found in the HIBP "
                       "password database.</p>")
            else:
                msg = ("<p class='warn'>📴 Network unavailable — breach "
                       "check could not run. Try again when online.</p>")
            self._send(_wrap("Breach result",
                             f"<h1>🏰 Breach check</h1><div class='card'>"
                             f"{msg}<a href='/'>← Back</a></div>"))
        elif path == "/vault/create":
            master = f.get("master", [""])[0]
            if len(master) < 8:
                self._send(_home("<p class='bad'>Master password must "
                                 "be at least 8 characters.</p>"))
            else:
                vault_create(master)
                self._send(_home("<p class='good'>✅ Vault created and "
                                 "unlocked.</p>"))
        elif path == "/vault/unlock":
            if vault_unlock(f.get("master", [""])[0]):
                self._send(_home("<p class='good'>✅ Vault unlocked.</p>"))
            else:
                self._send(_home("<p class='bad'>❌ Wrong master "
                                 "password.</p>"))
        elif path == "/vault/lock":
            vault_lock()
            self._send(_home("<p>🔒 Vault locked.</p>"))
        elif path == "/vault/add":
            master = _session["master"]
            if master is None:
                self._send(_home("<p class='bad'>Vault is locked.</p>"))
                return
            with _vault_lock:
                entries = _load_entries(master)
                entries.append({
                    "title": f.get("title", [""])[0],
                    "username": f.get("username", [""])[0],
                    "password": f.get("password", [""])[0],
                    "note": f.get("note", [""])[0]})
                _save_entries(master, entries)
            self._send(_home("<p class='good'>✅ Entry added "
                             "(vault re-encrypted).</p>"))
        elif path == "/vault/delete":
            master = _session["master"]
            if master is None:
                self._send(_home("<p class='bad'>Vault is locked.</p>"))
                return
            try:
                idx = int(f.get("idx", ["-1"])[0])
            except ValueError:
                idx = -1
            with _vault_lock:
                entries = _load_entries(master)
                if 0 <= idx < len(entries):
                    entries.pop(idx)
                    _save_entries(master, entries)
            self._send(_home("<p>Entry deleted.</p>"))
        elif path == "/vault/reveal":
            master = _session["master"]
            if master is None:
                self._send(_home("<p class='bad'>Vault is locked.</p>"))
                return
            try:
                idx = int(f.get("idx", ["-1"])[0])
            except ValueError:
                idx = -1
            entries = _load_entries(master)
            if 0 <= idx < len(entries):
                e = entries[idx]
                self._send(_wrap("Reveal",
                                 f"<h1>🔑 {html.escape(e.get('title',''))}"
                                 f"</h1><div class='card'><p>Username: "
                                 f"{html.escape(e.get('username',''))}</p>"
                                 f"<p>Password: <code>"
                                 f"{html.escape(e.get('password',''))}"
                                 f"</code></p><a href='/'>← Back</a>"
                                 f"</div>"))
            else:
                self._send(_home("<p class='bad'>No such entry.</p>"))
        else:
            self._send(_home(), status=404)


# -------------------------------------------------------------- lifecycle
def start():
    with _lock:
        if _state["running"]:
            return
        srv = ThreadingHTTPServer(("0.0.0.0", UI_PORT), Handler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        _state["servers"] = [srv]
        _state["running"] = True


def stop():
    with _lock:
        vault_lock()  # session auto-locks when the module stops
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


def page():
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop Password Fortress" if running else "▶ Start Password Fortress"
    link = (f"<p>👉 Open the tools: <a href='http://127.0.0.1:{UI_PORT}/' "
            f"target='_blank'>127.0.0.1:{UI_PORT}</a></p>") if running else ""
    vstate = ("exists (encrypted)" if vault_exists() else "not created yet")
    return (
        f"<div class='card'><h2>🏰 Password Fortress</h2>"
        f"<p>Three tools in one: <b>strength checker</b> (entropy + "
        f"common-password list), <b>breach check</b> (HaveIBeenPwned "
        f"k-anonymity — only 5 hash chars leave the device) and an "
        f"<b>encrypted vault</b> (vault file: {vstate}).</p>"
        f"<p class='warn'>⚠️ The vault uses home-grown stdlib crypto "
        f"(PBKDF2 + HMAC-SHA256) built for learning — honest limits, "
        f"see core/crypto.py.</p>"
        f"<form method='post' action='/module/passfortress/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button>"
        f"</form>{link}</div>")


MODULE = {
    "id": "passfortress",
    "name": "Password Fortress",
    "icon": "🏰",
    "description": "Password strength checker, HIBP breach check and "
                   "an encrypted password vault.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
