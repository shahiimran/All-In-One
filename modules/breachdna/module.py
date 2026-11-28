"""Breach DNA Lab — পাসওয়ার্ডের প্যাটার্ন ভেঙে দেখা, ক্র্যাকার কীভাবে ভাবে।

Offline lab that dissects a password's patterns the way a cracker
sees them: dictionary words, years, keyboard walks, leet, sequences,
repeats. Estimates the cheapest crack path and crack times.

PRIVACY: the analysed password is NEVER stored in plaintext.
History stores only ts, length, SHA-256 hex (one-way), pattern
labels and the estimated guesses.

Pure stdlib only. Own web UI on port 8915. Defensive/educational.
"""
import hashlib
import html
import math
import re
import secrets
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from core.db import connect

PORT = 8915
_state = {"servers": [], "running": False, "last": None, "generated": "", "msg": ""}
_lock = threading.Lock()

# ---------------------------------------------------------------- wordlists
# ~120 common words / names / places attackers try FIRST (rank = position).
WORDLIST = [
    "password", "123456", "qwerty", "letmein", "dragon", "football",
    "monkey", "shadow", "master", "sunshine", "ashley", "bailey",
    "iloveyou", "princess", "welcome", "admin", "login", "secret",
    "hello", "freedom", "whatever", "killer", "trustno1", "hunter",
    "charlie", "thomas", "jordan", "michael", "michelle", "jessica",
    "pepper", "daniel", "andrew", "joshua", "hannah", "matthew",
    "robert", "kevin", "george", "samsung", "computer", "internet",
    "soccer", "hockey", "baseball", "tennis", "guitar", "music",
    "summer", "winter", "spring", "autumn", "orange", "banana",
    "apple", "mango", "tiger", "lion", "eagle", "shark",
    "bangladesh", "dhaka", "chittagong", "sylhet", "khulna", "rajshahi",
    "barisal", "comilla", "narayanganj", "gazipur", "cricket", "bengal",
    "padma", "jamuna", "meghna", "hilsa", "rickshaw", "biriyani",
    "love", "lover", "lovely", "sweet", "sweetheart", "baby",
    "angel", "beautiful", "happy", "smile", "flower", "rose",
    "star", "moon", "sun", "rain", "cloud", "river",
    "king", "queen", "prince", "boss", "hero", "legend",
    "warrior", "ninja", "dragon1", "superman", "batman", "spiderman",
    "india", "pakistan", "nepal", "london", "paris", "tokyo",
    "america", "canada", "google", "facebook", "youtube", "twitter",
    "gold", "silver", "diamond", "money", "rich", "power",
]
WORD_RANK = {w: i + 1 for i, w in enumerate(WORDLIST)}

# ~80 words for the passphrase generator.
PASS_WORDS = [
    "river", "tiger", "cloud", "stone", "ocean", "forest", "eagle",
    "bridge", "garden", "window", "candle", "harbor", "meadow", "falcon",
    "willow", "copper", "velvet", "saddle", "pirate", "banana", "rocket",
    "puzzle", "walnut", "breeze", "cactus", "dolphin", "ember", "fjord",
    "glacier", "hammer", "island", "jungle", "kitten", "ladder", "magnet",
    "needle", "orchid", "pepper", "quartz", "ribbon", "saffron", "tulip",
    "umbrella", "violet", "walrus", "yonder", "zephyr", "anchor", "basket",
    "cobalt", "desert", "engine", "feather", "ginger", "helmet", "inkpot",
    "jacket", "kettle", "lemon", "marble", "napkin", "otter", "pencil",
    "quiver", "raisin", "scooter", "timber", "utopia", "vanilla", "waffle",
    "xenon", "yellow", "zipper", "atlas", "bison", "coral", "drift",
    "elm", "flint", "grove",
]

KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]
LEET = {"@": "a", "0": "o", "1": "l", "3": "e", "4": "a", "5": "s",
        "7": "t", "$": "s", "!": "i"}


def _db():
    conn = connect("breachdna.db")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS history ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, length INTEGER, "
        "sha256 TEXT, patterns TEXT, guesses REAL)")
    conn.commit()
    return conn


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _pool_and_classes(pw):
    pool, classes = 0, []
    if re.search(r"[a-z]", pw):
        pool += 26; classes.append("lowercase")
    if re.search(r"[A-Z]", pw):
        pool += 26; classes.append("UPPERCASE")
    if re.search(r"[0-9]", pw):
        pool += 10; classes.append("digits")
    if re.search(r"[^A-Za-z0-9]", pw):
        pool += 33; classes.append("symbols")
    if pool == 0:
        pool = 10
    return pool, classes


def _format_guesses(g):
    if g < 1000:
        return f"{g:,.0f}"
    if g < 1e6:
        return f"{g / 1e3:.1f} thousand"
    if g < 1e9:
        return f"{g / 1e6:.1f} million"
    if g < 1e12:
        return f"{g / 1e9:.1f} billion"
    if g < 1e15:
        return f"{g / 1e12:.1f} trillion"
    return f"{g:.2e}"


def _crack_time(guesses, rate):
    """Same style of crack strings as passfortress."""
    secs = guesses / rate
    if secs < 1:
        return "instant"
    if secs < 60:
        return f"~{max(1, int(secs))} seconds"
    if secs < 3600:
        return f"~{max(1, int(secs / 60))} minutes"
    if secs < 86400:
        return f"~{max(1, int(secs / 3600))} hours"
    if secs < 86400 * 365:
        return f"~{max(1, int(secs / 86400))} days"
    if secs < 86400 * 365 * 1e6:
        return f"~{int(secs / (86400 * 365)):,} years"
    return "millions of years"


def analyze(pw):
    """Dissect pw the way a cracker sees it. Returns a result dict.

    The password itself is never stored anywhere by this function.
    """
    patterns = []
    if not pw:
        return {"length": 0, "classes": [], "patterns": patterns,
                "dict_guesses": None, "brute_guesses": 0.0,
                "effective_guesses": 0.0, "score": 0,
                "verdict": "Empty", "crack_online": "instant",
                "crack_offline": "instant"}

    low = pw.lower()
    pool, classes = _pool_and_classes(pw)
    patterns.append({"label": "Length & classes",
                     "detail": f"{len(pw)} chars; classes: "
                               f"{', '.join(classes) or 'none'} "
                               f"(brute-force pool {pool})",
                     "severity": "info"})

    # --- dictionary word (also inside the string, e.g. 'football99')
    dict_word, dict_rank = None, None
    for w, rank in WORD_RANK.items():
        if w in low:
            if dict_rank is None or rank < dict_rank:
                dict_word, dict_rank = w, rank
    leet_used = False
    decoded = None
    if dict_word is None:
        # leet decode, then re-check the dictionary
        cand = "".join(LEET.get(c, c) for c in low)
        if cand != low:
            for w, rank in WORD_RANK.items():
                if w in cand:
                    dict_word, dict_rank, decoded = w, rank, cand
                    leet_used = True
                    break

    if dict_word is not None:
        sev = "critical"
        if leet_used:
            patterns.append({"label": "Leet substitution",
                             "detail": f"Decodes to '{decoded}' — leet "
                                       f"(@→a, 0→o…) fools humans, not "
                                       f"crackers.",
                             "severity": sev})
        patterns.append({"label": "Dictionary word",
                         "detail": f"Contains '{dict_word}' — rank "
                                   f"#{dict_rank} in a common-word list. "
                                   f"Attackers try these FIRST.",
                         "severity": sev})

    # --- year
    ym = re.search(r"(19|20)\d\d", pw)
    year_used = bool(ym)
    if year_used:
        patterns.append({"label": "Year",
                         "detail": f"Contains year {ym.group(0)} — one "
                                   f"of only ~130 likely years.",
                         "severity": "high"})

    # --- date-like runs (ddmmyyyy / yyyymmdd shapes)
    if re.search(r"(0[1-9]|[12]\d|3[01])(0[1-9]|1[0-2])(19|20)\d\d", pw) or \
       re.search(r"(19|20)\d\d(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])", pw):
        patterns.append({"label": "Date-like run",
                         "detail": "Looks like a date of birth — dates "
                                   "have very few combinations.",
                         "severity": "high"})

    # --- keyboard walks (rows and reverses)
    for row in KEYBOARD_ROWS:
        for i in range(len(row) - 2):
            frag = row[i:i + 3]
            if frag in low or frag[::-1] in low:
                patterns.append({"label": "Keyboard walk",
                                 "detail": f"Contains '{frag}' — a "
                                           f"keyboard-row walk (or its "
                                           f"reverse).",
                                 "severity": "high"})
                break
        else:
            continue
        break

    # --- sequences ascending / descending
    def _has_seq(s, step):
        return any(ord(s[i + 1]) - ord(s[i]) == step and
                   ord(s[i + 2]) - ord(s[i + 1]) == step
                   for i in range(len(s) - 2))
    if _has_seq(low, 1) or _has_seq(low, -1):
        patterns.append({"label": "Sequence",
                         "detail": "Contains a 3+ ascending/descending "
                                   "run like 123 or abc.",
                         "severity": "medium"})

    # --- repeats
    if re.search(r"(.)\1\1", pw):
        patterns.append({"label": "Repeated characters",
                         "detail": "Same character 3+ times in a row "
                                   "(aaa, 111…).",
                         "severity": "medium"})
    rm = re.search(r"(.{2,})\1", pw)
    if rm:
        patterns.append({"label": "Repeated block",
                         "detail": f"Block '{rm.group(1)}' repeats "
                                   f"(abcabc style).",
                         "severity": "medium"})

    # ------------------------------------------------ cracker simulation
    # Brute-force path: pool^len (pool consistent with passfortress).
    brute = float(pool) ** len(pw)

    # Dictionary path (documented approximation): a cracker tries the
    # wordlist in rank order, then applies cheap "mangling rules":
    #   capitalisation ×2, leet variants ×~16, appended year ×~130,
    #   appended digits/symbol run ×~100 each.
    dict_g = None
    if dict_word is not None:
        g = float(dict_rank)
        if any(c.isupper() for c in pw):
            g *= 2
        if leet_used:
            g *= 16
        if year_used:
            g *= 130
        rest = low.replace(dict_word, "") if not leet_used else \
            (decoded.replace(dict_word, "") if decoded else "")
        rest = re.sub(r"(19|20)\d\d", "", rest)
        if re.search(r"\d", rest):
            g *= 100
        if re.search(r"[^A-Za-z0-9]", rest):
            g *= 100
        dict_g = max(g, 1.0)

    effective = min([x for x in (dict_g, brute) if x is not None])

    # Score 0-100 from log10 of effective guesses (consistent in spirit
    # with passfortress's bits-based verdicts).
    log_g = math.log10(max(effective, 1.0))
    score = int(max(0, min(100, (log_g - 2) / 14 * 100)))
    if score < 20:
        verdict = "Very weak 😖"
    elif score < 40:
        verdict = "Weak 😐"
    elif score < 60:
        verdict = "Fair 🙂"
    elif score < 80:
        verdict = "Strong 💪"
    else:
        verdict = "Excellent 🏆"

    return {"length": len(pw), "classes": classes, "patterns": patterns,
            "dict_guesses": dict_g, "brute_guesses": brute,
            "effective_guesses": effective, "score": score,
            "verdict": verdict,
            "crack_online": _crack_time(effective, 1e3),
            "crack_offline": _crack_time(effective, 1e10)}


def record_analysis(pw, result):
    """Store ONLY ts, length, sha256, pattern labels, guesses."""
    digest = hashlib.sha256(pw.encode("utf-8")).hexdigest()
    labels = ", ".join(p["label"] for p in result["patterns"])
    conn = _db()
    with conn:
        conn.execute(
            "INSERT INTO history (ts, length, sha256, patterns, guesses) "
            "VALUES (?,?,?,?,?)",
            (_now(), len(pw), digest, labels, result["effective_guesses"]))
    conn.close()


def generate_passphrase(n_words=4, sep="-"):
    if sep not in ("-", "_", ".", " "):
        sep = "-"
    n_words = max(3, min(6, int(n_words)))
    return sep.join(secrets.choice(PASS_WORDS) for _ in range(n_words))


# ---------------------------------------------------------------- web UI
CSS = "body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;margin:0}main{max-width:760px;margin:0 auto;padding:16px}.card{background:#1e293b;border-radius:12px;padding:16px;margin-bottom:12px}input,select{padding:8px}button{background:#2563eb;color:#fff;border:0;padding:8px 14px;border-radius:8px;cursor:pointer}table{width:100%;border-collapse:collapse}td,th{padding:6px 8px;border-bottom:1px solid #334155;text-align:left;word-break:break-all}a{color:#7dd3fc}.bar{background:#334155;border-radius:6px;height:18px;overflow:hidden}.bar>div{height:100%}.crit{color:#f87171}.high{color:#fb923c}.med{color:#facc15}.info{color:#94a3b8}"


def _result_html(r):
    rows = "".join(
        f"<tr><td class='{'crit' if p['severity']=='critical' else 'high' if p['severity']=='high' else 'med' if p['severity']=='medium' else 'info'}'>"
        f"{html.escape(p['label'])}</td><td>{html.escape(p['detail'])}</td>"
        f"<td>{html.escape(p['severity'])}</td></tr>" for p in r["patterns"])
    # log-scale comparison bars: log10 guesses, capped at 18
    def pct(g):
        if g is None:
            return 0
        return max(2, min(100, math.log10(max(g, 1.0)) / 18 * 100))
    dict_bar = (f"<p>Dictionary path: <b>{_format_guesses(r['dict_guesses'])}</b> guesses</p>"
                f"<div class='bar'><div style='width:{pct(r['dict_guesses']):.0f}%;background:#f87171'></div></div>"
                if r["dict_guesses"] is not None else
                "<p>Dictionary path: not applicable (no known word found).</p>")
    return f"""<div class='card'><h2>🔬 Dissection result</h2>
<p>Score: <b>{r['score']}/100</b> — {html.escape(r['verdict'])}</p>
<div class='bar'><div style='width:{r['score']}%;background:#22c55e'></div></div>
<h3>Pattern breakdown</h3><table><tr><th>Pattern</th><th>Detail</th><th>Severity</th></tr>{rows}</table>
<h3>Guesses needed (log scale)</h3>{dict_bar}
<p>Brute-force path: <b>{_format_guesses(r['brute_guesses'])}</b> guesses</p>
<div class='bar'><div style='width:{pct(r['brute_guesses']):.0f}%;background:#38bdf8'></div></div>
<p>Cheapest path wins: <b>{_format_guesses(r['effective_guesses'])}</b> guesses</p>
<h3>Crack time</h3><table><tr><th>Attack</th><th>Rate</th><th>Time</th></tr>
<tr><td>Online (throttled login)</td><td>1,000 /s</td><td>{html.escape(r['crack_online'])}</td></tr>
<tr><td>Offline GPU rig</td><td>10,000,000,000 /s</td><td>{html.escape(r['crack_offline'])}</td></tr></table></div>"""


def _ui_page():
    conn = _db()
    hist = conn.execute(
        "SELECT * FROM history ORDER BY id DESC LIMIT 10").fetchall()
    count = conn.execute("SELECT COUNT(*) c FROM history").fetchone()["c"]
    conn.close()
    hrows = "".join(
        f"<tr><td>{html.escape(r['ts'])}</td><td>{r['length']}</td>"
        f"<td>{html.escape(r['sha256'][:16])}…</td>"
        f"<td>{html.escape(r['patterns'])}</td>"
        f"<td>{_format_guesses(r['guesses'] or 0)}</td></tr>" for r in hist)
    result = _result_html(_state["last"]) if _state.get("last") else ""
    gen = html.escape(_state.get("generated") or "")
    gen_html = f"<p>Your passphrase: <code>{gen}</code></p>" if gen else ""
    msg = html.escape(_state.get("msg") or "")
    body = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><title>Breach DNA Lab</title><style>{CSS}</style></head><body><main>
<div class='card'><h2>🧬 Breach DNA Lab</h2>
<p>See your password the way a cracker sees it. <b>Privacy:</b> the password you type is analysed in memory only and is <b>never stored</b> — history keeps just its length, a one-way SHA-256 hash, the pattern labels and the guess estimate.</p>
<p>{msg}</p>
<form method='post' action='/analyze'><input type='password' name='pw' placeholder='Type a sample password' autocomplete='off'> <button type='submit'>Dissect it</button></form>
<p>Total analyses so far: {count}</p></div>
{result}
<div class='card'><h2>🛡 Build an uncrackable passphrase</h2>
<p>Four or five random everyday words beat any clever short password: length multiplies the search space, and there is no dictionary word, year or keyboard walk to shortcut. Add a separator, keep it unique per site, and store it in a password manager.</p>
<form method='post' action='/generate'><label>Words <select name='n'><option>4</option><option>5</option></select></label>
<label>Separator <select name='sep'><option value='-'>-</option><option value='_'>_</option><option value='.'>.</option><option value=' '>space</option></select></label>
<button type='submit'>Generate passphrase</button></form>{gen_html}</div>
<div class='card'><h2>History (no plaintext — ever)</h2><table><tr><th>Time</th><th>Len</th><th>SHA-256</th><th>Patterns</th><th>Guesses</th></tr>{hrows or '<tr><td colspan=5>None yet</td></tr>'}</table></div>
</main></body></html>"""
    return body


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
        self.send_response(303); self.send_header("Location", "/"); self.end_headers()

    def do_GET(self):
        self._send(_ui_page())

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        fields = parse_qs(raw)
        path = urlparse(self.path).path
        if path == "/analyze":
            pw = fields.get("pw", [""])[0]
            if pw:
                result = analyze(pw)
                record_analysis(pw, result)
                _state["last"] = result
                _state["msg"] = "Analysis complete — sample NOT stored."
            else:
                _state["msg"] = "Type a password first."
        elif path == "/generate":
            try:
                n = int(fields.get("n", ["4"])[0])
            except ValueError:
                n = 4
            _state["generated"] = generate_passphrase(
                n, fields.get("sep", ["-"])[0])
            _state["msg"] = "Passphrase generated (not stored either)."
        self._redirect()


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
                srv.shutdown(); srv.server_close()
            except Exception:
                pass
        _state["servers"] = []
        _state["running"] = False


def is_running():
    return _state["running"]


def page():
    conn = _db()
    count = conn.execute("SELECT COUNT(*) c FROM history").fetchone()["c"]
    conn.close()
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop" if running else "▶ Start"
    return (
        f"<div class='card'><h2>🧬 Breach DNA Lab</h2>"
        f"<p>Dissects a password's patterns (dictionary, leet, years, keyboard walks) and simulates the cheapest crack path.</p>"
        f"<form method='post' action='/module/breachdna/{action}'><button class='btn primary' type='submit'>{label}</button></form>"
        f"<p>Analyses done: <b>{count}</b> · Samples are <b>never stored</b> — history keeps only length, SHA-256, pattern labels and guess estimates.</p>"
        f"<p>Open the full UI: <a class='btn primary' href='http://127.0.0.1:{PORT}/' target='_blank'>Breach DNA Lab UI :{PORT}</a></p></div>"
    )


MODULE = {
    "id": "breachdna",
    "name": "Breach DNA Lab",
    "icon": "🧬",
    "description": "Offline password-pattern lab: see how a cracker dissects a password. Samples are never stored.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
