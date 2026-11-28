"""Number Info Lookup — ফোন নম্বর বিশ্লেষণ (সম্পূর্ণ offline)।

Everything here is derived from the number string itself using
numbering-plan rules: country from the calling code, Bangladesh
operator from the prefix, line type from well-known patterns.
There are NO external API calls and NO personal data — a phone
number alone cannot identify a person, and this tool never tries.
History stores only the MASKED number. Pure stdlib. Port 8919.
"""
import html
import re
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from core.db import connect

PORT = 8919

_state = {"servers": [], "running": False, "msg": "", "last": None}
_lock = threading.Lock()


def _db():
    conn = connect("numberlookup.db")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS lookups ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, masked TEXT, "
        "country TEXT, operator TEXT, line_type TEXT, valid INTEGER, note TEXT)")
    conn.commit()
    return conn


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ------------------------------------------------------- numbering plan
# Calling code -> (country name, min national length, max national length)
# National length = digits AFTER the calling code. Written from the ITU
# numbering plan; lengths are the commonly allocated ranges.
COUNTRIES = {
    "880": ("Bangladesh", 8, 10),
    "91": ("India", 10, 10),
    "1": ("USA / Canada (NANP)", 10, 10),
    "44": ("United Kingdom", 10, 10),
    "92": ("Pakistan", 10, 10),
    "971": ("United Arab Emirates", 9, 9),
    "966": ("Saudi Arabia", 9, 9),
    "60": ("Malaysia", 9, 10),
    "65": ("Singapore", 8, 8),
    "86": ("China", 10, 11),
    "81": ("Japan", 10, 11),
    "61": ("Australia", 9, 9),
    "49": ("Germany", 10, 11),
    "33": ("France", 9, 9),
    "39": ("Italy", 9, 10),
    "34": ("Spain", 9, 9),
    "55": ("Brazil", 10, 11),
    "7": ("Russia / Kazakhstan", 10, 10),
    "90": ("Turkey", 10, 10),
    "82": ("South Korea", 10, 11),
    "62": ("Indonesia", 9, 12),
    "63": ("Philippines", 10, 10),
    "84": ("Vietnam", 9, 9),
    "66": ("Thailand", 9, 9),
    "95": ("Myanmar", 9, 10),
    "94": ("Sri Lanka", 9, 9),
    "977": ("Nepal", 10, 10),
    "975": ("Bhutan", 8, 8),
    "960": ("Maldives", 7, 7),
    "98": ("Iran", 10, 10),
    "964": ("Iraq", 10, 10),
    "965": ("Kuwait", 8, 8),
    "968": ("Oman", 8, 8),
    "974": ("Qatar", 8, 8),
    "973": ("Bahrain", 8, 8),
    "972": ("Israel", 9, 9),
    "20": ("Egypt", 10, 10),
    "27": ("South Africa", 9, 9),
    "234": ("Nigeria", 10, 10),
    "254": ("Kenya", 9, 9),
    "52": ("Mexico", 10, 10),
    "31": ("Netherlands", 9, 9),
    "41": ("Switzerland", 9, 9),
    "46": ("Sweden", 9, 10),
    "47": ("Norway", 8, 8),
    "45": ("Denmark", 8, 8),
    "358": ("Finland", 9, 10),
    "48": ("Poland", 9, 9),
    "380": ("Ukraine", 9, 9),
}

# Bangladesh mobile operator by the first 3 digits of the 11-digit
# national form (01X...). This is the ORIGINAL allocation — with mobile
# number portability the current operator may be different.
BD_OPERATORS = {
    "013": "Grameenphone", "017": "Grameenphone",
    "014": "Banglalink", "019": "Banglalink",
    "016": "Airtel",
    "018": "Robi",
    "015": "Teletalk",
    "011": "Citycell (discontinued — network shut down in 2016)",
}


def _line_type(code, nat):
    """Best-effort line type from well-known patterns only.

    Conservative by design: returns "unknown" unless the pattern is
    widely documented. A prefix can suggest a line type; it can never
    prove who owns the number.
    """
    if code == "91":
        return "mobile" if nat[0] in "6789" else "unknown"
    if code == "44":
        if nat.startswith("7"):
            return "mobile"
        if nat[0] in "12":
            return "landline"
        return "unknown"
    if code == "92":
        return "mobile" if nat.startswith("3") else "unknown"
    if code in ("971", "966"):
        return "mobile" if nat.startswith("5") else "unknown"
    if code == "60":
        return "mobile" if nat.startswith("1") else "unknown"
    if code == "65":
        if nat[0] in "89":
            return "mobile"
        if nat.startswith("6"):
            return "landline"
        return "unknown"
    if code == "86":
        if len(nat) == 11 and nat[0] == "1" and nat[1] in "3456789":
            return "mobile"
        return "unknown"
    if code == "81":
        # E.164 drops the trunk 0: 090-XXXX-XXXX becomes 90XXXXXXXX (10 digits)
        if len(nat) == 10 and nat[:2] in ("70", "80", "90"):
            return "mobile"
        return "unknown"
    if code == "61":
        if nat.startswith("4"):
            return "mobile"
        if nat[0] in "2378":
            return "landline"
        return "unknown"
    if code == "49":
        return "mobile" if nat[:2] in ("15", "16", "17") else "unknown"
    if code == "33":
        return "mobile" if nat[0] in "67" else "unknown"
    if code == "39":
        if len(nat) == 10 and nat.startswith("3"):
            return "mobile"
        if nat.startswith("0"):
            return "landline"
        return "unknown"
    if code == "34":
        if nat[0] in "67":
            return "mobile"
        if nat[0] in "89":
            return "landline"
        return "unknown"
    if code == "55":
        if len(nat) == 11 and nat[2] == "9":
            return "mobile"
        if len(nat) == 10:
            return "landline"
        return "unknown"
    if code == "7":
        return "mobile" if nat[0] in "79" else "unknown"
    if code == "90":
        return "mobile" if nat.startswith("5") else "unknown"
    if code == "82":
        if len(nat) == 11 and nat.startswith("10"):
            return "mobile"
        return "unknown"
    if code == "62":
        return "mobile" if nat.startswith("8") else "unknown"
    if code == "63":
        return "mobile" if nat.startswith("9") else "unknown"
    if code == "84":
        return "mobile" if nat[0] in "35789" else "unknown"
    if code == "66":
        return "mobile" if nat[0] in "689" else "unknown"
    if code == "95":
        return "mobile" if nat.startswith("9") else "unknown"
    if code == "94":
        return "mobile" if nat.startswith("7") else "unknown"
    if code == "977":
        return "mobile" if nat.startswith("98") else "unknown"
    if code == "975":
        return "mobile" if nat[:2] in ("17", "77") else "unknown"
    if code == "960":
        return "mobile" if nat[0] in "79" else "unknown"
    if code == "98":
        return "mobile" if nat.startswith("9") else "unknown"
    if code == "964":
        return "mobile" if nat.startswith("7") else "unknown"
    if code == "965":
        return "mobile" if nat[0] in "569" else "unknown"
    if code == "968":
        return "mobile" if nat[0] in "79" else "unknown"
    if code == "974":
        return "mobile" if nat[0] in "3567" else "unknown"
    if code == "973":
        return "mobile" if nat.startswith("3") else "unknown"
    if code == "972":
        return "mobile" if nat.startswith("5") else "unknown"
    if code == "20":
        return "mobile" if nat.startswith("1") else "unknown"
    if code == "27":
        return "mobile" if nat[0] in "678" else "unknown"
    if code == "234":
        return "mobile" if nat[0] in "789" else "unknown"
    if code == "254":
        return "mobile" if nat[0] in "17" else "unknown"
    if code == "31":
        return "mobile" if nat.startswith("6") else "unknown"
    if code == "41":
        return "mobile" if nat.startswith("7") else "unknown"
    if code == "46":
        return "mobile" if nat.startswith("7") else "unknown"
    if code == "47":
        return "mobile" if nat[0] in "49" else "unknown"
    if code == "358":
        return "mobile" if nat[0] in "45" else "unknown"
    return "unknown"


# ------------------------------------------------------------- analysis
def _clean(raw):
    """Strip spaces/dashes/parentheses; normalise 00 -> +. Returns
    (digits_with_plus_or_None, error_or_None)."""
    s = re.sub(r"[\s\-\(\)\.]", "", str(raw or "").strip())
    if not s:
        return None, "কোনো নম্বর দেওয়া হয়নি। (No number given.)"
    if s.startswith("00"):
        s = "+" + s[2:]
    if s.startswith("+"):
        if not s[1:].isdigit():
            return None, "নম্বরে অঙ্ক ছাড়া অন্য অক্ষর আছে। (Non-digit characters in number.)"
        return s, None
    if not s.isdigit():
        return None, "নম্বরে অঙ্ক ছাড়া অন্য অক্ষর আছে। (Non-digit characters in number.)"
    return s, None


def _detect_code(digits):
    """Longest-prefix match of the ITU calling code."""
    for width in (3, 2, 1):
        code = digits[:width]
        if code in COUNTRIES:
            return code
    return None


def _mask(national_digits):
    """01700000321 -> 017****321 (first 3 + last 3 kept)."""
    d = national_digits
    if len(d) <= 6:
        return d[:1] + "****"
    return d[:3] + "****" + d[-3:]


def _result(**kw):
    base = {"valid": False, "reasons": [], "country": "", "country_code": "",
            "operator": "", "line_type": "unknown", "e164": "",
            "international": "", "national": "", "masked": ""}
    base.update(kw)
    return base


def _analyse_bd(nat):
    """Bangladesh deep analysis. nat = digits after the 880 code,
    OR the full national form starting with 0 (trunk)."""
    reasons = []
    # Normalise to the 0-prefixed national form for rule checks.
    if nat.startswith("0"):
        national_form = nat
        subscriber = nat[1:]  # digits after the trunk 0
    else:
        national_form = "0" + nat
        subscriber = nat

    if national_form.startswith("01"):
        # ---- mobile ----
        if len(national_form) != 11:
            reasons.append(
                f"BD mobile নম্বর 11 digit হয়, এটা {len(national_form)} digit। "
                "(BD mobile numbers are 11 digits.)")
            return _result(reasons=reasons, country="Bangladesh",
                           country_code="880",
                           masked=_mask(national_form))
        prefix = national_form[:3]
        operator = BD_OPERATORS.get(prefix, "")
        third = national_form[2]
        if prefix == "011":
            reasons.append(
                "011 ছিল Citycell-এর prefix — ওই network 2016 সালে বন্ধ হয়ে "
                "গেছে, তাই এই নম্বর এখন সক্রিয় থাকার কথা নয়। "
                "(Citycell shut down in 2016; number cannot be active.)")
            return _result(reasons=reasons, country="Bangladesh",
                           country_code="880", operator=operator,
                           line_type="mobile",
                           masked=_mask(national_form))
        if third not in "3456789" or not operator:
            reasons.append(
                f"{prefix} কোনো বরাদ্দকৃত BD mobile prefix নয় "
                "(বরাদ্দকৃত: 013, 014, 015, 016, 017, 018, 019)। "
                "(Not an allocated BD mobile prefix.)")
            return _result(reasons=reasons, country="Bangladesh",
                           country_code="880",
                           masked=_mask(national_form))
        e164 = "+880" + subscriber
        intl = f"+880 {subscriber[:4]}-{subscriber[4:]}"
        natl = f"{national_form[:5]}-{national_form[5:]}"
        reasons.append("সব নিয়ম মিলেছে: 11 digit, 01 দিয়ে শুরু, "
                       "বরাদ্দকৃত operator prefix। (All BD mobile rules match.)")
        return _result(valid=True, reasons=reasons, country="Bangladesh",
                       country_code="880", operator=operator,
                       line_type="mobile", e164=e164, international=intl,
                       national=natl, masked=_mask(national_form))

    if national_form.startswith("02"):
        # ---- Dhaka landline ----
        if len(national_form) not in (9, 10):
            reasons.append(
                f"Dhaka landline (02) সাধারণত 9–10 digit হয়, এটা "
                f"{len(national_form)} digit। (Dhaka landlines are 9–10 digits.)")
            return _result(reasons=reasons, country="Bangladesh",
                           country_code="880",
                           masked=_mask(national_form))
        e164 = "+880" + subscriber
        intl = f"+880 {subscriber[:1]}-{subscriber[1:]}"
        reasons.append("02 হলো Dhaka-র landline area code। "
                       "(02 is the Dhaka landline area code.)")
        return _result(valid=True, reasons=reasons, country="Bangladesh",
                       country_code="880",
                       operator="Landline (Dhaka) — BTCL / private fixed-line",
                       line_type="landline", e164=e164, international=intl,
                       national=national_form,
                       masked=_mask(national_form))

    reasons.append(
        "এটা চেনা BD pattern নয় — mobile হলে 01X, Dhaka landline হলে 02 "
        "দিয়ে শুরু হতে হয়। (Unknown BD pattern.)")
    return _result(reasons=reasons, country="Bangladesh", country_code="880",
                   masked=_mask(national_form))


def analyse(raw):
    """Analyse one phone number string. Returns a dict — see _result()."""
    cleaned, err = _clean(raw)
    if err:
        return _result(reasons=[err])

    if cleaned.startswith("+"):
        digits = cleaned[1:]
        if len(digits) < 7:
            return _result(reasons=[
                "নম্বরটা খুবই ছোটো — দেশের code-সহ এত ছোটো নম্বর হয় না। "
                "(Too short for an international number.)"])
        code = _detect_code(digits)
        if not code:
            return _result(reasons=[
                "এই calling code-টা চেনা কোনো দেশের নয়। "
                "(Unknown country calling code.)"])
        nat = digits[len(code):]
        if code == "880":
            return _analyse_bd(nat)
        name, mn, mx = COUNTRIES[code]
        if not (mn <= len(nat) <= mx):
            want = f"{mn}" if mn == mx else f"{mn}–{mx}"
            return _result(reasons=[
                f"{name}-এর নম্বর calling code-এর পরে {want} digit হয়, "
                f"এখানে আছে {len(nat)} digit। (Wrong length for {name}.)"],
                country=name, country_code=code, masked=_mask(nat))
        if code == "1" and nat[0] not in "23456789":
            return _result(reasons=[
                "NANP area code 0 বা 1 দিয়ে শুরু হয় না। "
                "(NANP area codes cannot start with 0 or 1.)"],
                country=name, country_code=code, masked=_mask(nat))
        lt = _line_type(code, nat)
        e164 = "+" + digits
        intl = f"+{code} {nat}"
        return _result(valid=True,
                       reasons=[f"{name}-এর দৈর্ঘ্য ও pattern ঠিক আছে। "
                                "(Length and pattern look right.)"],
                       country=name, country_code=code, line_type=lt,
                       e164=e164, international=intl, national=nat,
                       masked=_mask(nat))

    # No '+' — national form. Only Bangladesh national forms are
    # interpreted; anything else needs its country code to be safe.
    digits = cleaned
    if digits.startswith("880") and len(digits) >= 11:
        return _analyse_bd(digits[3:])
    if digits.startswith("0"):
        return _analyse_bd(digits)
    return _result(reasons=[
        "দেশের code ছাড়া এই format-টা নিশ্চিতভাবে চেনা যাচ্ছে না। "
        "বাংলাদেশের নম্বর হলে 01... আকারে, বিদেশি হলে +<code> দিয়ে লিখুন। "
        "(Add a country code, e.g. +880, so the number can be identified.)"])


# -------------------------------------------------------------- history
def save_lookup(res):
    """Store ONLY the masked number + derived results. Never the full
    number — a lookup history must not become a phone book."""
    conn = _db()
    try:
        with conn:
            conn.execute(
                "INSERT INTO lookups (ts, masked, country, operator, line_type, valid, note) "
                "VALUES (?,?,?,?,?,?,?)",
                (_now(), res["masked"], res["country"], res["operator"],
                 res["line_type"], 1 if res["valid"] else 0,
                 res["reasons"][0] if res["reasons"] else ""))
    finally:
        conn.close()


def lookup(raw, save=True):
    res = analyse(raw)
    if save:
        save_lookup(res)
    return res


# ---------------------------------------------------------------- web UI
CSS = "body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;margin:0}main{max-width:760px;margin:0 auto;padding:16px}.card{background:#1e293b;border-radius:12px;padding:16px;margin-bottom:12px}input{padding:8px;width:65%}button{background:#2563eb;color:#fff;border:0;padding:8px 14px;border-radius:8px;cursor:pointer}table{width:100%;border-collapse:collapse}td,th{padding:6px 8px;border-bottom:1px solid #334155;text-align:left;word-break:break-all}a{color:#7dd3fc}.ok{color:#4ade80}.bad{color:#f87171}"

LIMITS_HTML = """<div class='card'><h2>⚠️ সৎ সীমাবদ্ধতা (Honest limits)</h2>
<p><b>Prefix দেখায় আসল (original) operator:</b> নম্বরের প্রথম অঙ্কগুলো বলে দেয়
নম্বরটা প্রথমে কোন operator-এর ছিল। কিন্তু <b>Mobile Number Portability (MNP)</b>
চালু থাকায় মালিক operator বদলালেও নম্বর একই থাকে — তাই বর্তমান operator
আলাদা হতে পারে।</p>
<p><b>নম্বর থেকে মালিকের নাম/ঠিকানা জানা যায় না:</b> কোনো নম্বর বিশ্লেষণ করেই
কার নামে SIM, সে কোথায় থাকে — এসব বের করা সম্ভব নয়। যেসব site/app এমনটা
দাবি করে, সেগুলো হয় মিথ্যা বলে, নয়তো ফাঁস হওয়া (leaked) database ব্যবহার
করে — সেগুলো থেকে দূরে থাকুন।</p>
<p><b>Caller ID spoofing — দেখানো নম্বর মিথ্যা হতে পারে:</b> ফোনে যে নম্বর
ভেসে ওঠে, সেটা পাঠানোর যন্ত্র (PBX/VoIP) নিজে লিখে পাঠায় — network সবসময়
যাচাই করে না। তাই প্রতারকরা ব্যাংক বা পরিচিতের নম্বর নকল করে কল করতে পারে।
<b>রক্ষা:</b> অচেনা দাবি শুনলে কল কেটে নিজে অফিসিয়াল নম্বরে ফোন করে যাচাই
করুন; OTP বা PIN কখনোই কলে বলবেন না।</p>
<p>এই tool সম্পূর্ণ <b>offline</b> — নম্বর কোথাও পাঠানো হয় না, আর history-তে
শুধু masked নম্বর (017****321) সেভ হয়, পুরো নম্বর কখনোই নয়।</p></div>"""


def _result_html(res):
    if res is None:
        return ""
    verdict = ("<span class='ok'>✅ Valid</span>" if res["valid"]
               else "<span class='bad'>❌ Invalid</span>")
    reasons = "<br>".join("• " + html.escape(r) for r in res["reasons"])
    rows = f"<tr><td>Verdict</td><td>{verdict}</td></tr>"
    if res["country"]:
        rows += f"<tr><td>Country</td><td>{html.escape(res['country'])} (+{html.escape(res['country_code'])})</td></tr>"
    if res["operator"]:
        rows += f"<tr><td>Operator (original)</td><td>{html.escape(res['operator'])}</td></tr>"
    rows += f"<tr><td>Line type</td><td>{html.escape(res['line_type'])}</td></tr>"
    if res["e164"]:
        rows += (f"<tr><td>E.164</td><td>{html.escape(res['e164'])}</td></tr>"
                 f"<tr><td>International</td><td>{html.escape(res['international'])}</td></tr>"
                 f"<tr><td>National</td><td>{html.escape(res['national'])}</td></tr>")
    if res["masked"]:
        rows += f"<tr><td>Masked (history-তে এটাই সেভ হয়)</td><td>{html.escape(res['masked'])}</td></tr>"
    return (f"<div class='card'><h2>ফলাফল (Result)</h2>"
            f"<table>{rows}</table><p>{reasons}</p></div>")


def _ui_page():
    conn = _db()
    history = conn.execute(
        "SELECT * FROM lookups ORDER BY id DESC LIMIT 30").fetchall()
    conn.close()
    msg = html.escape(_state.get("msg") or "")
    hrows = "".join(
        f"<tr><td>{html.escape(r['ts'])}</td><td>{html.escape(r['masked'])}</td>"
        f"<td>{html.escape(r['country'] or '')}</td>"
        f"<td>{html.escape(r['operator'] or '')}</td>"
        f"<td>{html.escape(r['line_type'])}</td>"
        f"<td>{'✅' if r['valid'] else '❌'}</td></tr>"
        for r in history)
    body = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><title>Number Info Lookup</title><style>{CSS}</style></head><body><main>
<div class='card'><h2>📱 Number Info Lookup</h2>
<p>যেকোনো ফোন নম্বর দাও — offline-এই জানা যাবে কোন দেশের, বাংলাদেশি হলে কোন operator-এর prefix, mobile নাকি landline, আর নম্বরটা নিয়মমতো valid কিনা। নম্বর কোথাও পাঠানো হয় না।</p>
<p>{msg}</p>
<form method='post' action='/lookup'><input name='number' placeholder='e.g. +880 1700-000000 or 01800-000000'> <button type='submit'>Analyse</button></form>
</div>
{_result_html(_state.get('last'))}
{LIMITS_HTML}
<div class='card'><h2>History (শুধু masked নম্বর)</h2><table><tr><th>Time</th><th>Number</th><th>Country</th><th>Operator</th><th>Type</th><th>Valid</th></tr>{hrows or '<tr><td>No lookups yet</td></tr>'}</table></div>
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
        if path == "/lookup":
            res = lookup(fields.get("number", [""])[0])
            _state["last"] = res
            _state["msg"] = "বিশ্লেষণ শেষ। (Analysis done.)"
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
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        _state["servers"] = []
        _state["running"] = False


def is_running():
    return _state["running"]


def page():
    conn = _db()
    total = conn.execute("SELECT COUNT(*) c FROM lookups").fetchone()["c"]
    last = conn.execute(
        "SELECT * FROM lookups ORDER BY id DESC LIMIT 1").fetchone()
    conn.close()
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop" if running else "▶ Start"
    last_html = "No lookups yet."
    if last:
        verdict = "✅ valid" if last["valid"] else "❌ invalid"
        last_html = (f"{html.escape(last['ts'])} — {html.escape(last['masked'])}: "
                     f"{html.escape(last['country'] or '')} "
                     f"{html.escape(last['operator'] or '')} ({verdict})")
    return (
        f"<div class='card'><h2>📱 Number Info Lookup</h2>"
        f"<p>Offline phone-number analysis — country, BD operator prefix, line type and validity, from the number itself. History keeps only masked numbers.</p>"
        f"<form method='post' action='/module/numberlookup/{action}'><button class='btn primary' type='submit'>{label}</button></form>"
        f"<p>Total lookups: <b>{total}</b></p>"
        f"<p>Last lookup: {last_html}</p>"
        f"<p>Open the full UI: <a class='btn primary' href='http://127.0.0.1:{PORT}/' target='_blank'>Number Lookup UI :{PORT}</a></p></div>"
    )


MODULE = {
    "id": "numberlookup",
    "name": "Number Info Lookup",
    "icon": "📱",
    "description": "Offline phone-number analysis: country, BD operator prefix, line type and validity — no API calls, history stores only masked numbers.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
