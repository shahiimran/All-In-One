"""Scam Message Checker — প্রতারণার মেসেজ পরীক্ষা। Port 8902."""
import html
import importlib.util
import json
import re
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from core.db import connect

PORT = 8902
_state = {"servers": [], "running": False}
_lock = threading.Lock()

def _db():
    conn = connect("scamcheck.db")
    conn.execute("CREATE TABLE IF NOT EXISTS analyses (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, score INTEGER, verdict TEXT, rules TEXT)")
    conn.commit()
    return conn

def _load_linkguard():
    try:
        p = Path(__file__).resolve().parent.parent / "linkguard" / "module.py"
        spec = importlib.util.spec_from_file_location("aio_linkguard_for_scam", p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.analyze_url
    except Exception:
        return None

_LINKGUARD_ANALYZE = _load_linkguard()

def _fallback_url_score(url):
    s = 0
    low = url.lower()
    if "@" in low: s += 25
    if re.search(r"https?://\d+\.\d+\.\d+\.\d+", low): s += 30
    if any(t in low for t in (".xyz", ".top", ".zip", ".click", ".loan")): s += 20
    if low.startswith("http://"): s += 15
    return min(100, s)

# Each rule: (id, name, pattern_regex, score, explanation)
RULES = [
    ("otp_request", "OTP / Code চাওয়া (OTP request)", r"(otp|one[\s-]?time|verification code|ভেরিফিকেশন কোড|কোডটি পাঠান|কোড পাঠান|otp\s*(পাঠান|দিন|share|send|বলুন))", 30, "OTP/code কখনো কারো সাথে share করবেন না — ব্যাংক/বিকাশ কখনো OTP চায় না।"),
    ("pin_request", "PIN / Password চাওয়া (PIN request)", r"(pin|password|পিন|পাসওয়ার্ড|গোপন নম্বর).{0,30}(পাঠান|দিন|send|share|বলুন|জানান)", 30, "PIN/password চাওয়া মানেই প্রতারণা।"),
    ("prize_lottery", "Prize / Lottery জিতেছেন (Prize win)", r"(lottery|লটারি|prize|পুরস্কার জিতেছেন|you (have )?won|congratulations.{0,30}won|জিতেছেন)", 25, "হঠাৎ লটারি/পুরস্কার জেতার খবর প্রায় সবসময় ভুয়া।"),
    ("urgency_en", "জরুরি চাপ — Urgency (EN)", r"(within \d+\s*(hour|minute)|act now|urgent|immediately|expire|last chance)", 15, "তাড়াহুড়া করিয়ে ভুল সিদ্ধান্ত নেওয়ানো হয়।"),
    ("urgency_bn", "জরুরি চাপ — এখনই (Urgency BN)", r"(এখনই|এক্ষুনি|দ্রুত করুন|সময় শেষ|আজই শেষ)", 15, "তাড়াহুড়া করিয়ে ভুল সিদ্ধান্ত নেওয়ানো হয়।"),
    ("account_block_bn", "Account বন্ধের হুমকি (BN)", r"(account বন্ধ|একাউন্ট বন্ধ|বন্ধ হয়ে যাবে|ব্লক হয়ে যাবে|সাসপেন্ড)", 25, "ভয় দেখিয়ে OTP/টাকা নেওয়ার কৌশল।"),
    ("account_block_en", "Account block threat (EN)", r"(account (will be )?(blocked|suspended|closed|deactivated)|verify your account or)", 25, "ভয় দেখিয়ে তথ্য নেওয়ার কৌশল।"),
    ("bkash_impersonation_bn", "বিকাশ অফিসের ভান (bKash impersonation BN)", r"(বিকাশ অফিস থেকে|বিকাশ হেড অফিস|বিকাশ কাস্টমার কেয়ার থেকে|বিকাশ থেকে বলছি)", 30, "বিকাশ অফিস কখনো এভাবে কল/মেসেজ করে OTP চায় না।"),
    ("mobile_banking_impersonation", "Nagad/Rocket impersonation", r"(নগদ অফিস থেকে|রকেট অফিস থেকে|nagad office|bkash office|from bkash|from nagad)", 30, "মোবাইল ব্যাংকিং অফিসের ভান করে প্রতারণা।"),
    ("cashback_lure", "Cashback লোভ (Cashback lure)", r"(cashback|ক্যাশব্যাক|বোনাস পাবেন|free money|ফ্রি টাকা)", 20, "লোভ দেখিয়ে টাকা/তথ্য নেওয়া হয়।"),
    ("refund_lure", "Refund লোভ (Refund lure)", r"(refund|রিফান্ড|টাকা ফেরত পাবেন|claim your refund)", 20, "Refund-এর নামে ফি বা তথ্য নেওয়া হয়।"),
    ("job_task_scam", "Job / Task scam (Telegram task)", r"(telegram.{0,30}(task|job|income)|task job|online task|পার্ট.?টাইম জব)", 25, "Telegram task job প্রায়ই scam — প্রথমে ছোট টাকা দিয়ে পরে বড় টাকা আটকায়।"),
    ("like_money", "Like করে টাকা (Like for money)", r"(like করে টাকা|ভিডিও like|youtube like করে|like দিয়ে আয়|like and earn)", 25, "'Like করে টাকা' — পরিচিত task scam।"),
    ("crypto_doubling", "Crypto doubling", r"(crypto|bitcoin|বিটকয়েন).{0,40}(double|দ্বিগুণ|profit guarantee)|double your money|investment double", 30, "Crypto দ্বিগুণ করার প্রতিশ্রুতি মানেই scam।"),
    ("loan_fee", "Loan approval fee", r"(loan approved|ঋণ অনুমোদন|loan.{0,30}fee|প্রসেসিং ফি.{0,20}আগে|approval fee)", 25, "Loan পেতে আগে ফি চাওয়া scam-এর লক্ষণ।"),
    ("courier_customs_fee", "Courier / Customs fee", r"(courier|কুরিয়ার|customs|কাস্টমস|parcel).{0,40}(fee|ফি|charge|টাকা পাঠান|pay)", 25, "পার্সেল ছাড়াতে ফি চাওয়া পরিচিত প্রতারণা।"),
    ("romance_investment", "Romance / Investment scam", r"(i love you.{0,40}invest|foreign (friend|lover)|investment opportunity|guaranteed profit|নিশ্চিত লাভ)", 20, "ভালোবাসা/বিনিয়োগের নামে টাকা নেওয়া হয়।"),
    ("fake_bank_call", "Fake bank call", r"(bank থেকে বলছি|ব্যাংক থেকে বলছি|from (your )?bank|bank official|ব্যাংকের কর্মকর্তা)", 25, "ব্যাংক কখনো ফোনে গোপন তথ্য চায় না।"),
    ("sim_threat", "SIM registration threat", r"(sim|সিম).{0,30}(বন্ধ|blocked|registration|নিবন্ধন).{0,30}(হয়ে যাবে|করুন|update)|btrc", 20, "SIM বন্ধের ভয় দেখিয়ে তথ্য নেওয়া হয়।"),
    ("electricity_cutoff", "বিদ্যুৎ বিল / লাইন কাটা হুমকি", r"(বিদ্যুৎ.{0,30}(বিল|লাইন কাটা|সংযোগ বিচ্ছিন্ন)|electricity.{0,30}(bill|disconnect|cut off)|পল্লী বিদ্যুৎ)", 20, "বিদ্যুৎ লাইন কাটার ভয় দেখিয়ে বিকাশে টাকা চাওয়া হয়।"),
    ("kyc_update", "KYC / তথ্য update চাওয়া", r"(kyc|তথ্য update|তথ্য আপডেট|update your (information|details)|verify your identity)", 15, "KYC update-এর নামে লিংকে তথ্য চুরি করা হয়।"),
    ("free_recharge", "Free recharge / data offer", r"(free recharge|ফ্রি রিচার্জ|ফ্রি ইন্টারনেট|free \d+\s*gb|বিনামূল্যে.*(এমবি|ডাটা))", 20, "ফ্রি অফারের লিংক প্রায়ই phishing।"),
    ("send_money_first", "আগে টাকা পাঠাতে বলা (Send money first)", r"(আগে.{0,20}টাকা পাঠান|send money first|advance payment|অগ্রিম টাকা|deposit first|প্রথমে.*টাকা দিন)", 25, "আগে টাকা পাঠালে সেটাই হারাবেন।"),
    ("click_link_lure", "সন্দেহজনক লিংকে click করতে বলা", r"(click (here|this link)|লিংকে ক্লিক|এই লিংকে|link-এ click|tap (here|the link))", 15, "অচেনা লিংকে click করলে phishing site-এ যাবেন।"),
]

URL_RE = re.compile(r"https?://[^\s<>'\"\)]+|www\.[^\s<>'\"\)]+", re.IGNORECASE)

def verdict_for(score):
    if score >= 60:
        return "Dangerous (বিপজ্জনক)"
    if score >= 30:
        return "Suspicious (সন্দেহজনক)"
    return "Safe-ish (মোটামুটি নিরাপদ)"

def analyze_message(text):
    text = text or ""
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    if not lines and text.strip():
        lines = [text.strip()]
    flags = []  # per-line
    matched_rules = []
    total_rule_score = 0
    seen_rules = set()
    for line in lines:
        for rid, rname, pat, rscore, expl in RULES:
            if re.search(pat, line, re.IGNORECASE):
                flags.append({"line": line, "rule": rname, "rule_id": rid, "explanation": expl, "points": rscore})
                if rid not in seen_rules:
                    seen_rules.add(rid)
                    matched_rules.append(rname)
                    total_rule_score += rscore
    # URLs
    urls = URL_RE.findall(text)
    url_results = []
    url_bonus = 0
    for u in urls:
        if _LINKGUARD_ANALYZE is not None:
            try:
                r = _LINKGUARD_ANALYZE(u)
                uscore = r.get("score", 0)
            except Exception:
                uscore = _fallback_url_score(u)
                r = {"url": u, "score": uscore, "verdict": verdict_for(uscore)}
        else:
            uscore = _fallback_url_score(u)
            r = {"url": u, "score": uscore, "verdict": verdict_for(uscore)}
        url_results.append(r)
        contrib = uscore // 3
        url_bonus += contrib
        if uscore >= 30:
            flags.append({"line": u, "rule": "Suspicious URL / সন্দেহজনক লিংক", "rule_id": "url_risk", "explanation": f"এই লিংকের risk score {uscore}/100 — click করার আগে যাচাই করুন।", "points": contrib})
            if "Suspicious URL" not in matched_rules:
                matched_rules.append("Suspicious URL")
    score = max(0, min(100, total_rule_score + url_bonus))
    # If many distinct rules, ensure high
    verdict = verdict_for(score)
    # Log privacy-friendly: no full text
    try:
        conn = _db()
        with conn:
            conn.execute("INSERT INTO analyses (ts, score, verdict, rules) VALUES (?,?,?,?)",
                         (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), score, verdict, json.dumps(matched_rules, ensure_ascii=False)))
        conn.close()
    except Exception:
        pass
    return {"score": score, "verdict": verdict, "flags": flags, "matched_rules": matched_rules, "urls": url_results}

CSS = "body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:20px} .box{max-width:760px;margin:auto;background:#1e293b;padding:24px;border-radius:12px} textarea{width:100%;padding:10px;box-sizing:border-box} button{padding:10px 18px;background:#2563eb;color:#fff;border:0;border-radius:6px;cursor:pointer} a{color:#93c5fd} .safe{color:#4ade80}.sus{color:#facc15}.danger{color:#f87171} li{margin:8px 0} code{word-break:break-all}"
FORM_PAGE = """<!DOCTYPE html><html><head><meta charset='utf-8'><title>ScamCheck</title><style>__CSS__</style></head><body><div class='box'><h1>🚨 Scam Message Checker</h1><p>সন্দেহজনক মেসেজ paste করুন — Paste a suspicious message (Bengali or English).</p><form method='POST' action='/check'><textarea name='message' rows='8' placeholder='এখানে মেসেজ paste করুন...'></textarea><br><br><button type='submit'>Check Message / মেসেজ পরীক্ষা করুন</button></form><p>Note: পুরো মেসেজ save করা হয় না — only score + rule names are logged.</p></div></body></html>"""

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def _send(self, body, code=200):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def do_GET(self):
        self._send(FORM_PAGE.replace("__CSS__", CSS))
    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = 0
        raw = self.rfile.read(length).decode("utf-8", "replace")
        fields = parse_qs(raw)
        msg = fields.get("message", [""])[0]
        result = analyze_message(msg)
        cls = "safe" if result["score"] < 30 else ("sus" if result["score"] < 60 else "danger")
        flags_html = "".join(f"<li><b>{html.escape(f['rule'])}</b> (+{f['points']})<br><code>{html.escape(f['line'])}</code><br>{html.escape(f['explanation'])}</li>" for f in result["flags"]) or "<li>কোনো scam pattern পাওয়া যায়নি — No scam patterns found</li>"
        urls_html = "".join(f"<li><code>{html.escape(str(u.get('url','')))}</code> — {u.get('score',0)}/100 {html.escape(str(u.get('verdict','')))}</li>" for u in result["urls"]) or "<li>No URLs found</li>"
        body = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><title>ScamCheck Result</title><style>{CSS}</style></head><body><div class='box'><h1>🚨 Result / ফলাফল</h1><h2 class='{cls}'>Score: {result['score']}/100 — {html.escape(result['verdict'])}</h2><h3>Flags / সতর্কতা</h3><ul>{flags_html}</ul><h3>URLs in message</h3><ul>{urls_html}</ul><p><a href='/'>← আবার পরীক্ষা করুন / Check another</a></p></div></body></html>"""
        self._send(body)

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
    rows_data = conn.execute("SELECT ts, score, verdict, rules FROM analyses ORDER BY id DESC LIMIT 10").fetchall()
    conn.close()
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop" if running else "▶ Start"
    rows = "".join(f"<tr><td>{html.escape(r['ts'])}</td><td>{r['score']}</td><td>{html.escape(r['verdict'])}</td><td>{html.escape(r['rules'] or '')}</td></tr>" for r in rows_data) or "<tr><td colspan='4'>No analyses yet.</td></tr>"
    return (f"<div class='card'><h2>🚨 Scam Message Checker</h2><p>প্রতারণার মেসেজ পরীক্ষা করুন। Tool runs on its own port <code>{PORT}</code>. Full message text is NOT stored.</p>"
            f"<form method='post' action='/module/scamcheck/{action}'><button class='btn primary' type='submit'>{label}</button></form> "
            f"<p><a href='http://127.0.0.1:{PORT}/' target='_blank'>🔗 Open ScamCheck Tool (:{PORT})</a></p></div>"
            f"<div class='card'><h2>🕵️ Recent analyses</h2><table><tr><th>Time</th><th>Score</th><th>Verdict</th><th>Rules</th></tr>{rows}</table></div>")

MODULE = {"id": "scamcheck", "name": "Scam Message Checker", "icon": "🚨", "description": "Paste a suspicious message and check it for scam patterns.", "start": start, "stop": stop, "is_running": is_running, "page": page}
