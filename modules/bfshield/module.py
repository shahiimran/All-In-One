"""Brute Force Shield — brute-force আক্রমণের বিরুদ্ধে প্রতিরক্ষা শেখা।

A DEFENSE and teaching tool. It shows how real systems protect login
pages against brute-force attacks, in three connected parts:

    1. Live attack monitor — reads the Honeypot Trap's event log
       (data/honeypot.db) and raises a "brute force in progress"
       alert when one IP fires a burst of login attempts inside a
       short sliding window. A built-in DEMO scenario (fictional
       TEST-NET IPs) is included for when the real log is quiet.
    2. Protected demo login — a throwaway teaching login
       (user "demo", password shown on the page — NOT a real account)
       guarded by the shield: per-IP and per-account failure
       counters, a progressive delay after every failure, and a
       temporary lockout after too many failures. The shield can be
       switched OFF to feel the difference.
    3. Self-attack simulator — fires a small dictionary of fictional
       wrong passwords at the demo login from localhost, then reports
       how the defense behaved. You attack your own demo page to
       watch the shield work.

Everything is logged to data/bfshield.db. Pure stdlib. Port 8922.
"""
import html
import json
import sqlite3
import threading
import time
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from core.db import connect, data_path

PORT = 8922

# The demo account. This is a local teaching demo — the password is
# printed on the page on purpose. It protects nothing real.
DEMO_USER = "demo"
DEMO_PASS = "ShieldDemo#2026"

# Monitor: an IP with >= BURST_THRESHOLD login attempts inside any
# WINDOW_MINUTES-wide sliding window counts as a brute-force burst.
WINDOW_MINUTES = 5
BURST_THRESHOLD = 10

# Shield defaults (tunable from the UI, stored in bfshield.db).
DEFAULTS = {
    "max_fails": 5,          # failures before lockout
    "lockout_seconds": 60,   # how long a lockout lasts
    "base_delay": 0.25,      # first failure delay (seconds)
    "max_delay": 8.0,        # delay cap (seconds)
}

# Fictional common-password dictionary used by the simulator. None of
# these is the demo password — every one must fail.
DICTIONARY = [
    "123456", "password", "123456789", "qwerty", "letmein", "admin123",
    "iloveyou", "football", "monkey", "dragon", "sunshine", "master",
]

_state = {
    "servers": [], "running": False,
    "shield_on": True,          # the demo login starts protected
    "source": "live",           # monitor source: "live" | "demo"
    "msg": "", "last_login": None, "last_sim": None,
}
_lock = threading.Lock()


def _now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------- storage
def _db():
    conn = connect("bfshield.db")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS attempts ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, epoch REAL,"
        " ip TEXT, username TEXT, outcome TEXT, mode TEXT,"
        " delay_ms INTEGER)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS counters ("
        " key TEXT PRIMARY KEY, fails INTEGER, locked_until REAL)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS settings ("
        " key TEXT PRIMARY KEY, value TEXT)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS sim_runs ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, mode TEXT,"
        " attempts INTEGER, blocked INTEGER, total_ms INTEGER,"
        " detail TEXT)")
    conn.commit()
    return conn


def _cfg():
    """Shield configuration: stored values over DEFAULTS."""
    cfg = dict(DEFAULTS)
    try:
        conn = _db()
        for row in conn.execute("SELECT key, value FROM settings"):
            if row["key"] in cfg:
                try:
                    cfg[row["key"]] = float(row["value"])
                except ValueError:
                    pass
        conn.close()
    except Exception:
        pass
    cfg["max_fails"] = int(cfg["max_fails"])
    cfg["lockout_seconds"] = int(cfg["lockout_seconds"])
    return cfg


def _set_cfg(key, value):
    conn = _db()
    with conn:
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
            (key, str(value)))
    conn.close()


def _log_attempt(ip, username, outcome, mode, delay_s):
    try:
        conn = _db()
        with conn:
            conn.execute(
                "INSERT INTO attempts (ts, epoch, ip, username, outcome,"
                " mode, delay_ms) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (_now_str(), time.time(), ip, username, outcome, mode,
                 int(delay_s * 1000)))
        conn.close()
    except Exception:
        pass  # logging must never break the login path


# ------------------------------------------------------- shield counters
def _counter(conn, key):
    row = conn.execute(
        "SELECT fails, locked_until FROM counters WHERE key = ?",
        (key,)).fetchone()
    if row is None:
        return 0, 0.0
    return row["fails"] or 0, row["locked_until"] or 0.0


def _counter_save(conn, key, fails, locked_until):
    conn.execute(
        "INSERT OR REPLACE INTO counters (key, fails, locked_until)"
        " VALUES (?, ?, ?)", (key, fails, locked_until))


def lockout_status(ip, username):
    """Seconds of lockout remaining for this ip/account (0 = free)."""
    now = time.time()
    conn = _db()
    remain = 0.0
    for key in (f"ip:{ip}", f"acct:{username}"):
        _, until = _counter(conn, key)
        remain = max(remain, until - now)
    conn.close()
    return max(0.0, remain)


def reset_counters():
    conn = _db()
    with conn:
        conn.execute("DELETE FROM counters")
    conn.close()


# ------------------------------------------------------------ shield core
def attempt_login(ip, username, password):
    """One login attempt against the demo account, through the shield.

    Returns a dict: outcome ("success" | "fail" | "locked"),
    delay_s (seconds the response was held back), lockout_triggered
    (True when this failure started a lockout), remain_s (lockout
    seconds left, when outcome == "locked").
    """
    mode = "on" if _state["shield_on"] else "off"
    now = time.time()

    if mode == "on":
        remain = lockout_status(ip, username)
        if remain > 0:
            _log_attempt(ip, username, "locked", mode, 0.0)
            return {"outcome": "locked", "delay_s": 0.0,
                    "lockout_triggered": False, "remain_s": remain}

    if username == DEMO_USER and password == DEMO_PASS:
        if mode == "on":
            with _lock:
                conn = _db()
                with conn:
                    _counter_save(conn, f"ip:{ip}", 0, 0.0)
                    _counter_save(conn, f"acct:{username}", 0, 0.0)
                conn.close()
        _log_attempt(ip, username, "success", mode, 0.0)
        return {"outcome": "success", "delay_s": 0.0,
                "lockout_triggered": False, "remain_s": 0.0}

    # ---- wrong credentials
    if mode == "off":
        _log_attempt(ip, username, "fail", mode, 0.0)
        return {"outcome": "fail", "delay_s": 0.0,
                "lockout_triggered": False, "remain_s": 0.0}

    cfg = _cfg()
    delay = 0.0
    triggered = False
    with _lock:
        conn = _db()
        keys = (f"ip:{ip}", f"acct:{username}")
        fails = 0
        for key in keys:
            f, _ = _counter(conn, key)
            fails = max(fails, f + 1)
        # Progressive delay: base, 2x base, 4x base, ... capped.
        delay = min(cfg["base_delay"] * (2 ** (fails - 1)),
                    cfg["max_delay"])
        with conn:
            if fails >= cfg["max_fails"]:
                # The lockout clock starts when this (delayed)
                # response goes out, not when the attempt arrived.
                until = now + delay + cfg["lockout_seconds"]
                for key in keys:
                    _counter_save(conn, key, 0, until)
                triggered = True
            else:
                for key in keys:
                    _counter_save(conn, key, fails, 0.0)
        conn.close()
    if delay > 0:
        time.sleep(delay)  # the tarpit: make the attacker wait
    _log_attempt(ip, username, "fail", mode, delay)
    return {"outcome": "fail", "delay_s": delay,
            "lockout_triggered": triggered, "remain_s": 0.0}


# ------------------------------------------------- honeypot log monitor
def _read_honeypot_events(path):
    """login_attempt rows from a honeypot-schema DB (read-only)."""
    if not path.exists():
        return []
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT ts, ip, port, detail FROM events"
            " WHERE type = 'login_attempt' ORDER BY ts").fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception:
        return []


def seed_demo_honeypot():
    """(Re)build the DEMO fixture: a fictional honeypot log with one
    brute-force burst (203.0.113.99 — TEST-NET-3, documentation range)
    plus sparse, harmless-looking attempts that must NOT alert."""
    path = data_path("bfshield_demo_honeypot.db")
    conn = sqlite3.connect(str(path))
    with conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS events ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " ts TEXT, ip TEXT, port INTEGER, type TEXT, detail TEXT)")
        conn.execute("DELETE FROM events")
        now = datetime.now()
        rows = []
        # The burst: 15 attempts in ~2.5 minutes across 3 fake services.
        services = [(2222, "ssh", "root"), (8081, "http", "admin"),
                    (2323, "telnet", "root")]
        for i in range(15):
            port, svc, user = services[i % 3]
            ts = now - timedelta(minutes=20) + timedelta(seconds=i * 10)
            rows.append((ts.strftime("%Y-%m-%d %H:%M:%S"),
                         "203.0.113.99", port, "login_attempt",
                         json.dumps({"service": svc, "username": user,
                                     "password": f"demo-guess-{i}"})))
        # Sparse attempts from another IP: 3 tries spread over hours.
        for hours, mins in ((5, 0), (3, 30), (0, 45)):
            ts = now - timedelta(hours=hours, minutes=mins)
            rows.append((ts.strftime("%Y-%m-%d %H:%M:%S"),
                         "198.51.100.23", 8081, "login_attempt",
                         json.dumps({"service": "http", "username": "guest",
                                     "password": "demo-guess"})))
        # A slow scanner: 4 attempts over 2 hours — under the window.
        for mins in (120, 80, 40, 5):
            ts = now - timedelta(minutes=mins)
            rows.append((ts.strftime("%Y-%m-%d %H:%M:%S"),
                         "192.0.2.55", 2222, "login_attempt",
                         json.dumps({"service": "ssh", "username": "pi",
                                     "password": "demo-guess"})))
        conn.executemany(
            "INSERT INTO events (ts, ip, port, type, detail)"
            " VALUES (?, ?, ?, ?, ?)", rows)
    conn.close()
    return path


def analyze_events(events):
    """Group login attempts per IP and find sliding-window bursts.

    Returns a list of per-IP dicts (worst first): ip, total attempts,
    max attempts inside any WINDOW_MINUTES window, ports, services,
    first/last seen, alert (bool).
    """
    per_ip = {}
    for ev in events:
        try:
            when = datetime.strptime(ev["ts"], "%Y-%m-%d %H:%M:%S")
        except (ValueError, TypeError):
            continue
        slot = per_ip.setdefault(ev["ip"], {
            "ip": ev["ip"], "times": [], "ports": set(),
            "services": set(), "first": ev["ts"], "last": ev["ts"]})
        slot["times"].append(when)
        slot["ports"].add(ev["port"])
        try:
            detail = json.loads(ev["detail"] or "{}")
            if detail.get("service"):
                slot["services"].add(detail["service"])
        except (ValueError, TypeError):
            pass
        slot["first"] = min(slot["first"], ev["ts"])
        slot["last"] = max(slot["last"], ev["ts"])

    report = []
    window = timedelta(minutes=WINDOW_MINUTES)
    for slot in per_ip.values():
        times = sorted(slot["times"])
        best = 0
        j = 0
        for i, t in enumerate(times):
            while times[i] - times[j] > window:
                j += 1
            best = max(best, i - j + 1)
        report.append({
            "ip": slot["ip"], "total": len(times), "max_window": best,
            "ports": sorted(slot["ports"]),
            "services": sorted(slot["services"]),
            "first": slot["first"], "last": slot["last"],
            "alert": best >= BURST_THRESHOLD,
        })
    report.sort(key=lambda r: (-r["max_window"], -r["total"]))
    return report


def monitor_report(source):
    """(rows, is_demo, total_attempts) for the chosen log source."""
    if source == "demo":
        path = data_path("bfshield_demo_honeypot.db")
        if not path.exists():
            seed_demo_honeypot()
        events = _read_honeypot_events(path)
        return analyze_events(events), True, len(events)
    events = _read_honeypot_events(data_path("honeypot.db"))
    return analyze_events(events), False, len(events)


# ------------------------------------------------------- self-attack sim
def run_simulation():
    """Fire the fictional dictionary at the demo login (localhost)
    through the exact same code path as the login form, then report
    how the shield behaved."""
    mode = "on" if _state["shield_on"] else "off"
    started = time.time()
    steps = []
    for pw in DICTIONARY:
        t0 = time.time()
        res = attempt_login("127.0.0.1", DEMO_USER, pw)
        steps.append({
            "password": pw, "outcome": res["outcome"],
            "delay_s": res["delay_s"],
            "lockout_triggered": res["lockout_triggered"],
            "elapsed_s": round(time.time() - t0, 3),
        })
    total = time.time() - started
    blocked = sum(1 for s in steps if s["outcome"] == "locked")
    checked = sum(1 for s in steps if s["outcome"] != "locked")
    succeeded = sum(1 for s in steps if s["outcome"] == "success")
    first_lock = next((i + 1 for i, s in enumerate(steps)
                       if s["lockout_triggered"]), None)
    report = {
        "mode": mode, "attempts": len(steps), "checked": checked,
        "blocked": blocked, "succeeded": succeeded,
        "first_lock_at": first_lock, "total_s": round(total, 2),
        "steps": steps,
    }
    try:
        conn = _db()
        with conn:
            conn.execute(
                "INSERT INTO sim_runs (ts, mode, attempts, blocked,"
                " total_ms, detail) VALUES (?, ?, ?, ?, ?, ?)",
                (_now_str(), mode, len(steps), blocked,
                 int(total * 1000), json.dumps(report)))
        conn.close()
    except Exception:
        pass
    _state["last_sim"] = report
    return report


# ------------------------------------------------------------------- UI
_HEAD = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Brute Force Shield</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;
margin:0;padding:16px}
.card{background:#1e293b;border-radius:10px;padding:18px;margin:0 auto 16px;
max-width:860px}
h1{font-size:22px} h2{font-size:18px;margin-top:0}
input,button{padding:9px;margin:4px 0;border-radius:6px;border:1px solid #475569}
input{background:#0f172a;color:#e2e8f0}
button{background:#2563eb;color:#fff;border:0;cursor:pointer}
button.warn{background:#b45309} button.grey{background:#475569}
table{border-collapse:collapse;width:100%;font-size:14px}
td,th{border-bottom:1px solid #334155;padding:6px 8px;text-align:left}
.alert{background:#7f1d1d;border:1px solid #ef4444;border-radius:8px;
padding:12px;margin:10px 0}
.ok{color:#4ade80}.bad{color:#f87171}.dim{color:#94a3b8}
code{background:#0f172a;padding:1px 5px;border-radius:4px}
.stat{display:inline-block;background:#0f172a;border-radius:8px;
padding:8px 14px;margin:4px 8px 4px 0}.stat b{display:block;font-size:20px}
</style></head><body>"""

LESSONS = [
    ("Brute force vs credential stuffing",
     "Brute force tries many passwords against ONE account. Credential "
     "stuffing replays username+password pairs leaked from OTHER sites "
     "— which is why reusing passwords is so dangerous. Password "
     "spraying tries ONE common password against MANY accounts, staying "
     "under per-account limits.",
     "Brute force একটা account-এ অনেক password চেষ্টা করে। Credential "
     "stuffing অন্য site থেকে ফাঁস হওয়া password জোড়া চালায় — তাই একই "
     "password সব জায়গায় ব্যবহার করা বিপজ্জনক।"),
    ("Why rate limiting + lockout works",
     "Guessing is a numbers game: a million passwords at full speed "
     "takes minutes. Add a progressive delay and a lockout after 5 "
     "failures and the same attack needs years — the math, not the "
     "password, is what saves you. Try the simulator above, OFF vs ON.",
     "অনুমান হলো সংখ্যার খেলা — পুরো গতিতে দশ লাখ password মিনিটে শেষ। "
     "কিন্তু delay আর ৫ বার ব্যর্থতায় lockout থাকলে একই আক্রমণে বছর "
     "লেগে যায়। উপরে simulator-এ OFF আর ON চালিয়ে পার্থক্য দেখো।"),
    ("The lockout trade-off",
     "Lockouts can be abused: an attacker who knows your username can "
     "keep locking YOU out (a denial of service). Real systems balance "
     "per-IP and per-account counters, add CAPTCHAs, and unlock via "
     "email — exactly why this shield tracks both IP and account.",
     "Lockout-এর অপব্যবহারও হয় — আক্রমণকারী ইচ্ছে করে তোমাকেই lock "
     "করে রাখতে পারে। তাই আসল system IP ও account দুটোই গোনে, CAPTCHA "
     "দেয় — এই shield-ও ঠিক তাই করে।"),
    ("MFA beats all of this",
     "Rate limits slow guessing down; multi-factor authentication "
     "makes a guessed password useless on its own. If a service offers "
     "an authenticator app or passkey, turn it on — it is the single "
     "strongest defense on this page.",
     "Rate limit আক্রমণ ধীর করে; MFA অনুমান করা password-কেই অকেজো করে "
     "দেয়। যেখানে authenticator app বা passkey আছে, চালু করো — এটাই "
     "সবচেয়ে শক্তিশালী প্রতিরক্ষা।"),
    ("The fail2ban idea",
     "fail2ban watches server logs, counts failures per IP, and bans "
     "the IP at the firewall once it crosses a threshold. This page is "
     "that idea in two halves: the monitor above watches the Honeypot "
     "log, and the shield is the ban/delay half, for a login page.",
     "fail2ban log পর্যবেক্ষণ করে, IP প্রতি ব্যর্থতা গুনে সীমা পেরোলে "
     "firewall-এ ban করে। এই page-এ সেই ধারণাটাই দুই ভাগে আছে — উপরের "
     "monitor log দেখে, shield হলো ban/delay-এর অংশ।"),
    ("How the Honeypot connects",
     "The Honeypot Trap records real login attempts against fake "
     "services. The monitor reads that same log: one IP suddenly "
     "trying dozens of passwords in minutes is the fingerprint of a "
     "brute-force run — and the alert you would act on.",
     "Honeypot Trap ভুয়া service-এ আসল login চেষ্টাগুলো log করে। "
     "Monitor সেই log-ই পড়ে — একটা IP মিনিটের মধ্যে ডজন ডজন password "
     "চালালেই সেটা brute-force-এর ছাপ, আর সেটাই alert।"),
]


def _monitor_html():
    rows, is_demo, total = monitor_report(_state["source"])
    src_label = ("DEMO scenario (fictional TEST-NET data)" if is_demo
                 else "Live Honeypot log (data/honeypot.db)")
    alerts = [r for r in rows if r["alert"]]
    parts = [
        "<div class='card'><h2>📡 Live attack monitor</h2>",
        f"<p>Source: <b>{src_label}</b> — {total} login attempts "
        f"analysed. Alert rule: ≥{BURST_THRESHOLD} attempts from one "
        f"IP inside any {WINDOW_MINUTES}-minute window.</p>",
        "<form method='post' action='/source'>"
        "<button class='grey' name='src' value='live' type='submit'>"
        "Live honeypot log</button> "
        "<button class='grey' name='src' value='demo' type='submit'>"
        "Demo scenario</button></form>",
        "<form method='post' action='/seed'>"
        "<button class='grey' type='submit'>↻ Rebuild demo scenario"
        "</button></form>",
    ]
    for r in alerts:
        parts.append(
            "<div class='alert'>🚨 <b>BRUTE FORCE IN PROGRESS</b> — "
            f"IP <code>{html.escape(r['ip'])}</code> fired "
            f"<b>{r['max_window']} attempts in {WINDOW_MINUTES} "
            f"minutes</b> ({r['total']} total) at services "
            f"{html.escape(', '.join(r['services']) or '?')} on ports "
            f"{html.escape(', '.join(str(p) for p in r['ports']))}. "
            f"First seen {html.escape(r['first'])}, last seen "
            f"{html.escape(r['last'])}.</div>")
    if not alerts:
        parts.append("<p class='ok'>✅ No brute-force burst detected "
                     "in this log.</p>")
    if rows:
        parts.append(
            "<table><tr><th>IP</th><th>Attempts</th>"
            f"<th>Max in {WINDOW_MINUTES} min</th><th>Ports</th>"
            "<th>Services</th><th>Verdict</th></tr>")
        for r in rows:
            verdict = ("<span class='bad'>🚨 brute force</span>"
                       if r["alert"] else "<span class='ok'>normal</span>")
            parts.append(
                f"<tr><td><code>{html.escape(r['ip'])}</code></td>"
                f"<td>{r['total']}</td><td>{r['max_window']}</td>"
                f"<td>{html.escape(', '.join(str(p) for p in r['ports']))}"
                f"</td><td>{html.escape(', '.join(r['services']))}</td>"
                f"<td>{verdict}</td></tr>")
        parts.append("</table>")
    else:
        parts.append("<p class='dim'>No login attempts in this log "
                     "yet — start the Honeypot Trap and let it collect "
                     "some, or open the demo scenario.</p>")
    parts.append("</div>")
    return "".join(parts)


def _sim_html():
    rep = _state["last_sim"]
    if not rep:
        return ""
    rows = ""
    for i, s in enumerate(rep["steps"], 1):
        mark = {"success": "✅", "fail": "❌", "locked": "🔒"}[s["outcome"]]
        note = " ⛔ lockout started" if s["lockout_triggered"] else ""
        rows += (f"<tr><td>{i}</td><td><code>{html.escape(s['password'])}"
                 f"</code></td><td>{mark} {s['outcome']}{note}</td>"
                 f"<td>{s['delay_s']:.2f}s</td><td>{s['elapsed_s']:.2f}s"
                 f"</td></tr>")
    lock_txt = (f"attempt #{rep['first_lock_at']}"
                if rep["first_lock_at"] else "never")
    return (
        "<div class='card'><h2>📋 Last simulation — shield "
        f"{rep['mode'].upper()}</h2>"
        f"<span class='stat'>Attempts<b>{rep['attempts']}</b></span>"
        f"<span class='stat'>Reached password check<b>{rep['checked']}"
        f"</b></span>"
        f"<span class='stat'>Blocked by lockout<b>{rep['blocked']}</b>"
        f"</span>"
        f"<span class='stat'>Got in<b>{rep['succeeded']}</b></span>"
        f"<span class='stat'>Total time<b>{rep['total_s']}s</b></span>"
        f"<p>Lockout kicked in at: <b>{lock_txt}</b></p>"
        f"<table><tr><th>#</th><th>Password tried</th><th>Result</th>"
        f"<th>Shield delay</th><th>Took</th></tr>{rows}</table></div>")


def _ui_page():
    cfg = _cfg()
    on = _state["shield_on"]
    remain = lockout_status("127.0.0.1", DEMO_USER)
    conn = _db()
    counts = {r["outcome"]: r["c"] for r in conn.execute(
        "SELECT outcome, COUNT(*) c FROM attempts GROUP BY outcome")}
    recent = conn.execute(
        "SELECT ts, ip, username, outcome, mode, delay_ms FROM attempts"
        " ORDER BY id DESC LIMIT 12").fetchall()
    conn.close()

    parts = [_HEAD, "<div class='card'><h1>🛡️ Brute Force Shield</h1>",
             "<p>How systems defend login pages against brute-force "
             "attacks — watch it, then attack your own demo login and "
             "watch the shield push back.</p>"]
    if _state["msg"]:
        parts.append(f"<p class='ok'>{html.escape(_state['msg'])}</p>")

    # ---- shield toggle + demo login
    state_txt = ("<span class='ok'><b>ON</b> — delays + lockout active"
                 "</span>" if on else
                 "<span class='bad'><b>OFF</b> — no protection at all"
                 "</span>")
    lock_txt = (f" <span class='bad'>🔒 localhost/demo is locked for "
                f"{remain:.0f}s more.</span>" if remain > 0 else "")
    parts.append(
        "<h2>🔐 Protected demo login</h2>"
        f"<p>Shield: {state_txt}{lock_txt}</p>"
        "<form method='post' action='/toggle'>"
        f"<button class='{'grey' if on else 'warn'}' type='submit'>"
        f"{'Turn shield OFF' if on else 'Turn shield ON'}</button></form>"
        f"<p class='dim'>Demo account — user <code>{DEMO_USER}</code>, "
        f"password <code>{DEMO_PASS}</code> (a teaching demo, printed "
        "on purpose; it guards nothing real).</p>"
        "<form method='post' action='/login'>"
        "<input name='username' placeholder='Username' "
        f"value='{DEMO_USER}'> "
        "<input name='password' type='password' placeholder='Password'> "
        "<button type='submit'>Sign in</button></form>")
    if _state["last_login"]:
        parts.append(f"<p>{_state['last_login']}</p>")
    parts.append(
        f"<p class='dim'>Settings: lockout after <b>{cfg['max_fails']}"
        f"</b> failures, for <b>{cfg['lockout_seconds']}s</b>; delay "
        f"starts at {cfg['base_delay']}s and doubles, capped at "
        f"{cfg['max_delay']}s. Attempts so far — ✅ "
        f"{counts.get('success', 0)} · ❌ {counts.get('fail', 0)} · "
        f"🔒 {counts.get('locked', 0)}</p>"
        "<form method='post' action='/settings'>"
        "Max failures <input name='max_fails' size='3' "
        f"value='{cfg['max_fails']}'> "
        "Lockout seconds <input name='lockout_seconds' size='4' "
        f"value='{cfg['lockout_seconds']}'> "
        "<button class='grey' type='submit'>Save settings</button> "
        "</form>"
        "<form method='post' action='/reset'>"
        "<button class='grey' type='submit'>Reset counters / unlock"
        "</button></form></div>")

    # ---- simulator
    parts.append(
        "<div class='card'><h2>⚔️ Self-attack simulator</h2>"
        f"<p>Fires {len(DICTIONARY)} fictional common passwords at the "
        "demo login from localhost, through the same code the form "
        "uses. Run it with the shield OFF, then ON, and compare.</p>"
        "<form method='post' action='/simulate'>"
        "<button class='warn' type='submit'>▶ Run dictionary attack"
        "</button></form></div>")
    parts.append(_sim_html())

    # ---- monitor
    parts.append(_monitor_html())

    # ---- lessons
    parts.append("<div class='card'><h2>📚 Lessons</h2>")
    for title, en, bn in LESSONS:
        parts.append(f"<h3>{html.escape(title)}</h3><p>{en}</p>"
                     f"<p class='dim'>{bn}</p>")
    parts.append("</div>")

    # ---- recent attempts
    if recent:
        rows = "".join(
            f"<tr><td>{html.escape(r['ts'])}</td>"
            f"<td><code>{html.escape(r['ip'])}</code></td>"
            f"<td>{html.escape(r['username'])}</td>"
            f"<td>{html.escape(r['outcome'])}</td>"
            f"<td>{html.escape(r['mode'])}</td>"
            f"<td>{r['delay_ms']} ms</td></tr>" for r in recent)
        parts.append(
            "<div class='card'><h2>🧾 Latest demo-login attempts</h2>"
            "<table><tr><th>Time</th><th>IP</th><th>User</th>"
            f"<th>Result</th><th>Shield</th><th>Delay</th></tr>"
            f"{rows}</table></div>")
    parts.append("</body></html>")
    return "".join(parts)


# -------------------------------------------------------------- HTTP UI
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
        ip = self.client_address[0]
        if path == "/toggle":
            _state["shield_on"] = not _state["shield_on"]
            _state["msg"] = ("Shield ON — delays and lockout active."
                             if _state["shield_on"] else
                             "Shield OFF — the demo login is unprotected.")
        elif path == "/login":
            user = fields.get("username", [""])[0]
            pw = fields.get("password", [""])[0]
            t0 = time.time()
            res = attempt_login(ip, user, pw)
            took = time.time() - t0
            if res["outcome"] == "success":
                _state["last_login"] = (
                    "<span class='ok'>✅ Welcome, demo! Login "
                    f"succeeded in {took:.2f}s.</span>")
            elif res["outcome"] == "locked":
                _state["last_login"] = (
                    "<span class='bad'>🔒 Locked out — try again in "
                    f"{res['remain_s']:.0f}s. The shield refused to "
                    "even check that password.</span>")
            else:
                extra = (" ⛔ That failure started a lockout."
                         if res["lockout_triggered"] else "")
                _state["last_login"] = (
                    "<span class='bad'>❌ Wrong username or password."
                    f"</span> Response took {took:.2f}s"
                    f" (shield delay {res['delay_s']:.2f}s).{extra}")
        elif path == "/simulate":
            rep = run_simulation()
            _state["msg"] = (
                f"Simulation done (shield {rep['mode'].upper()}): "
                f"{rep['attempts']} attempts, {rep['blocked']} blocked "
                f"by lockout, {rep['succeeded']} got in, "
                f"{rep['total_s']}s total.")
        elif path == "/seed":
            seed_demo_honeypot()
            _state["source"] = "demo"
            _state["msg"] = "Demo scenario rebuilt."
        elif path == "/source":
            src = fields.get("src", ["live"])[0]
            _state["source"] = "demo" if src == "demo" else "live"
        elif path == "/settings":
            try:
                mf = int(fields.get("max_fails", ["5"])[0])
                ls = int(fields.get("lockout_seconds", ["60"])[0])
                if 1 <= mf <= 50:
                    _set_cfg("max_fails", mf)
                if 1 <= ls <= 3600:
                    _set_cfg("lockout_seconds", ls)
                _state["msg"] = "Settings saved."
            except ValueError:
                _state["msg"] = "Settings must be whole numbers."
        elif path == "/reset":
            reset_counters()
            _state["msg"] = "Counters cleared — all lockouts lifted."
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


# ------------------------------------------------------------ dashboard
def page():
    conn = _db()
    total = conn.execute(
        "SELECT COUNT(*) c FROM attempts").fetchone()["c"]
    locked = conn.execute(
        "SELECT COUNT(*) c FROM attempts WHERE outcome='locked'"
    ).fetchone()["c"]
    sims = conn.execute(
        "SELECT COUNT(*) c FROM sim_runs").fetchone()["c"]
    conn.close()
    rows, _, hp_total = monitor_report("live")
    alerts = sum(1 for r in rows if r["alert"])
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop" if running else "▶ Start"
    shield = "ON" if _state["shield_on"] else "OFF"
    return (
        "<div class='card'><h2>🛡️ Brute Force Shield</h2>"
        "<p>Defense against brute-force logins: a live monitor over "
        "the Honeypot log, a demo login guarded by progressive delays "
        "+ lockout, and a self-attack simulator to watch it work.</p>"
        f"<form method='post' action='/module/bfshield/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button>"
        "</form>"
        f"<p>Shield: <b>{shield}</b> · Demo-login attempts logged: "
        f"<b>{total}</b> · Refused by lockout: <b>{locked}</b> · "
        f"Simulations run: <b>{sims}</b></p>"
        f"<p>Honeypot log: {hp_total} login attempts · "
        f"brute-force alerts: <b>{alerts}</b></p>"
        f"<p>Open the full UI: <a class='btn primary' "
        f"href='http://127.0.0.1:{PORT}/' target='_blank'>"
        f"Brute Force Shield UI :{PORT}</a></p></div>")


MODULE = {
    "id": "bfshield",
    "name": "Brute Force Shield",
    "icon": "🛡️",
    "description": "Defense against brute-force logins: live burst "
                   "monitor over the Honeypot log, a demo login with "
                   "progressive delays + lockout, and a self-attack "
                   "simulator.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
