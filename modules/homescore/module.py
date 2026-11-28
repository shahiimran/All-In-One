"""Home Security Score — এক বোতামে পুরো বাসার নিরাপত্তার রিপোর্ট কার্ড।

One-button audit: reads the OTHER All In One modules' results
(Honeypot, File Watchdog, Password Fortress, Device Diary, Canary
Files) and grades your home setup A+ .. F out of 100.

Each of the 5 checks is worth 20 points. The optional sample
password is checked IN MEMORY ONLY via Password Fortress's
check_strength() — the password itself is never stored, logged or
written anywhere; only its entropy bits number goes into the audit
details. If no sample is given, that sub-check is skipped and the
total is normalised honestly to 100 from the points that applied.
Pure stdlib only. Own web UI on port 8918.
"""
import html
import importlib.util
import json
import sys
import threading
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from core.db import connect, DATA_DIR

PORT = 8918
ROOT = Path(__file__).resolve().parent.parent.parent

_state = {"servers": [], "running": False, "msg": ""}
_lock = threading.Lock()
_passfortress = None


# ---------------------------------------------------------------- storage
def _db():
    conn = connect("homescore.db")
    conn.execute("CREATE TABLE IF NOT EXISTS audits ("
                 " id INTEGER PRIMARY KEY AUTOINCREMENT,"
                 " ts TEXT, score INTEGER, grade TEXT, details TEXT)")
    conn.commit()
    return conn


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _cutoff(days=7):
    return (datetime.now() - timedelta(days=days)).strftime(
        "%Y-%m-%d %H:%M:%S")


def _other_exists(name):
    return (DATA_DIR / name).exists()


def _read_other(name, query, params=()):
    """Tolerant sibling-DB read: [] / None if file or table missing.

    Existence is checked first because core.db.connect() would CREATE
    an empty file, which would corrupt the 'missing' checks below.
    """
    if not _other_exists(name):
        return []
    try:
        conn = connect(name)
        try:
            return conn.execute(query, params).fetchall()
        finally:
            conn.close()
    except Exception:
        return []


def _count_other(name, query, params=()):
    rows = _read_other(name, query, params)
    if not rows:
        return 0
    try:
        return int(rows[0]["c"])
    except Exception:
        return 0


# ------------------------------------------------------- sibling imports
def _load_passfortress():
    """Import modules/passfortress/module.py the way core/registry.py
    does (importlib.util.spec_from_file_location). Cached; None if the
    module is missing/broken — the audit must never crash over it."""
    global _passfortress
    if _passfortress is not None:
        return _passfortress
    try:
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        mod_file = ROOT / "modules" / "passfortress" / "module.py"
        spec = importlib.util.spec_from_file_location(
            "aio_module_passfortress_homescore", mod_file)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _passfortress = mod
    except Exception:
        _passfortress = None
    return _passfortress


# ---------------------------------------------------------------- checks
def _check_honeypot():
    name, max_pts = "Honeypot armed", 20
    if not _other_exists("honeypot.db"):
        return {"name": name, "max": max_pts, "earned": 0,
                "status": "Honeypot database not found — the trap has "
                          "never run.",
                "fix": "Start Honeypot Trap and leave it running."}
    recent = _count_other(
        "honeypot.db",
        "SELECT COUNT(*) c FROM events WHERE ts >= ?",
        (_cutoff(7),))
    if recent >= 1:
        return {"name": name, "max": max_pts, "earned": 20,
                "status": f"Armed — {recent} event(s) logged in the "
                          f"last 7 days.",
                "fix": ""}
    return {"name": name, "max": max_pts, "earned": 10,
            "status": "Honeypot exists but logged no events in the "
                      "last 7 days — it may not be running.",
            "fix": "Start Honeypot Trap and leave it running."}


def _check_file_integrity():
    name, max_pts = "File integrity", 20
    files = _count_other("filewatchdog.db",
                         "SELECT COUNT(*) c FROM files")
    if files <= 0:
        return {"name": name, "max": max_pts, "earned": 0,
                "status": "No File Watchdog baseline exists yet.",
                "fix": "Open File Watchdog, add a folder and take a "
                       "baseline, then scan regularly."}
    earned = 10
    status = f"Baseline exists ({files} file(s) fingerprinted)."
    fix = ""
    recent_scans = _count_other(
        "filewatchdog.db",
        "SELECT COUNT(*) c FROM scans WHERE ts >= ?", (_cutoff(7),))
    if recent_scans >= 1:
        earned += 10
        status += f" {recent_scans} scan(s) in the last 7 days."
    else:
        status += " But no scan in the last 7 days."
        fix = "Run a File Watchdog scan at least once a week."
    return {"name": name, "max": max_pts, "earned": earned,
            "status": status, "fix": fix}


def _check_passwords(sample_password):
    """20 pts max: vault exists = 10, strong sample = +10.

    The sample is scored in memory ONLY (check_strength returns a
    bits number); the password string itself is never stored — only
    the bits figure lands in the audit details. With no sample, this
    check is scored out of 10 and the audit total is normalised.
    """
    name = "Password habits"
    pf = _load_passfortress()
    vault = False
    try:
        vault = bool(pf and pf.vault_exists())
    except Exception:
        vault = False
    earned = 10 if vault else 0
    status = ("Password vault exists — you use a password manager."
              if vault else
              "No Password Fortress vault found.")
    fix = "" if vault else ("Create a vault in Password Fortress — "
                            "using a password manager is the single "
                            "biggest password upgrade.")
    max_pts = 10  # sample sub-check not applicable unless provided
    sample_bits = None
    if sample_password:
        bits = None
        try:
            if pf is not None:
                bits = float(pf.check_strength(sample_password)["bits"])
        except Exception:
            bits = None
        # sample_password goes out of scope here; never persisted.
        if bits is None:
            status += " Sample could not be scored (Password Fortress " \
                      "unavailable) — sub-check skipped."
        else:
            max_pts = 20
            sample_bits = bits
            if bits >= 65:
                earned += 10
                status += f" Sample password is strong ({bits} bits)."
            elif bits >= 45:
                earned += 5
                status += f" Sample password is only fair ({bits} bits)."
                fix = (fix + " " if fix else "") + \
                    "Make the sample longer — a 4+ word passphrase " \
                    "passes 65 bits easily."
            else:
                status += f" Sample password is weak ({bits} bits)."
                fix = (fix + " " if fix else "") + \
                    "That sample would fall fast — use a long " \
                    "passphrase instead."
    else:
        status += " No sample password given — sample sub-check " \
                  "skipped, this check is scored out of 10."
    return {"name": name, "max": max_pts, "earned": earned,
            "status": status, "fix": fix.strip(),
            "sample_bits": sample_bits}


def _check_devices():
    name, max_pts = "Device review", 20
    devices = _read_other(
        "devicediary.db",
        "SELECT mac, vendor, first_seen FROM devices")
    if not devices:
        return {"name": name, "max": max_pts, "earned": 0,
                "status": "Device Diary has no devices recorded yet.",
                "fix": "Run Device Diary so every device on your "
                       "network is inventoried."}
    earned = 10
    status = f"{len(devices)} device(s) inventoried."
    fixes = []
    unknown = [d for d in devices
               if (d["vendor"] or "") == "Unknown vendor"]
    if unknown:
        status += f" {len(unknown)} device(s) have an unknown vendor."
        fixes.append("Identify the unknown-vendor device(s) in "
                     "Device Diary — an unrecognised device deserves "
                     "a look.")
    else:
        earned += 5
        status += " Every device has a known vendor."
    cutoff = _cutoff(7)
    new_devices = [d for d in devices
                   if (d["first_seen"] or "") >= cutoff]
    if new_devices:
        status += f" {len(new_devices)} NEW device(s) first seen in " \
                  f"the last 7 days."
        fixes.append("Review the new device(s) — make sure each one "
                     "is really yours.")
    else:
        earned += 5
        status += " No new devices in the last 7 days."
    return {"name": name, "max": max_pts, "earned": earned,
            "status": status, "fix": " ".join(fixes)}


def _check_canary():
    name, max_pts = "Canary tripwires", 20
    if not _other_exists("canaryfiles.db"):
        return {"name": name, "max": max_pts, "earned": 0,
                "status": "No Canary Files database — no tripwires "
                          "planted.",
                "fix": "Plant a canary file with Canary Files."}
    # Canary Files' exact table layout is its own business: any table
    # holding >= 1 row means at least one canary was planted.
    planted = 0
    try:
        conn = connect("canaryfiles.db")
        try:
            tables = [r["name"] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
                " AND name NOT LIKE 'sqlite_%'").fetchall()]
            for t in tables:
                try:
                    c = conn.execute(
                        f'SELECT COUNT(*) c FROM "{t}"').fetchone()["c"]
                    planted = max(planted, int(c))
                except Exception:
                    continue
        finally:
            conn.close()
    except Exception:
        planted = 0
    if planted >= 1:
        return {"name": name, "max": max_pts, "earned": 20,
                "status": f"{planted} canary tripwire(s) planted.",
                "fix": ""}
    return {"name": name, "max": max_pts, "earned": 5,
            "status": "Canary Files ran before, but no canary is "
                      "currently planted.",
            "fix": "Plant a canary file with Canary Files."}


# ----------------------------------------------------------------- audit
def _grade(score):
    if score >= 90:
        return "A+"
    if score >= 80:
        return "A"
    if score >= 70:
        return "B"
    if score >= 60:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def run_audit(sample_password=None):
    """Run all 5 checks, normalise to 100, store and return the report.

    Normalisation: score = round(earned / applicable_max * 100), so
    skipping the optional sample password never silently costs points
    — the maximum simply shrinks from 100 to 90 for that run.
    """
    checks = [
        _check_honeypot(),
        _check_file_integrity(),
        _check_passwords(sample_password),
        _check_devices(),
        _check_canary(),
    ]
    earned = sum(c["earned"] for c in checks)
    max_total = sum(c["max"] for c in checks)
    score = int(round(earned / max_total * 100)) if max_total else 0
    score = max(0, min(100, score))
    grade = _grade(score)
    ts = _now()
    details = {"checks": checks, "earned": earned, "max": max_total,
               "sample_bits": next(
                   (c.get("sample_bits") for c in checks
                    if c["name"] == "Password habits"), None)}
    conn = _db()
    with conn:
        conn.execute(
            "INSERT INTO audits (ts, score, grade, details)"
            " VALUES (?,?,?,?)",
            (ts, score, grade, json.dumps(details)))
    conn.close()
    return {"ts": ts, "score": score, "grade": grade,
            "earned": earned, "max": max_total, "checks": checks}


def _latest_audit():
    try:
        conn = _db()
        row = conn.execute(
            "SELECT * FROM audits ORDER BY id DESC LIMIT 1").fetchone()
        conn.close()
        if not row:
            return None
        result = {"ts": row["ts"], "score": row["score"],
                  "grade": row["grade"]}
        try:
            result["details"] = json.loads(row["details"] or "{}")
        except Exception:
            result["details"] = {}
        return result
    except Exception:
        return None


def _history(limit=20):
    try:
        conn = _db()
        rows = conn.execute(
            "SELECT ts, score, grade FROM audits ORDER BY id DESC"
            " LIMIT ?", (limit,)).fetchall()
        conn.close()
        return rows
    except Exception:
        return []


# ---------------------------------------------------------------- web UI
CSS = "body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;margin:0}main{max-width:760px;margin:0 auto;padding:16px}.card{background:#1e293b;border-radius:12px;padding:16px;margin-bottom:12px}input{padding:8px;width:70%}button{background:#2563eb;color:#fff;border:0;padding:8px 14px;border-radius:8px;cursor:pointer}button.danger{background:#b91c1c}table{width:100%;border-collapse:collapse}td,th{padding:6px 8px;border-bottom:1px solid #334155;text-align:left;word-break:break-all}a{color:#7dd3fc}.grade{font-size:64px;font-weight:bold;line-height:1}.fix{color:#fbbf24}"

_GRADE_COLOR = {"A+": "#4ade80", "A": "#4ade80", "B": "#a3e635",
                "C": "#fbbf24", "D": "#fb923c", "F": "#f87171"}


def _report_html(audit):
    if not audit:
        return ("<div class='card'><h2>🛡️ Home Security Score</h2>"
                "<p>No audit yet — run your first one above.</p></div>")
    details = audit.get("details") or {}
    checks = details.get("checks") or []
    rows = ""
    for c in checks:
        fix = (f"<div class='fix'>Fix: {html.escape(c['fix'])}</div>"
               if c.get("fix") else "")
        rows += (f"<tr><td><b>{html.escape(c['name'])}</b><br>"
                 f"{html.escape(c['status'])}{fix}</td>"
                 f"<td><b>{c['earned']}</b> / {c['max']}</td></tr>")
    color = _GRADE_COLOR.get(audit["grade"], "#e2e8f0")
    return (f"<div class='card'><h2>📋 Latest report card — "
            f"{html.escape(audit['ts'])}</h2>"
            f"<p><span class='grade' style='color:{color}'>"
            f"{html.escape(audit['grade'])}</span> "
            f"<b>{audit['score']} / 100</b> "
            f"({details.get('earned', '?')} of "
            f"{details.get('max', '?')} applicable points)</p>"
            f"<table><tr><th>Check</th><th>Points</th></tr>"
            f"{rows}</table></div>")


def _ui_page():
    latest = _latest_audit()
    history = _history()
    msg = html.escape(_state.get("msg") or "")
    hrows = "".join(
        f"<tr><td>{html.escape(r['ts'])}</td><td>{r['score']}</td>"
        f"<td><b>{html.escape(r['grade'])}</b></td></tr>"
        for r in history) or \
        "<tr><td colspan='3'>No audits yet.</td></tr>"
    body = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><title>Home Security Score</title><style>{CSS}</style></head><body><main>
<div class='card'><h2>🛡️ Home Security Score</h2>
<p>One audit, one grade. Five checks, 20 points each: honeypot armed, file integrity, password habits, device review, canary tripwires — read live from the other All In One modules.</p>
<p>{msg}</p>
<form method='post' action='/audit'>
<p><input name='sample' type='password' placeholder='Optional: one sample password to strength-test'></p>
<p style='color:#94a3b8'>The sample password is checked in memory only and is <b>never stored</b> — only its entropy bits number is kept. Leave it empty to skip that sub-check (the total is then normalised fairly).</p>
<button type='submit'>Run audit</button></form></div>
{_report_html(latest)}
<div class='card'><h2>🕘 Audit history</h2><table><tr><th>Time</th><th>Score</th><th>Grade</th></tr>{hrows}</table></div>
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
        if path == "/audit":
            sample = fields.get("sample", [""])[0] or None
            result = run_audit(sample)
            _state["msg"] = (f"Audit done: {result['score']}/100 — "
                             f"grade {result['grade']}.")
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
    latest = _latest_audit()
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop" if running else "▶ Start"
    if latest:
        latest_html = (f"Latest grade: <b>{html.escape(latest['grade'])}"
                       f"</b> · Score: <b>{latest['score']}/100</b> "
                       f"({html.escape(latest['ts'])})")
    else:
        latest_html = "No audit yet."
    return (
        f"<div class='card'><h2>🛡️ Home Security Score</h2>"
        f"<p>One-button audit of your whole All In One setup, graded "
        f"A+ to F out of 100.</p>"
        f"<form method='post' action='/module/homescore/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button></form>"
        f"<p>{latest_html}</p>"
        f"<p>Open the full UI: <a class='btn primary' "
        f"href='http://127.0.0.1:{PORT}/' target='_blank'>"
        f"Home Security Score UI :{PORT}</a></p></div>"
    )


MODULE = {
    "id": "homescore",
    "name": "Home Security Score",
    "icon": "🛡️",
    "description": "One-button audit grading your home security "
                   "setup A+ to F from the other modules' data.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
