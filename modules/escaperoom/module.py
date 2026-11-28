"""Cyber Escape Room — গল্পের ভিতরে ডিফেন্স শেখা: Night Shift।

Story-mode CTF, separate from CTF Practice Bot. You are the only IT
defender on night duty when alerts start firing across a small
office network. 5 rooms, unlocked in order; answers are checked
server-side. All data is fictional (203.0.113.x, example.com).

Own web UI on port 8916. Progress in data/escaperoom.db.
Pure stdlib only. Defensive/educational.
"""
import html
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from core.db import connect

PORT = 8916
_state = {"servers": [], "running": False, "msg": ""}
_lock = threading.Lock()

AUTH_LOG = "\n".join([
    "02:41:03 sshd[811]: Failed password for admin from 203.0.113.66 port 51022",
    "02:41:05 sshd[811]: Failed password for admin from 203.0.113.66 port 51024",
    "02:41:07 sshd[811]: Failed password for admin from 203.0.113.66 port 51026",
    "02:41:09 sshd[811]: Failed password for admin from 203.0.113.66 port 51028",
    "02:41:11 sshd[811]: Failed password for admin from 203.0.113.66 port 51030",
    "02:41:14 sshd[811]: Failed password for admin from 203.0.113.66 port 51032",
    "02:41:19 sshd[811]: Failed password for admin from 203.0.113.66 port 51034",
    "02:41:26 sshd[811]: Failed password for admin from 203.0.113.66 port 51036",
    "02:41:33 sshd[811]: Accepted password for admin from 203.0.113.66 port 51038",
    "02:47:52 sshd[811]: Accepted password for nasrin from 203.0.113.12 port 51100",
])

PHISHING_EMAIL = (
    "From: PayPal Support &lt;support@paypa1-secure.example&gt;<br>"
    "Subject: ⚠ URGENT: Your account will be closed in 1 hour!<br><br>"
    "Dear customer, we detected unusual activity. Send us the one-time "
    "code (OTP) from your phone and verify your account here within "
    "60 minutes or it will be permanently closed:<br>"
    "<a href='#'>http://203.0.113.55/login</a><br><br>— PayPal Security Team"
)

ROOMS = [
    {"id": "inbox", "title": "Room 1 — The Inbox", "points": 100,
     "kind": "mc",
     "story": "23:58. The office is dark and quiet — just you, a desk fan, "
              "and the ticket queue. A user forwards you an email they "
              "almost obeyed. One look and your coffee goes cold.",
     "body": f"<div class='card'><pre>{PHISHING_EMAIL}</pre></div>",
     "question": "Which is the STRONGEST red flag in this email?",
     "options": [
         "The email has no company logo image",
         "The look-alike domain 'paypa1-secure.example' plus the urgent demand for an OTP",
         "The email was sent at night",
         "The subject line uses capital letters",
     ],
     "correct": 1,
     "hint": "Real companies never ask for an OTP. Now check the sender's domain letter by letter.",
     "learn": "Look-alike domains (paypa1 with a digit 1) and urgency + OTP requests are the classic phishing combo. Always open the real site yourself."},
    {"id": "logroom", "title": "Room 2 — The Log Room", "points": 100,
     "kind": "text",
     "story": "00:40. The server-room door clicks behind you. On the "
              "monitor, last night's SSH authentication log is still open. "
              "Most nights it is boring. Tonight it is not.",
     "body": f"<pre>{AUTH_LOG}</pre>",
     "question": "Which IP address brute-forced its way in? (type the IP)",
     "options": None,
     "answers": ["203.0.113.66"],
     "hint": "Look for one IP with many 'Failed password' lines followed by a single 'Accepted'.",
     "learn": "A burst of failed logins from one IP followed by a success is the fingerprint of a successful brute-force attack."},
    {"id": "passworddoor", "title": "Room 3 — The Password Door", "points": 150,
     "kind": "mc",
     "story": "01:15. The backup vault is locked with a door code chosen "
              "by whoever set up this office. Four candidate codes are "
              "scribbled in the setup notebook. Only one would actually "
              "keep an attacker out.",
     "body": "",
     "question": "Which door code is the strongest?",
     "options": [
         "Dhaka2024",
         "iloveyou2",
         "River!Tiger#Cloud9",
         "qwerty123",
     ],
     "correct": 2,
     "hint": "Think passphrase: several unrelated words + symbols beats a place+year or a famous phrase every time.",
     "learn": "Long passphrases of unrelated words beat short 'clever' passwords: no dictionary word, no year, no keyboard walk for a cracker to shortcut."},
    {"id": "settingsroom", "title": "Room 4 — The Settings Room", "points": 150,
     "kind": "mc",
     "story": "02:05. While the vault backup runs, you audit the office "
              "router and accounts. Four setup combinations are written "
              "on the whiteboard from past admins. Only one is safe.",
     "body": "",
     "question": "Which COMBINATION is the safe setup?",
     "options": [
         "2FA off · auto-update on · router password changed · backups on",
         "2FA on · auto-update off · router password changed · backups on",
         "2FA on · auto-update on · router password changed · backups on",
         "2FA on · auto-update on · router default password kept · backups off",
     ],
     "correct": 2,
     "hint": "Every single switch has to be in its safe position — one weak setting breaks the whole combination.",
     "learn": "Defence is a combination: 2FA on, auto-updates on, default router password changed, and backups on. Any one gap is an open door."},
    {"id": "alarm", "title": "Room 5 — The 3 AM Alarm", "points": 200,
     "kind": "mc",
     "story": "03:00. The honeypot alarm screams. An unknown device just "
              "joined the office Wi-Fi and a burst of login attempts is "
              "hammering the file server. Your heart is pounding. What you "
              "do in the next minute decides the night.",
     "body": "",
     "question": "What is the best FIRST response?",
     "options": [
         "Delete everything on the file server before they steal it",
         "Ignore it — alarms go off all the time, it is probably nothing",
         "Isolate the unknown device from the network and check the logs",
         "Pay whatever the attacker asks so the office can open on time",
     ],
     "correct": 2,
     "hint": "Contain first, investigate second. Never destroy evidence, never pay, never ignore a live intrusion.",
     "learn": "Incident response starts with containment: isolate the suspect device, preserve the logs, then investigate. Deleting destroys evidence; paying funds the next attack."},
]
BY_ID = {r["id"]: r for r in ROOMS}
ORDER = [r["id"] for r in ROOMS]
TOTAL_POINTS = sum(r["points"] for r in ROOMS)


def _db():
    conn = connect("escaperoom.db")
    conn.execute("CREATE TABLE IF NOT EXISTS progress (room_id TEXT PRIMARY KEY, solved INTEGER DEFAULT 0, hints_used INTEGER DEFAULT 0, points INTEGER DEFAULT 0)")
    conn.commit()
    return conn


def _progress():
    conn = _db()
    rows = {r["room_id"]: dict(r) for r in conn.execute("SELECT * FROM progress").fetchall()}
    conn.close()
    return rows


def _total():
    p = _progress()
    return sum(v["points"] for v in p.values()), sum(1 for v in p.values() if v["solved"])


def _normalise(s):
    return " ".join(str(s).strip().lower().split())


def check_answer(room_id, answer):
    """Core answer check — used by the HTTP handler and by tests.

    MC rooms: answer is the option index (int or numeric string).
    Text rooms: answer is normalised (case/space-insensitive).
    On success the room is marked solved and points are awarded
    (hint penalty: -20 per hint used, minimum 20). Returns
    (ok: bool, message: str).
    """
    room = BY_ID.get(room_id)
    if room is None:
        return False, "Unknown room."
    prog = _progress()
    # rooms unlock in order
    idx = ORDER.index(room_id)
    if idx > 0:
        prev = prog.get(ORDER[idx - 1], {"solved": 0})
        if not prev["solved"]:
            return False, "This room is still locked — solve the previous room first."
    if room["kind"] == "mc":
        try:
            ok = int(answer) == room["correct"]
        except (TypeError, ValueError):
            ok = False
    else:
        ok = _normalise(answer) in [_normalise(a) for a in room["answers"]]
    row = prog.get(room_id, {"solved": 0, "hints_used": 0, "points": 0})
    if not ok:
        return False, "❌ Wrong answer — try again."
    if not row["solved"]:
        pts = max(20, room["points"] - 20 * row["hints_used"])
        conn = _db()
        with conn:
            conn.execute(
                "INSERT INTO progress(room_id,solved,hints_used,points) VALUES(?,?,?,?) "
                "ON CONFLICT(room_id) DO UPDATE SET solved=excluded.solved, points=excluded.points",
                (room_id, 1, row["hints_used"], pts))
        conn.close()
        return True, f"✅ Correct! +{pts} pts — {room['title']} cleared."
    return True, "✅ Already solved."


def reset_progress():
    conn = _db()
    with conn:
        conn.execute("DELETE FROM progress")
    conn.close()


CSS = "body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;margin:0}main{max-width:760px;margin:0 auto;padding:16px}.card{background:#1e293b;border-radius:12px;padding:16px;margin-bottom:12px}input{padding:8px}button{background:#2563eb;color:#fff;border:0;padding:8px 14px;border-radius:8px;cursor:pointer}button.danger{background:#b91c1c}table{width:100%;border-collapse:collapse}td,th{padding:6px 8px;border-bottom:1px solid #334155;text-align:left}a{color:#7dd3fc}pre{white-space:pre-wrap;background:#020617;padding:10px;border-radius:6px;overflow:auto}.ok{color:#4ade80}.bad{color:#f87171}.locked{opacity:.55}label{display:block;margin:6px 0}"


def _ui_page():
    prog = _progress()
    total, solved = _total()
    msg = html.escape(_state.get("msg") or "")
    parts = [f"""<!DOCTYPE html><html><head><meta charset='utf-8'><title>Cyber Escape Room</title><style>{CSS}</style></head><body><main>
<div class='card'><h2>🔐 Cyber Escape Room — Night Shift</h2>
<p>🌙 You are the only IT defender on duty when alerts start firing across a small office network. Clear all 5 rooms before sunrise.</p>
<p>Score: <b>{total}</b> / {TOTAL_POINTS} · Rooms cleared: <b>{solved}/5</b></p><p>{msg}</p>
<form method='post' action='/reset'><button class='danger' type='submit'>Reset progress</button></form></div>"""]
    unlocked = True
    for room in ROOMS:
        pr = prog.get(room["id"], {"solved": 0, "hints_used": 0, "points": 0})
        status = "<span class='ok'>✅ Cleared</span>" if pr["solved"] else ("Open" if unlocked else "🔒 Locked")
        hint_html = f"<p><i>Hint: {html.escape(room['hint'])}</i></p>" if pr["hints_used"] else ""
        form_html = ""
        if unlocked and not pr["solved"]:
            if room["kind"] == "mc":
                opts = "".join(
                    f"<label><input type='radio' name='answer' value='{i}'> {html.escape(o)}</label>"
                    for i, o in enumerate(room["options"]))
                form_html = (f"<form method='post' action='/submit'><input type='hidden' name='room_id' value='{room['id']}'>"
                             f"{opts}<button type='submit'>Submit answer</button></form>")
            else:
                form_html = (f"<form method='post' action='/submit'><input type='hidden' name='room_id' value='{room['id']}'>"
                             f"<input name='answer' placeholder='Your answer' autocomplete='off'> <button type='submit'>Submit answer</button></form>")
            form_html += (f"<form method='post' action='/hint' style='margin-top:6px'><input type='hidden' name='room_id' value='{room['id']}'>"
                          f"<button type='submit'>Show hint (-20 pts on solve)</button></form>")
        learned = f"<p>📘 <i>{html.escape(room['learn'])}</i></p>" if pr["solved"] else ""
        parts.append(
            f"<div class='card{' locked' if not unlocked else ''}'><h3>{html.escape(room['title'])} — {room['points']} pts — {status}</h3>"
            f"<p>{html.escape(room['story'])}</p>{room['body']}"
            f"<p><b>{html.escape(room['question'])}</b></p>{hint_html}{form_html}{learned}</div>")
        if not pr["solved"]:
            unlocked = False
    if solved == len(ROOMS):
        recap = "".join(f"<li>{html.escape(r['learn'])}</li>" for r in ROOMS)
        parts.append(
            f"<div class='card'><h2>🏅 Network Defender</h2>"
            f"<p>Sunrise. The network is safe, the logs are saved, and the office will never know how close it came. Final score: <b>{total}</b> / {TOTAL_POINTS}.</p>"
            f"<h3>What you learned tonight</h3><ul>{recap}</ul></div>")
    parts.append("</main></body></html>")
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
        self.send_response(303); self.send_header("Location", "/"); self.end_headers()

    def do_GET(self):
        self._send(_ui_page())

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        fields = parse_qs(raw)
        path = urlparse(self.path).path
        room_id = fields.get("room_id", [""])[0]
        room = BY_ID.get(room_id)
        if path == "/reset":
            reset_progress()
            _state["msg"] = "Progress reset. The night starts again…"
        elif path == "/hint" and room:
            prog = _progress()
            row = prog.get(room_id, {"solved": 0, "hints_used": 0, "points": 0})
            if not row["solved"]:
                conn = _db()
                with conn:
                    conn.execute(
                        "INSERT INTO progress(room_id,solved,hints_used,points) VALUES(?,?,?,?) "
                        "ON CONFLICT(room_id) DO UPDATE SET hints_used=excluded.hints_used",
                        (room_id, row["solved"], row["hints_used"] + 1, row["points"]))
                conn.close()
            _state["msg"] = f"Hint revealed for {room['title']}."
        elif path == "/submit" and room:
            ok, message = check_answer(room_id, fields.get("answer", [""])[0])
            _state["msg"] = message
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
    total, solved = _total()
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop" if running else "▶ Start"
    return (
        f"<div class='card'><h2>🔐 Cyber Escape Room</h2>"
        f"<p>Story-mode defence game — Night Shift: clear 5 rooms (phishing, logs, passwords, settings, incident response) before sunrise.</p>"
        f"<form method='post' action='/module/escaperoom/{action}'><button class='btn primary' type='submit'>{label}</button></form>"
        f"<p>Rooms solved: <b>{solved}/5</b> · Total points: <b>{total}</b></p>"
        f"<p>Open the full UI: <a class='btn primary' href='http://127.0.0.1:{PORT}/' target='_blank'>Cyber Escape Room UI :{PORT}</a></p></div>"
    )


MODULE = {
    "id": "escaperoom",
    "name": "Cyber Escape Room",
    "icon": "🔐",
    "description": "Story-mode CTF 'Night Shift': 5 defensive rooms — phishing, logs, passwords, settings, incident response.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
