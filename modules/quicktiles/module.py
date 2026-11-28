"""Quick Tiles — এক ট্যাপের utility tile board। Port 8920.

Inspired by the IDEA of Android tile-board apps (e.g. Toolkit Tiles):
a single board of one-tap utility tiles. All code here is original.

Tiles that genuinely work from this module's own UI (:8920):

    🎲 Fun & random : Coin Flip, Dice Roller, Random Picker
    🔢 Counter      : +1 / -1 / reset, persisted in SQLite
    ⏱️ Stopwatch    : start / lap / reset (browser-side timer)
    ⏳ Countdown    : minutes + seconds, beeps when done (browser)
    🔁 Converter    : length / weight / temperature / data units
    📝 Quick Note   : a scratch pad, persisted in SQLite
    ⚡ Action tiles : one tap into other All In One modules —
                      Run Home Security Score, Honeypot Log (count +
                      dashboard link), Plant a Canary File,
                      Scan Devices (Device Diary)

State lives in data/quicktiles.db (SQLite, gitignored). Pure stdlib.
"""
import html
import importlib.util
import random
import sys
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from core.db import connect, data_path

PORT = 8920
ROOT = Path(__file__).resolve().parent.parent.parent

_state = {"server": None, "running": False, "flash": ""}
_lock = threading.Lock()
_siblings = {}


# ---------------------------------------------------------------- storage
def _db():
    conn = connect("quicktiles.db")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS activity ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, tile TEXT,"
        " detail TEXT)")
    conn.commit()
    return conn


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _kv_get(key, default=""):
    try:
        conn = _db()
        row = conn.execute(
            "SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
        conn.close()
        return row["value"] if row else default
    except Exception:
        return default


def _kv_set(key, value):
    conn = _db()
    with conn:
        conn.execute(
            "INSERT INTO kv (key, value) VALUES (?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, str(value)))
    conn.close()


def _log(tile, detail):
    try:
        conn = _db()
        with conn:
            conn.execute(
                "INSERT INTO activity (ts, tile, detail) VALUES (?, ?, ?)",
                (_now(), tile, detail))
        conn.close()
    except Exception:
        pass


def _read_other(name, query, params=()):
    """Tolerant sibling-DB read (same approach as Home Security Score):
    [] if the file or table does not exist yet. Existence is checked
    first because core.db.connect() would CREATE an empty file."""
    if not data_path(name).exists():
        return []
    try:
        conn = connect(name)
        try:
            return conn.execute(query, params).fetchall()
        finally:
            conn.close()
    except Exception:
        return []


# ------------------------------------------------------- sibling modules
def _load_sibling(name):
    """Load another All In One module, reusing the dashboard's live
    instance when the app already loaded it (core/registry.py names
    modules 'aio_module_<folder>'). Cached; None if unavailable."""
    if name in _siblings:
        return _siblings[name]
    mod = sys.modules.get(f"aio_module_{name}")
    if mod is None:
        try:
            if str(ROOT) not in sys.path:
                sys.path.insert(0, str(ROOT))
            mod_file = ROOT / "modules" / name / "module.py"
            spec = importlib.util.spec_from_file_location(
                f"aio_module_{name}_quicktiles", mod_file)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
        except Exception:
            mod = None
    _siblings[name] = mod
    return mod


# ------------------------------------------------------------- tile logic
def flip_coin():
    return random.choice(["Heads 🪙", "Tails 🪙"])


def roll_dice(count):
    count = max(1, min(4, int(count)))
    rolls = [random.randint(1, 6) for _ in range(count)]
    return rolls, sum(rolls)


def pick_random(options):
    options = [o.strip() for o in options if o and o.strip()]
    if not options:
        return None
    return random.choice(options)


# Unit converter — factors to a per-category base unit.
UNITS = {
    "length": {"base": "metre",
               "units": {"m": 1.0, "cm": 0.01, "km": 1000.0,
                          "in": 0.0254, "ft": 0.3048, "yd": 0.9144,
                          "mi": 1609.344}},
    "weight": {"base": "kilogram",
               "units": {"kg": 1.0, "g": 0.001, "t": 1000.0,
                          "lb": 0.45359237, "oz": 0.028349523125}},
    "data": {"base": "byte (binary, 1 KB = 1024 B)",
             "units": {"B": 1.0, "KB": 1024.0, "MB": 1024.0 ** 2,
                        "GB": 1024.0 ** 3, "TB": 1024.0 ** 4}},
    "temperature": {"base": "celsius", "units": {"C": None, "F": None,
                                                  "K": None}},
}


def convert_units(category, from_unit, to_unit, value):
    """Return the converted value (float), or None if invalid."""
    try:
        value = float(value)
    except (TypeError, ValueError):
        return None
    spec = UNITS.get(category)
    if not spec or from_unit not in spec["units"] \
            or to_unit not in spec["units"]:
        return None
    if category == "temperature":
        if from_unit == "F":
            celsius = (value - 32.0) * 5.0 / 9.0
        elif from_unit == "K":
            celsius = value - 273.15
        else:
            celsius = value
        if to_unit == "F":
            return celsius * 9.0 / 5.0 + 32.0
        if to_unit == "K":
            return celsius + 273.15
        return celsius
    base = value * spec["units"][from_unit]
    return base / spec["units"][to_unit]


def counter_change(action):
    """Apply +1 / -1 / reset to the persisted counter; return new value."""
    try:
        current = int(_kv_get("counter", "0"))
    except ValueError:
        current = 0
    if action == "inc":
        current += 1
    elif action == "dec":
        current -= 1
    elif action == "reset":
        current = 0
    _kv_set("counter", current)
    _log("counter", f"{action} → {current}")
    return current


# ------------------------------------------------------------ action tiles
def action_homescore():
    mod = _load_sibling("homescore")
    if mod is None:
        return "❌ Home Security Score module unavailable."
    report = mod.run_audit()
    _log("action", f"Home Security Score run → {report['score']}/100"
                   f" ({report['grade']})")
    return (f"🛡️ Home Security Score: <b>{report['score']}/100 "
            f"({report['grade']})</b> — full report on "
            f"<a href='http://localhost:8918/'>localhost:8918</a>")


def action_canary():
    mod = _load_sibling("canaryfiles")
    if mod is None:
        return "❌ Canary Files module unavailable."
    folder = str(data_path("canary_tiles"))
    ok, msg = mod.plant_canary(folder, "passwords.txt")
    _log("action", f"Plant canary → {msg}")
    return ("🐤 " + html.escape(msg) if ok else "❌ " + html.escape(msg))


def action_devices():
    mod = _load_sibling("devicediary")
    if mod is None:
        return "❌ Device Diary module unavailable."
    found, mode = mod.scan_once()
    _log("action", f"Device scan → {found} device(s), mode {mode}")
    return (f"📒 Device scan done: <b>{found}</b> device(s) seen "
            f"(mode: {html.escape(str(mode))}) — diary on "
            f"<a href='http://localhost:8907/'>localhost:8907</a>")


def honeypot_stats():
    rows = _read_other(
        "honeypot.db", "SELECT COUNT(*) c FROM events")
    attempts = _read_other(
        "honeypot.db",
        "SELECT COUNT(*) c FROM events WHERE type = 'login_attempt'")
    total = int(rows[0]["c"]) if rows else 0
    att = int(attempts[0]["c"]) if attempts else 0
    return total, att


# ---------------------------------------------------------------- web UI
STYLE = """
body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;margin:24px}
h1{font-size:22px} h2{font-size:16px;margin:0 0 8px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));
gap:12px;max-width:1000px}
.tile{background:#1e293b;border-radius:12px;padding:14px}
.tile p{color:#94a3b8;font-size:13px;margin:4px 0 10px}
button{padding:8px 14px;background:#2563eb;color:#fff;border:0;
border-radius:6px;cursor:pointer;font-size:14px}
button.alt{background:#334155}
input,select,textarea{padding:7px;background:#0f172a;color:#e2e8f0;
border:1px solid #334155;border-radius:6px;font-size:14px}
textarea{width:100%;box-sizing:border-box}
.result{font-size:20px;margin:8px 0}
.flash{background:#14532d;border-radius:8px;padding:10px 14px;
margin-bottom:14px;max-width:1000px}
table{border-collapse:collapse;width:100%;max-width:1000px}
td,th{border:1px solid #334155;padding:6px 8px;text-align:left;font-size:13px}
a{color:#7dd3fc}
.big{font-size:30px;font-weight:bold}
"""

JS = """
let swTimer=null, swStart=0, swElapsed=0, laps=[];
function swFmt(ms){let s=Math.floor(ms/1000),m=Math.floor(s/60);
let cs=Math.floor((ms%1000)/10);
return String(m).padStart(2,'0')+':'+String(s%60).padStart(2,'0')+
'.'+String(cs).padStart(2,'0');}
function swShow(){document.getElementById('swdisp').textContent=
swFmt(swElapsed+(swTimer?Date.now()-swStart:0));}
function swToggle(){let b=document.getElementById('swbtn');
if(swTimer){clearInterval(swTimer);swTimer=null;
swElapsed+=Date.now()-swStart;b.textContent='▶ Start';}
else{swStart=Date.now();swTimer=setInterval(swShow,47);
b.textContent='⏸ Pause';}}
function swLap(){let t=swFmt(swElapsed+(swTimer?Date.now()-swStart:0));
laps.push(t);document.getElementById('swlaps').innerHTML=
laps.map(function(x,i){return 'Lap '+(i+1)+': '+x;}).join('<br>');}
function swReset(){clearInterval(swTimer);swTimer=null;swElapsed=0;laps=[];
document.getElementById('swlaps').innerHTML='';swShow();
document.getElementById('swbtn').textContent='▶ Start';}
let cdTimer=null, cdLeft=0;
function cdShow(){let s=Math.max(0,cdLeft);
document.getElementById('cddisp').textContent=
String(Math.floor(s/60)).padStart(2,'0')+':'+
String(s%60).padStart(2,'0');}
function cdBeep(){try{let ctx=new (window.AudioContext||
window.webkitAudioContext)();let o=ctx.createOscillator();
o.frequency.value=880;o.connect(ctx.destination);o.start();
setTimeout(function(){o.stop();},600);}catch(e){}}
function cdStart(){let m=parseInt(document.getElementById('cdmin').value)||0;
let s=parseInt(document.getElementById('cdsec').value)||0;
cdLeft=m*60+s;if(cdLeft<=0)return;clearInterval(cdTimer);cdShow();
cdTimer=setInterval(function(){cdLeft--;cdShow();
if(cdLeft<=0){clearInterval(cdTimer);cdBeep();
document.getElementById('cddisp').textContent='⏰ Done!';}},1000);}
function cdStop(){clearInterval(cdTimer);}
"""


def _flash_html():
    msg = _state.get("flash") or ""
    if not msg:
        return ""
    _state["flash"] = ""
    return f"<div class='flash'>{msg}</div>"


def _board_html():
    counter = _kv_get("counter", "0")
    note = _kv_get("note", "")
    last_pick = _kv_get("last_pick", "")
    hp_total, hp_attempts = honeypot_stats()
    conn = _db()
    recent = conn.execute(
        "SELECT ts, tile, detail FROM activity ORDER BY id DESC LIMIT 8"
    ).fetchall()
    conn.close()
    act_rows = "".join(
        f"<tr><td>{html.escape(r['ts'])}</td><td>{html.escape(r['tile'])}"
        f"</td><td>{html.escape(r['detail'])}</td></tr>" for r in recent)
    if not act_rows:
        act_rows = "<tr><td colspan='3'>No tile activity yet.</td></tr>"
    unit_options = ""
    for cat, spec in UNITS.items():
        opts = "".join(f"<option>{u}</option>" for u in spec["units"])
        unit_options += f"<optgroup label='{cat}'>{opts}</optgroup>"
    pick_note = (f"<p class='result'>🎯 Last pick: "
                 f"<b>{html.escape(last_pick)}</b></p>" if last_pick else "")
    return f"""<!DOCTYPE html><html><head><meta charset='utf-8'>
<title>Quick Tiles</title><style>{STYLE}</style></head><body>
<h1>🧩 Quick Tiles — এক ট্যাপের utility board</h1>
{_flash_html()}
<div class='grid'>

<div class='tile'><h2>🪙 Coin Flip</h2><p>মাথা না লেজ?</p>
<form method='POST' action='/tile/flip'><button>Flip</button></form></div>

<div class='tile'><h2>🎲 Dice Roller</h2><p>কয়টা dice?</p>
<form method='POST' action='/tile/dice'>
<select name='count'><option>1</option><option selected>2</option>
<option>3</option><option>4</option></select>
<button>Roll</button></form></div>

<div class='tile'><h2>🎯 Random Picker</h2><p>এক লাইনে একটা option লেখো।</p>
<form method='POST' action='/tile/pick'>
<textarea name='options' rows='3'
placeholder='চা&#10;কফি&#10;জুস'></textarea>
<button>Pick one</button></form>{pick_note}</div>

<div class='tile'><h2>🔢 Counter</h2>
<p class='big'>{html.escape(counter)}</p>
<form method='POST' action='/tile/counter' style='display:inline'>
<button name='action' value='inc'>+1</button></form>
<form method='POST' action='/tile/counter' style='display:inline'>
<button name='action' value='dec' class='alt'>−1</button></form>
<form method='POST' action='/tile/counter' style='display:inline'>
<button name='action' value='reset' class='alt'>Reset</button></form>
<p>Valueটা SQLite-এ থাকে — server বন্ধ হলেও থাকে।</p></div>

<div class='tile'><h2>⏱️ Stopwatch</h2>
<p class='big' id='swdisp'>00:00.00</p>
<button id='swbtn' onclick='swToggle()'>▶ Start</button>
<button class='alt' onclick='swLap()'>Lap</button>
<button class='alt' onclick='swReset()'>Reset</button>
<p id='swlaps'></p></div>

<div class='tile'><h2>⏳ Countdown Timer</h2>
<p class='big' id='cddisp'>00:00</p>
<input id='cdmin' type='number' value='5' min='0' size='3'> min
<input id='cdsec' type='number' value='0' min='0' max='59' size='3'> sec
<br><br><button onclick='cdStart()'>▶ Start</button>
<button class='alt' onclick='cdStop()'>Stop</button>
<p>শেষ হলে beep বাজবে।</p></div>

<div class='tile'><h2>🔁 Unit Converter</h2>
<form method='POST' action='/tile/convert'>
<input name='value' size='7' placeholder='100'>
<select name='from'>{unit_options}</select> →
<select name='to'>{unit_options}</select>
<input type='hidden' name='category' id='convcat' value='length'>
<br><br><button>Convert</button></form>
<p>Category মিলিয়ে বাছো — length / weight / temperature / data।
সহজ উপায়: প্রথম dropdown-এর group দেখে দুটোই একই group থেকে নাও।</p>
</div>

<div class='tile'><h2>📝 Quick Note</h2>
<form method='POST' action='/tile/note'>
<textarea name='note' rows='3'
placeholder='এখানে লিখে রাখো…'>{html.escape(note)}</textarea>
<button>💾 Save note</button></form>
<p>Note-টা SQLite-এ সেভ থাকে।</p></div>

<div class='tile'><h2>🛡️ Run Home Security Score</h2>
<p>এক ট্যাপে পুরো home security audit।</p>
<form method='POST' action='/tile/action/homescore'>
<button>Run audit</button></form></div>

<div class='tile'><h2>🪤 Honeypot Log</h2>
<p>এ পর্যন্ত <b>{hp_total}</b>টা event, <b>{hp_attempts}</b>টা
login attempt ধরা পড়েছে।</p>
<a href='http://localhost:8899/module/honeypot'>
<button class='alt'>Open honeypot log</button></a></div>

<div class='tile'><h2>🐤 Plant a Canary File</h2>
<p>data/canary_tiles ফোল্ডারে passwords.txt ফাঁদ পেতে দাও।</p>
<form method='POST' action='/tile/action/canary'>
<button>Plant canary</button></form></div>

<div class='tile'><h2>📒 Scan Devices</h2>
<p>এখনই একবার network scan — কোন কোন device আছে।</p>
<form method='POST' action='/tile/action/devices'>
<button>Scan now</button></form></div>

</div>
<h2 style='margin-top:20px'>🕘 Recent tile activity</h2>
<table><tr><th>Time</th><th>Tile</th><th>Detail</th></tr>
{act_rows}</table>
<script>{JS}</script>
</body></html>"""


class UIHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, status=200):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _redirect(self):
        self.send_response(303)
        self.send_header("Location", "/")
        self.end_headers()

    def _form(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = 0
        raw = self.rfile.read(length).decode("utf-8", "replace")
        return parse_qs(raw)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(_board_html())
        else:
            self._send("<p>Not found.</p>", status=404)

    def do_POST(self):
        form = self._form()
        path = self.path
        if path == "/tile/flip":
            result = flip_coin()
            _log("coin", result)
            _state["flash"] = f"🪙 Coin flip: <b>{result}</b>"
        elif path == "/tile/dice":
            count = form.get("count", ["2"])[0]
            try:
                rolls, total = roll_dice(int(count))
            except ValueError:
                rolls, total = roll_dice(2)
            faces = " ".join(f"[{r}]" for r in rolls)
            _log("dice", f"{faces} = {total}")
            _state["flash"] = f"🎲 Dice: <b>{faces}</b> — total <b>{total}</b>"
        elif path == "/tile/pick":
            options = form.get("options", [""])[0].splitlines()
            picked = pick_random(options)
            if picked is None:
                _state["flash"] = "🎯 আগে অন্তত একটা option লেখো।"
            else:
                _kv_set("last_pick", picked)
                _log("picker", picked)
                _state["flash"] = f"🎯 Picked: <b>{html.escape(picked)}</b>"
        elif path == "/tile/counter":
            action = form.get("action", ["inc"])[0]
            value = counter_change(action)
            _state["flash"] = f"🔢 Counter is now <b>{value}</b>"
        elif path == "/tile/convert":
            from_u = form.get("from", ["m"])[0]
            to_u = form.get("to", ["ft"])[0]
            raw_value = form.get("value", [""])[0]
            category = None
            for cat, spec in UNITS.items():
                if from_u in spec["units"] and to_u in spec["units"]:
                    category = cat
                    break
            result = (convert_units(category, from_u, to_u, raw_value)
                      if category else None)
            if result is None:
                _state["flash"] = ("🔁 Convert হলো না — value আর একই "
                                   "category-র দুটো unit ঠিকমতো দাও।")
            else:
                pretty = f"{result:,.6g}"
                _log("convert", f"{raw_value} {from_u} = {pretty} {to_u}")
                _state["flash"] = (f"🔁 <b>{html.escape(raw_value)} "
                                    f"{html.escape(from_u)} = {pretty} "
                                    f"{html.escape(to_u)}</b>")
        elif path == "/tile/note":
            note = form.get("note", [""])[0]
            _kv_set("note", note)
            _log("note", f"saved ({len(note)} chars)")
            _state["flash"] = "📝 Note saved."
        elif path == "/tile/action/homescore":
            _state["flash"] = action_homescore()
        elif path == "/tile/action/canary":
            _state["flash"] = action_canary()
        elif path == "/tile/action/devices":
            _state["flash"] = action_devices()
        else:
            self._send("<p>Not found.</p>", status=404)
            return
        self._redirect()


# -------------------------------------------------------------- lifecycle
def start():
    with _lock:
        if _state["running"]:
            return
        _db().close()
        srv = ThreadingHTTPServer(("0.0.0.0", PORT), UIHandler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        _state["server"] = srv
        _state["running"] = True


def stop():
    with _lock:
        srv = _state["server"]
        if srv is not None:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        _state["server"] = None
        _state["running"] = False


def is_running():
    return _state["running"]


# ------------------------------------------------------------ dashboard
def page():
    counter = _kv_get("counter", "0")
    note = _kv_get("note", "")
    conn = _db()
    total = conn.execute("SELECT COUNT(*) c FROM activity").fetchone()["c"]
    conn.close()
    note_line = (html.escape(note[:80]) + ("…" if len(note) > 80 else "")
                 ) if note else "—"
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop quick tiles" if running else "▶ Start quick tiles"
    return (
        f"<div class='card'><h2>🧩 Quick Tiles</h2>"
        f"<p>One-tap utility tile board — coin, dice, picker, counter, "
        f"timers, converter, quick note, plus one-tap actions into "
        f"other tools. Board: "
        f"<a href='http://localhost:{PORT}/'>localhost:{PORT}</a></p>"
        f"<form method='post' action='/module/quicktiles/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button>"
        f"</form></div>"
        f"<div class='card'><h2>📊 Board state</h2>"
        f"<span class='stat'>Counter<b>{html.escape(counter)}</b></span>"
        f"<span class='stat'>Tile actions logged<b>{total}</b></span>"
        f"<p>📝 Quick note: {note_line}</p></div>")


MODULE = {
    "id": "quicktiles",
    "name": "Quick Tiles",
    "icon": "🧩",
    "description": "One-tap utility tile board: coin, dice, picker, "
                   "counter, timers, converter, note + action tiles "
                   "into other tools.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
