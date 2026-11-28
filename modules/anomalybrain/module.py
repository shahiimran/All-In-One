"""Anomaly Brain — নেটওয়ার্কের স্বাভাবিক ছন্দ শিখে অস্বাভাবিক ঘটনা ধরা।

Learns the home network's normal rhythm from two sibling modules:

    * Device Diary  (data/devicediary.db) — when devices first appear
      and how many devices a scan normally finds at each hour.
    * Honeypot Trap (data/honeypot.db)    — when knocks / login
      attempts normally happen, and on which ports.

build_observations() normalises both sources into ONE event stream
(data/anomalybrain.db, table ``observations``). If BOTH sources are
empty or missing (fresh install), a clearly-labelled DEMO dataset is
seeded instead (~14 days of fictional rhythm, source="DEMO") so the
idea can be seen working — the UI always shows which mode produced
the data. analyze() then learns a baseline from the observations and
flags what does not fit it. Pure stdlib only. Own UI on port 8917.
"""
import html
import json
import random
import threading
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from core.db import connect, DATA_DIR

PORT = 8917
ROOT = Path(__file__).resolve().parent.parent.parent

_state = {"servers": [], "running": False, "msg": "", "baseline": None}
_lock = threading.Lock()


# ---------------------------------------------------------------- storage
def _db():
    conn = connect("anomalybrain.db")
    conn.execute("CREATE TABLE IF NOT EXISTS observations ("
                 " id INTEGER PRIMARY KEY AUTOINCREMENT,"
                 " ts TEXT, kind TEXT, source TEXT, detail TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS anomalies ("
                 " id INTEGER PRIMARY KEY AUTOINCREMENT,"
                 " ts TEXT, kind TEXT, severity TEXT, detail TEXT,"
                 " source TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS meta ("
                 " key TEXT PRIMARY KEY, value TEXT)")
    conn.commit()
    return conn


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _hour_of(ts):
    try:
        return datetime.strptime(ts, "%Y-%m-%d %H:%M:%S").hour
    except Exception:
        return None


def _read_other(name, query):
    """Read rows from a sibling module's DB, tolerantly.

    Returns [] when the file or table does not exist yet (fresh
    install) — this must NEVER crash and must NEVER create the other
    module's DB file as a side effect, so existence is checked on the
    path first (core.db.connect() would create an empty file).
    """
    if not (DATA_DIR / name).exists():
        return []
    try:
        conn = connect(name)
        try:
            return conn.execute(query).fetchall()
        finally:
            conn.close()
    except Exception:
        return []


# ------------------------------------------------------- demo seed data
# Fictional only: 203.0.113.x is the RFC 5737 documentation range,
# MACs are locally-administered (02:...), names are invented.
_DEMO_DEVICES = [
    ("Demo Router", "02:00:00:00:00:01", "192.168.1.1"),
    ("Demo Phone", "02:00:00:00:00:02", "192.168.1.10"),
    ("Demo Laptop", "02:00:00:00:00:03", "192.168.1.11"),
]


def _demo_observations():
    """~14 days of fictional rhythm + two built-in anomalies.

    Normal: router/phone/laptop seen every hour 07:00-23:00, a scan
    each hour finding 3 devices, and a honeypot knock on port 2222 a
    few times a week at sociable hours.
    Built-in anomalies (labelled DEMO like everything else here):
      * a brand-new device first seen at 03:12, and
      * a burst of 40 login attempts within one hour at 02:40
        from 203.0.113.99.
    """
    rng = random.Random(42)  # deterministic: same demo every time
    obs = []
    start = (datetime.now() - timedelta(days=13)).replace(
        hour=0, minute=0, second=0, microsecond=0)

    def ts(day, hour, minute):
        return (start + timedelta(days=day, hours=hour,
                                  minutes=minute)).strftime(
                                      "%Y-%m-%d %H:%M:%S")

    for day in range(14):
        for hour in range(7, 24):  # normal active hours 07..23
            for name, mac, ip in _DEMO_DEVICES:
                obs.append((ts(day, hour, rng.randint(0, 59)),
                            "device_seen",
                            f"{name} ({mac}) at {ip} seen, hour {hour}"))
            obs.append((ts(day, hour, rng.randint(0, 59)), "scan",
                        f"Scan found 3 devices, hour {hour}"))
    # The three known devices were first seen at normal hours, day 0.
    obs.append((ts(0, 8, 5), "device_first_seen",
                "Demo Router (02:00:00:00:00:01) at 192.168.1.1 "
                "first seen, hour 8"))
    obs.append((ts(0, 9, 20), "device_first_seen",
                "Demo Phone (02:00:00:00:00:02) at 192.168.1.10 "
                "first seen, hour 9"))
    obs.append((ts(0, 19, 45), "device_first_seen",
                "Demo Laptop (02:00:00:00:00:03) at 192.168.1.11 "
                "first seen, hour 19"))
    # Normal honeypot rhythm: a knock on 2222 a few times a week.
    for day, hour in ((1, 10), (4, 15), (8, 21), (11, 11)):
        for i in range(rng.randint(1, 2)):
            obs.append((ts(day, hour, rng.randint(0, 59)),
                        "honeypot_event",
                        f"Honeypot connection on port 2222 from "
                        f"203.0.113.10, hour {hour}"))
    # --- built-in anomaly 1: new device in the middle of the night.
    obs.append((ts(12, 3, 12), "device_first_seen",
                "Unknown device (02:00:00:00:99:99) at 192.168.1.99 "
                "first seen, hour 3"))
    # --- built-in anomaly 2: burst of 40 login attempts in one hour.
    for i in range(40):
        obs.append((ts(13, 2, 40 + (i % 20)), "honeypot_event",
                    "Honeypot login_attempt on port 2222 from "
                    "203.0.113.99, hour 2"))
    obs.sort(key=lambda r: r[0])
    return obs


# ---------------------------------------------------------- data building
def build_observations():
    """Normalise Device Diary + Honeypot data into observations.

    Rebuilds the observations table from scratch each call. Returns
    {"count": n, "mode": "real"|"DEMO"}.
    """
    obs = []  # (ts, kind, source, detail)

    devices = _read_other(
        "devicediary.db",
        "SELECT mac, ip, name, vendor, first_seen FROM devices")
    scans = _read_other(
        "devicediary.db", "SELECT ts, found, mode FROM scans")
    events = _read_other(
        "honeypot.db", "SELECT ts, ip, port, type, detail FROM events")

    for r in devices:
        hour = _hour_of(r["first_seen"] or "")
        obs.append((r["first_seen"], "device_first_seen", "real",
                    f"{r['name'] or 'Unknown device'} ({r['mac']}) at "
                    f"{r['ip'] or '?'} first seen, hour {hour}, "
                    f"vendor {r['vendor'] or 'Unknown vendor'}"))
    for r in scans:
        hour = _hour_of(r["ts"] or "")
        obs.append((r["ts"], "scan", "real",
                    f"Scan found {r['found']} devices "
                    f"(mode {r['mode']}), hour {hour}"))
    for r in events:
        hour = _hour_of(r["ts"] or "")
        obs.append((r["ts"], "honeypot_event", "real",
                    f"Honeypot {r['type']} on port {r['port']} from "
                    f"{r['ip']}, hour {hour}: {r['detail']}"))

    mode = "real"
    if not devices and not events:
        # BOTH real sources empty/missing -> clearly-labelled DEMO.
        mode = "DEMO"
        obs = [(ts, kind, "DEMO", detail)
               for ts, kind, detail in _demo_observations()]

    conn = _db()
    with conn:
        conn.execute("DELETE FROM observations")
        conn.executemany(
            "INSERT INTO observations (ts, kind, source, detail)"
            " VALUES (?,?,?,?)", obs)
        conn.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('mode', ?)",
            (mode,))
        conn.execute(
            "INSERT OR REPLACE INTO meta (key, value)"
            " VALUES ('demo_seeded', ?)",
            ("1" if mode == "DEMO" else "0",))
        conn.execute(
            "INSERT OR REPLACE INTO meta (key, value)"
            " VALUES ('built_ts', ?)", (_now(),))
    conn.close()
    return {"count": len(obs), "mode": mode}


def _data_mode():
    try:
        conn = _db()
        row = conn.execute(
            "SELECT value FROM meta WHERE key='mode'").fetchone()
        conn.close()
        return row["value"] if row else None
    except Exception:
        return None


# --------------------------------------------------------------- analysis
def analyze():
    """Learn the baseline from observations and flag anomalies.

    Baseline rules (kept deliberately simple and sane for tiny home
    datasets — see the false-positive note on the UI page):
      * Usual active hours: the most frequent hours for device
        activity (device_seen / device_first_seen / scan) that
        together contain >= 80% of all device events.
      * Usual honeypot ports: ports with >= 3 events OUTSIDE any
        burst hour (a recurring port is normal; a one-off port is
        not part of the rhythm).
      * Typical hourly honeypot count: the MEDIAN of the per-hour
        event counts. A median (not a mean) is used on purpose: a
        burst hour would inflate its own mean and hide itself. A
        burst must beat max(10, 5x the median), so a quiet network's
        normal 1-2 knocks an hour never flag.

    Flags: (1) device_first_seen at an unusual hour, (2) a honeypot
    burst hour, (3) honeypot events on a port outside the usual set.
    Results REPLACE the rows in the anomalies table. Returns the
    anomaly list (dicts with ts/kind/severity/detail/source).
    """
    conn = _db()
    rows = conn.execute(
        "SELECT ts, kind, source, detail FROM observations"
        " ORDER BY ts").fetchall()
    mode = _data_mode() or "real"
    conn.close()
    src = mode  # anomalies inherit the data's source label

    device_hours = Counter()
    first_seen = []
    hp_by_bucket = defaultdict(list)  # "YYYY-MM-DD HH" -> [row, ...]
    hp_ports_all = Counter()
    for r in rows:
        hour = _hour_of(r["ts"] or "")
        if r["kind"] in ("device_seen", "device_first_seen", "scan"):
            if hour is not None:
                device_hours[hour] += 1
        if r["kind"] == "device_first_seen":
            first_seen.append(r)
        if r["kind"] == "honeypot_event":
            hp_by_bucket[(r["ts"] or "")[:13]].append(r)
            # port is embedded in the detail text: "... on port N ..."
            try:
                port = int(r["detail"].split("on port ")[1].split(" ")[0])
            except Exception:
                port = None
            if port is not None:
                hp_ports_all[port] += 1

    # Usual active hours: busiest hours covering >= 80% of device events.
    total_dev = sum(device_hours.values())
    usual_hours = set()
    if total_dev:
        covered = 0
        for hour, count in sorted(device_hours.items(),
                                  key=lambda kv: (-kv[1], kv[0])):
            usual_hours.add(hour)
            covered += count
            if covered >= 0.8 * total_dev:
                break

    # Honeypot bursts first, so baseline ports can exclude burst hours.
    total_hp = sum(len(v) for v in hp_by_bucket.values())
    bucket_counts = sorted(len(v) for v in hp_by_bucket.values())
    if bucket_counts:
        mid = len(bucket_counts) // 2
        avg_hourly = float(bucket_counts[mid]) if len(bucket_counts) % 2 \
            else (bucket_counts[mid - 1] + bucket_counts[mid]) / 2.0
    else:
        avg_hourly = 0.0
    burst_threshold = max(10, 5 * avg_hourly)
    burst_buckets = {b for b, v in hp_by_bucket.items()
                     if len(v) > burst_threshold}

    # Usual ports: >= 3 events outside burst hours.
    hp_ports_calm = Counter()
    for bucket, bucket_rows in hp_by_bucket.items():
        if bucket in burst_buckets:
            continue
        for r in bucket_rows:
            try:
                hp_ports_calm[int(
                    r["detail"].split("on port ")[1].split(" ")[0])] += 1
            except Exception:
                pass
    usual_ports = {p for p, c in hp_ports_calm.items() if c >= 3}
    # If nothing recurs 3 times (very fresh data), fall back to every
    # port seen in calm hours — flagging everything would be noise.
    if not usual_ports:
        usual_ports = set(hp_ports_calm.keys())

    anomalies = []

    # (1) New device at an unusual hour — e.g. a new device at 3am.
    for r in first_seen:
        hour = _hour_of(r["ts"] or "")
        if hour is not None and usual_hours and hour not in usual_hours:
            anomalies.append({
                "ts": r["ts"], "kind": "new_device_unusual_hour",
                "severity": "high" if hour in (0, 1, 2, 3, 4) else "medium",
                "detail": f"New device at {hour:02d}:xx — outside the "
                          f"usual active hours "
                          f"({min(usual_hours):02d}–{max(usual_hours):02d}). "
                          f"{r['detail']}",
                "source": src})

    # (2) Honeypot burst: too many events inside a single hour.
    for bucket in sorted(burst_buckets):
        bucket_rows = hp_by_bucket[bucket]
        ips = sorted({(r["detail"].split(" from ")[-1].split(",")[0])
                      for r in bucket_rows})
        anomalies.append({
            "ts": bucket_rows[0]["ts"], "kind": "honeypot_burst",
            "severity": "high",
            "detail": f"{len(bucket_rows)} honeypot events in one hour "
                      f"({bucket}:00) — threshold was "
                      f"{burst_threshold:.0f} (max of 10 and 5x the "
                      f"typical/median hourly count {avg_hourly:.1f}). "
                      f"Source(s): {', '.join(ips[:3])}",
            "source": src})

    # (3) Honeypot event on a port that is not part of the rhythm.
    odd_ports = defaultdict(list)
    for bucket, bucket_rows in hp_by_bucket.items():
        if bucket in burst_buckets:
            continue
        for r in bucket_rows:
            try:
                port = int(r["detail"].split("on port ")[1].split(" ")[0])
            except Exception:
                continue
            if port not in usual_ports:
                odd_ports[port].append(r)
    for port, port_rows in sorted(odd_ports.items()):
        anomalies.append({
            "ts": port_rows[0]["ts"], "kind": "unusual_port",
            "severity": "medium",
            "detail": f"{len(port_rows)} honeypot event(s) on port "
                      f"{port}, which is not one of the usual ports "
                      f"({', '.join(str(p) for p in sorted(usual_ports)) or 'none learned'}). "
                      f"First: {port_rows[0]['detail']}",
            "source": src})

    baseline = {
        "usual_hours": sorted(usual_hours),
        "usual_ports": sorted(usual_ports),
        "observations": len(rows),
        "honeypot_events": total_hp,
        "avg_hourly_honeypot": round(avg_hourly, 2),
        "mode": mode,
    }
    with _lock:
        _state["baseline"] = baseline

    conn = _db()
    with conn:
        conn.execute("DELETE FROM anomalies")
        conn.executemany(
            "INSERT INTO anomalies (ts, kind, severity, detail, source)"
            " VALUES (?,?,?,?,?)",
            [(a["ts"], a["kind"], a["severity"], a["detail"], a["source"])
             for a in anomalies])
        conn.execute(
            "INSERT OR REPLACE INTO meta (key, value)"
            " VALUES ('baseline', ?)", (json.dumps(baseline),))
        conn.execute(
            "INSERT OR REPLACE INTO meta (key, value)"
            " VALUES ('analyzed_ts', ?)", (_now(),))
    conn.close()
    return anomalies


def build_and_analyze():
    info = build_observations()
    anomalies = analyze()
    return info, anomalies


def _last_baseline():
    if _state.get("baseline"):
        return _state["baseline"]
    try:
        conn = _db()
        row = conn.execute(
            "SELECT value FROM meta WHERE key='baseline'").fetchone()
        conn.close()
        if row:
            return json.loads(row["value"])
    except Exception:
        pass
    return None


# ---------------------------------------------------------------- web UI
CSS = "body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;margin:0}main{max-width:760px;margin:0 auto;padding:16px}.card{background:#1e293b;border-radius:12px;padding:16px;margin-bottom:12px}input{padding:8px;width:70%}button{background:#2563eb;color:#fff;border:0;padding:8px 14px;border-radius:8px;cursor:pointer}button.danger{background:#b91c1c}table{width:100%;border-collapse:collapse}td,th{padding:6px 8px;border-bottom:1px solid #334155;text-align:left;word-break:break-all}a{color:#7dd3fc}.sev-high{color:#f87171;font-weight:bold}.sev-medium{color:#fbbf24;font-weight:bold}.sev-low{color:#94a3b8}.demo{background:#7c2d12;border-radius:8px;padding:8px 12px}.real{background:#14532d;border-radius:8px;padding:8px 12px}"

_SEV_ICON = {"high": "🔴", "medium": "🟠", "low": "⚪"}


def _ui_page():
    conn = _db()
    anomalies = conn.execute(
        "SELECT * FROM anomalies ORDER BY ts").fetchall()
    obs_count = conn.execute(
        "SELECT COUNT(*) c FROM observations").fetchone()["c"]
    conn.close()
    mode = _data_mode()
    baseline = _last_baseline()
    msg = html.escape(_state.get("msg") or "")

    if mode == "DEMO":
        banner = ("<div class='demo'>🧪 <b>DEMO data</b> — Device Diary "
                  "and Honeypot were both empty, so a fictional 14-day "
                  "dataset was seeded (source = DEMO). The anomalies "
                  "below include the two built-in demo anomalies.</div>")
    elif mode == "real":
        banner = ("<div class='real'>✅ <b>REAL data</b> — built from "
                  "your actual Device Diary + Honeypot records.</div>")
    else:
        banner = ("<div class='card'>No data built yet — press the "
                  "button below.</div>")

    base_html = "<p>No baseline yet — build + analyse first.</p>"
    if baseline:
        hours = baseline.get("usual_hours") or []
        hours_txt = (f"{min(hours):02d}:00–{max(hours):02d}:00 "
                     f"({len(hours)} hours)") if hours else "none learned"
        ports_txt = ", ".join(str(p) for p in
                              baseline.get("usual_ports") or []) or "none"
        base_html = (f"<p>Observations counted: "
                     f"<b>{baseline.get('observations', 0)}</b> · "
                     f"Honeypot events: "
                     f"<b>{baseline.get('honeypot_events', 0)}</b> "
                     f"(avg {baseline.get('avg_hourly_honeypot', 0)}/hour)"
                     f"</p><p>Usual active hours: <b>{hours_txt}</b></p>"
                     f"<p>Usual honeypot ports: <b>{ports_txt}</b></p>")

    arows = "".join(
        f"<tr><td>{html.escape(r['ts'] or '')}</td>"
        f"<td>{html.escape(r['kind'])}</td>"
        f"<td class='sev-{html.escape(r['severity'])}'>"
        f"{_SEV_ICON.get(r['severity'], '')} "
        f"{html.escape(r['severity'])}</td>"
        f"<td>{html.escape(r['detail'])}</td>"
        f"<td>{html.escape(r['source'] or '')}</td></tr>"
        for r in anomalies)
    if not arows:
        arows = ("<tr><td colspan='5'>No anomalies found in the last "
                 "analysis (or none run yet).</td></tr>")

    body = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><title>Anomaly Brain</title><style>{CSS}</style></head><body><main>
<div class='card'><h2>🧠 Anomaly Brain</h2>
<p>Learns your home network's normal rhythm from Device Diary + Honeypot data, then flags what does not fit: a new device at 3am, a burst of login attempts, a knock on a port nobody usually touches.</p>
<p>{msg}</p>{banner}
<form method='post' action='/analyze'><button type='submit'>Build data + Analyse</button></form>
<p>Observations stored: {obs_count}</p></div>
<div class='card'><h2>📏 Learned baseline</h2>{base_html}</div>
<div class='card'><h2>🚨 Anomalies ({len(anomalies)})</h2><table><tr><th>Time</th><th>Kind</th><th>Severity</th><th>Detail</th><th>Source</th></tr>{arows}</table></div>
<div class='card'><h2>ℹ️ What is anomaly detection?</h2>
<p>Instead of looking for known-bad signatures, anomaly detection first learns what <b>normal</b> looks like for THIS network (which hours are busy, which ports get knocked, how often), then reports anything that breaks the pattern. A new device is not automatically bad — but a new device at 03:12, when your home is normally asleep, is worth a look.</p>
<p><b>False-positive limits, honestly:</b> with only a few days of data the baseline is shaky — a guest's phone, a holiday lie-in, or an update storm can all look "anomalous". Treat flags as questions ("do I recognise this?"), not verdicts. The more real days of Device Diary + Honeypot data it learns from, the fewer false alarms.</p></div>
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
        self.rfile.read(length)
        path = urlparse(self.path).path
        if path == "/analyze":
            info, anomalies = build_and_analyze()
            _state["msg"] = (f"Built {info['count']} observations "
                             f"({info['mode']} data) — "
                             f"{len(anomalies)} anomaly(ies) found.")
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
    acount = conn.execute("SELECT COUNT(*) c FROM anomalies").fetchone()["c"]
    conn.close()
    mode = _data_mode() or "not built yet"
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop" if running else "▶ Start"
    return (
        f"<div class='card'><h2>🧠 Anomaly Brain</h2>"
        f"<p>Learns your network's rhythm from Device Diary + Honeypot "
        f"data and flags anomalies (new device at 3am, login bursts, "
        f"unusual ports).</p>"
        f"<form method='post' action='/module/anomalybrain/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button></form>"
        f"<p>Data mode: <b>{html.escape(str(mode))}</b> · "
        f"Anomalies in last analysis: <b>{acount}</b></p>"
        f"<p>Open the full UI: <a class='btn primary' "
        f"href='http://127.0.0.1:{PORT}/' target='_blank'>"
        f"Anomaly Brain UI :{PORT}</a></p></div>"
    )


MODULE = {
    "id": "anomalybrain",
    "name": "Anomaly Brain",
    "icon": "🧠",
    "description": "Learns your network's normal rhythm from Device "
                   "Diary + Honeypot data and flags anomalies.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
