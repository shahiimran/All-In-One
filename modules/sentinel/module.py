"""Sentinel Self Audit — নিজের network-এর staged security audit। :8921

Inspired by the ARCHITECTURE of pro scanner platforms (e.g. Sn1per):
a staged pipeline that ends in ONE consolidated report. All code
here is original, and the scope is strictly DEFENSIVE — it audits
only the user's OWN devices/network, by observation only.

Pipeline:
    Stage 1  Host discovery   — reuses Device Diary's discovery
    Stage 2  Port scan        — reuses Door Knocker's port list
    Stage 3  Service ID       — safe connect-and-read banner probes
    Stage 4  Config checks    — rule-based findings (Telnet/FTP open,
                                databases on the LAN, web admin panels,
                                our own honeypot recognised as a trap)
    Stage 5  Report           — per-host findings with severity,
                                meaning and fix, saved to SQLite

HARD LIMITS (enforced in code, not just in text):
    * Targets must be localhost or private LAN ranges
      10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 — anything else is
      REFUSED with a clear message before any socket is opened.
    * NO exploitation, NO brute force, NO credential attempts,
      NO attack payloads. Connect, read the banner, close. That's it.

Reports live in data/sentinel.db (SQLite, gitignored). Pure stdlib.
"""
import html
import importlib.util
import ipaddress
import json
import re
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from core.db import connect

PORT = 8921
ROOT = Path(__file__).resolve().parent.parent.parent
CONNECT_TIMEOUT = 0.5
BANNER_TIMEOUT = 0.7
WORKERS = 24
MAX_HOSTS = 16

ALLOWED_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]

# Fallback port list if Door Knocker cannot be loaded (same shape).
_FALLBACK_PORTS = [
    (21, "FTP", ""), (22, "SSH", ""), (23, "Telnet", ""),
    (80, "HTTP", ""), (443, "HTTPS", ""), (445, "SMB", ""),
    (2222, "SSH (alt)", ""), (2323, "Telnet (alt)", ""),
    (3306, "MySQL", ""), (3389, "RDP", ""), (5900, "VNC", ""),
    (8080, "HTTP (alt)", ""), (8081, "HTTP (alt)", ""),
    (8899, "All In One Dashboard", ""),
]

# Ports where services usually wait for the client to speak first and
# answer a plain HTTP request — a read-only GET is the standard,
# harmless way to identify them.
HTTP_PROBE_PORTS = {80, 631, 8000, 8080, 8081, 8888, 8899} | set(
    range(8901, 8922))

# Fingerprints of OUR OWN honeypot (modules/honeypot) so the audit
# recognises the trap instead of crying wolf about it.
HONEYPOT_SSH_BANNER = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"
HONEYPOT_PORTS = {2222, 2323, 8081}

DB_PORTS = {3306, 5432, 6379, 27017, 9200}
PLAIN_HTTP_PORTS = {80, 8000, 8080, 8081, 8888}

_state = {"server": None, "running": False, "auditing": False,
          "progress": ""}
_lock = threading.Lock()
_siblings = {}


# ---------------------------------------------------------------- storage
def _db():
    conn = connect("sentinel.db")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS audits ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT,"
        " ts TEXT, mode TEXT, targets TEXT, status TEXT,"
        " counts TEXT, duration REAL, report TEXT)")
    conn.commit()
    return conn


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _store_audit(report):
    conn = _db()
    with conn:
        cur = conn.execute(
            "INSERT INTO audits (ts, mode, targets, status, counts,"
            " duration, report) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (report["ts"], report["mode"],
             ", ".join(report["targets"]), report["status"],
             json.dumps(report["counts"]), round(report["duration"], 2),
             json.dumps(report)))
    rid = cur.lastrowid
    conn.close()
    return rid


def _get_audit(audit_id=None):
    conn = _db()
    if audit_id:
        row = conn.execute(
            "SELECT report FROM audits WHERE id = ?",
            (audit_id,)).fetchone()
    else:
        row = conn.execute(
            "SELECT report FROM audits ORDER BY id DESC LIMIT 1"
        ).fetchone()
    conn.close()
    if not row:
        return None
    try:
        return json.loads(row["report"])
    except Exception:
        return None


def _history(limit=10):
    conn = _db()
    rows = conn.execute(
        "SELECT id, ts, mode, targets, status, counts, duration"
        " FROM audits ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return rows


# ------------------------------------------------------- sibling modules
def _load_sibling(name):
    """Load another All In One module, reusing the dashboard's live
    instance when present (registry names: 'aio_module_<folder>')."""
    if name in _siblings:
        return _siblings[name]
    mod = sys.modules.get(f"aio_module_{name}")
    if mod is None:
        try:
            if str(ROOT) not in sys.path:
                sys.path.insert(0, str(ROOT))
            mod_file = ROOT / "modules" / name / "module.py"
            spec = importlib.util.spec_from_file_location(
                f"aio_module_{name}_sentinel", mod_file)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
        except Exception:
            mod = None
    _siblings[name] = mod
    return mod


def _port_list():
    dk = _load_sibling("doorknocker")
    if dk is not None and getattr(dk, "PORTS", None):
        return list(dk.PORTS)
    return list(_FALLBACK_PORTS)


# ------------------------------------------------------- target safety
def classify_target(raw):
    """Validate an audit target. Returns (ok, ip, reason).

    Only localhost and the three private LAN ranges are allowed —
    this is the hard scope limit of the whole module.
    """
    raw = (raw or "").strip()
    if not raw:
        return False, None, "কোনো target দেওয়া হয়নি।"
    try:
        ip = ipaddress.ip_address(raw)
        ip_str = str(ip)
    except ValueError:
        if not re.match(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$",
                        raw) or ".." in raw or len(raw) > 253:
            return False, None, (f"❌ '{raw}' ঠিক IP বা hostname নয়।")
        try:
            ip_str = socket.gethostbyname(raw)
            ip = ipaddress.ip_address(ip_str)
        except Exception:
            return False, None, (f"❌ '{raw}' resolve করা যায়নি — "
                                 "এমন target audit করা হবে না।")
    if ip.is_loopback:
        return True, ip_str, "localhost"
    for net in ALLOWED_NETS:
        if ip in net:
            return True, ip_str, f"private LAN ({net})"
    return False, None, (
        f"🚫 REFUSED: {ip_str} public/internet address — Sentinel শুধু "
        "নিজের device আর নিজের LAN (10.x, 172.16–31.x, 192.168.x) "
        "audit করে। অন্যের network scan করা এই tool-এর কাজ নয়।")


def _own_ips():
    ips = {"127.0.0.1"}
    try:
        ips.add(socket.gethostbyname(socket.gethostname()))
    except Exception:
        pass
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect(("192.168.1.1", 80))  # UDP connect sends nothing
        ips.add(probe.getsockname()[0])
        probe.close()
    except Exception:
        pass
    return ips


# ------------------------------------------------------------- stage 1
def stage_discovery():
    """Reuse Device Diary's discovery. Returns (entries, mode) where
    entries only contains targets inside the allowed scope."""
    dd = _load_sibling("devicediary")
    if dd is None:
        return [], "unavailable"
    try:
        entries, mode = dd.discover_devices()
    except Exception:
        return [], "unavailable"
    allowed = []
    for e in entries:
        ok, ip, _reason = classify_target(e.get("ip", ""))
        if ok:
            allowed.append({"ip": ip, "name": e.get("name", ""),
                            "mac": e.get("mac", "")})
    return allowed, mode


# ------------------------------------------------------- stage 2 + 3
def _clean_banner(raw_bytes, limit=160):
    text = raw_bytes.decode("utf-8", "replace")
    text = "".join(ch if (ch.isprintable() or ch in "\r\n") else "."
                   for ch in text)
    return " ".join(text.split())[:limit]


def probe_port(ip, port):
    """Connect, read the banner, close. For web-style ports, send one
    plain read-only GET first (standard service identification).
    Returns (is_open, display_banner, full_banner). The full banner
    (up to ~1000 chars) is what service ID and the honeypot
    fingerprints match against; the display one is capped at 160.
    No payloads, no credentials, ever."""
    try:
        sock = socket.create_connection((ip, port),
                                        timeout=CONNECT_TIMEOUT)
    except Exception:
        return False, "", ""
    banner = ""
    try:
        sock.settimeout(BANNER_TIMEOUT)
        if port in HTTP_PROBE_PORTS:
            try:
                sock.sendall(b"GET / HTTP/1.0\r\nHost: audit\r\n\r\n")
            except Exception:
                pass
        cap = 4096 if port in HTTP_PROBE_PORTS else 1024
        chunks = []
        total = 0
        while total < cap:
            try:
                data = sock.recv(cap - total)
            except Exception:
                break
            if not data:
                break
            chunks.append(data)
            total += len(data)
            if port not in HTTP_PROBE_PORTS:
                break  # one banner read is enough for banner protocols
        if chunks:
            banner = _clean_banner(b"".join(chunks), limit=1000)
    except Exception:
        pass
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return True, banner[:160], banner


def identify_service(port, expected, banner):
    """Name the service from its banner when possible."""
    b = banner or ""
    low = b.lower()
    if b.startswith("SSH-"):
        return "SSH — " + b.split("\r")[0][:60]
    if b.startswith("HTTP/"):
        server = ""
        m = re.search(r"Server:\s*([^\r\n]+)", b)
        if m:
            server = " (" + m.group(1).strip()[:50] + ")"
        title = ""
        m = re.search(r"<title>([^<]{1,60})</title>", b, re.I)
        if m:
            title = " — page: " + m.group(1).strip()
        return "HTTP" + server + title
    if low.startswith("220") and "ftp" in low:
        return "FTP — " + b[:60]
    if low.startswith("220"):
        return "Mail/FTP-style banner — " + b[:60]
    if port in DB_PORTS and b:
        return expected + " (banner seen)"
    if b:
        return expected + " — banner: " + b[:60]
    if port in (443, 8443):
        return expected + " (TLS — banner not readable, স্বাভাবিক)"
    return expected


def is_honeypot(port, banner):
    """Recognise OUR OWN honeypot by its fingerprints."""
    if port not in HONEYPOT_PORTS:
        return False
    b = banner or ""
    if port == 2222 and b.startswith(HONEYPOT_SSH_BANNER):
        return True
    if port == 8081 and "Router Admin" in b:
        return True
    if port == 2323 and "Ubuntu 22.04 LTS" in b and "login:" in b:
        return True
    return False


def scan_host(ip, ports):
    """Stage 2+3 for one host: probe every port, identify services."""
    results = {}

    def _one(item):
        port, expected, note = item
        is_open, banner, full = probe_port(ip, port)
        if is_open:
            results[port] = {
                "port": port, "expected": expected, "dk_note": note,
                "banner": banner,
                "identified": identify_service(port, expected, full),
                "honeypot": is_honeypot(port, full),
            }
        return None

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        list(pool.map(_one, ports))
    return [results[p] for p in sorted(results)]


# ------------------------------------------------------------- stage 4
def _finding(ip, info, severity, title, meaning, fix):
    return {"host": ip, "port": info["port"], "severity": severity,
            "title": title, "service": info["identified"],
            "meaning": meaning, "fix": fix}


def checks_for_host(ip, open_infos, is_local):
    """Rule-based safe configuration checks — observation + advice."""
    findings = []
    for info in open_infos:
        port = info["port"]
        if info["honeypot"]:
            findings.append(_finding(
                ip, info, "info",
                "All In One Honeypot (তোমার নিজের ফাঁদ)",
                "এটা আসল service নয় — তোমার নিজের Honeypot Trap, "
                "আক্রমণকারীকে ধরার জন্য সাজানো।",
                "কিছু করতে হবে না — এটা ঠিকঠাক কাজ করছে।"))
        elif port == 23 or port == 2323:
            findings.append(_finding(
                ip, info, "high", "Telnet খোলা আছে",
                "Telnet password সহ সবকিছু খোলা (plaintext) পাঠায় — "
                "একই WiFi-র কেউ সহজে শুনে নিতে পারে।",
                "Telnet বন্ধ করে SSH ব্যবহার করো। Router-এর settings-এ "
                "গিয়ে Telnet/remote management off করো।"))
        elif port in DB_PORTS:
            findings.append(_finding(
                ip, info, "high", "Database LAN-এ খোলা",
                "Database সরাসরি network-এ খোলা থাকলে একই LAN-এর যে "
                "কেউ connect করার চেষ্টা করতে পারে।",
                "Database শুধু localhost (127.0.0.1) থেকে শুনতে দাও "
                "(bind-address), শক্ত password দাও, LAN-এর বাইরে "
                "কখনোই expose করো না।"))
        elif port == 5900:
            findings.append(_finding(
                ip, info, "high", "VNC (remote screen) খোলা",
                "VNC দিয়ে পুরো screen control করা যায় — দুর্বল "
                "password হলেই বিপদ।",
                "VNC বন্ধ রাখো বা শক্ত password + শুধু নিজের LAN-এ "
                "সীমাবদ্ধ রাখো।"))
        elif port == 21:
            findings.append(_finding(
                ip, info, "medium", "FTP খোলা আছে",
                "FTP পুরনো protocol — password খোলা পাঠায়।",
                "সম্ভব হলে FTP বন্ধ করে SFTP/SCP ব্যবহার করো।"))
        elif port == 445 or port == 139:
            findings.append(_finding(
                ip, info, "medium", "Windows file sharing (SMB) খোলা",
                "SMB ransomware-এর প্রিয় target — LAN-এর বাইরে গেলে "
                "মারাত্মক ঝুঁকি।",
                "দরকার না হলে file sharing বন্ধ রাখো; router-এ যেন "
                "internet থেকে SMB না আসে সেটা নিশ্চিত করো।"))
        elif port == 3389:
            findings.append(_finding(
                ip, info, "medium", "Remote Desktop (RDP) খোলা",
                "RDP খোলা থাকলে password guess করার চেষ্টা চলে।",
                "দরকার না হলে RDP বন্ধ রাখো; রাখলে শক্ত password + "
                "account lockout চালু করো।"))
        elif port == 1723:
            findings.append(_finding(
                ip, info, "medium", "PPTP VPN (পুরনো)",
                "PPTP-এর নিরাপত্তা দুর্বল বলে পরিচিত।",
                "সম্ভব হলে WireGuard/OpenVPN-এ যাও।"))
        elif port == 111:
            findings.append(_finding(
                ip, info, "medium", "RPCbind খোলা",
                "সাধারণ device-এ RPCbind public/LAN-এ খোলা থাকার "
                "কথা নয়।",
                "দরকার না হলে rpcbind service বন্ধ করো।"))
        elif port in PLAIN_HTTP_PORTS:
            findings.append(_finding(
                ip, info, "low", "Plain HTTP (unencrypted) web service",
                "HTTP-তে login করলে password খোলা যেতে পারে — একই "
                "LAN-এর কেউ দেখতে পারে।",
                "সম্ভব হলে HTTPS ব্যবহার করো; admin panel হলে শুধু "
                "নিজের device থেকে খোলো।"))
        elif port == 8899:
            findings.append(_finding(
                ip, info, "info", "All In One Dashboard reachable",
                "তোমার নিজের All In One dashboard এই port-এ — LAN-এর "
                "অন্য device থেকেও খোলা যায়।",
                "নিজের network হলে ঠিক আছে; অচেনা WiFi-তে dashboard "
                "চালু রাখবে না।"))
        elif 8901 <= port <= 8921:
            findings.append(_finding(
                ip, info, "info", "All In One module UI",
                "এটা All In One-এরই একটা module-এর নিজস্ব UI page।",
                "কিছু করতে হবে না — নিজের tool।"))
        elif port in (22, 2222):
            findings.append(_finding(
                ip, info, "info", "SSH খোলা",
                "নিজের device-এ SSH স্বাভাবিক — remote login-এর দরজা।",
                "Password-এর বদলে key login ব্যবহার করো, root login "
                "বন্ধ রাখো।"))
        elif port in (443, 8443):
            findings.append(_finding(
                ip, info, "info", "HTTPS (encrypted web)",
                "Encrypted web service — এটাই নিরাপদ পথ।",
                "কিছু করতে হবে না।"))
        elif port == 53:
            findings.append(_finding(
                ip, info, "info", "DNS service",
                "Router-এ DNS স্বাভাবিক।",
                "Router-এর firmware update রাখলেই হবে।"))
        else:
            findings.append(_finding(
                ip, info, "info",
                f"{info['expected']} খোলা আছে",
                info["dk_note"] or
                "এই port-এ একটা service চলছে — নিজের হলে স্বাভাবিক।",
                "চিনতে না পারলে কোন app এই port ব্যবহার করছে খুঁজে "
                "দেখো; অচেনা হলে app-টা বন্ধ করে দাও।"))
    return findings


# ------------------------------------------------------------- pipeline
def run_audit(mode, custom_target=""):
    """Run the full staged audit synchronously. Returns the report
    dict (also stored). Refused targets return a 'refused' report —
    no socket is opened for them, ever."""
    started = time.time()
    ts = _now()
    ports = _port_list()

    if mode == "custom":
        ok, ip, reason = classify_target(custom_target)
        if not ok:
            report = {"ts": ts, "mode": mode, "targets": [],
                      "status": "refused", "reason": reason,
                      "duration": time.time() - started,
                      "stages": {}, "hosts": [],
                      "counts": {"high": 0, "medium": 0, "low": 0,
                                 "info": 0}}
            _store_audit(report)
            return report
        targets = [{"ip": ip, "name": custom_target.strip(), "mac": ""}]
        discovery_note = f"Custom target {custom_target} → {ip} ({reason})"
    elif mode == "lan":
        entries, dmode = stage_discovery()
        targets = [{"ip": "127.0.0.1", "name": "This device (localhost)",
                    "mac": ""}]
        seen = {"127.0.0.1"}
        for e in entries:
            if e["ip"] not in seen and len(targets) < MAX_HOSTS:
                targets.append(e)
                seen.add(e["ip"])
        discovery_note = (f"Device Diary discovery (mode: {dmode}) — "
                          f"{len(entries)} in-scope host(s) found")
    else:  # localhost
        targets = [{"ip": "127.0.0.1", "name": "This device (localhost)",
                    "mac": ""}]
        discovery_note = "Localhost only"

    own = _own_ips()
    hosts = []
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    total_open = 0
    for t in targets:
        ip = t["ip"]
        open_infos = scan_host(ip, ports)
        total_open += len(open_infos)
        findings = checks_for_host(ip, open_infos, ip in own)
        for f in findings:
            counts[f["severity"]] += 1
        if not open_infos:
            findings.append({
                "host": ip, "port": None, "severity": "info",
                "title": "কোনো common port খোলা নেই",
                "service": "—",
                "meaning": "এই host-এ যাচাই করা common port-গুলোর "
                           "একটাও খোলা পাওয়া যায়নি।",
                "fix": "কিছু করতে হবে না — ভালো অবস্থা।"})
            counts["info"] += 1
        hosts.append({"ip": ip, "name": t.get("name", ""),
                      "mac": t.get("mac", ""), "open": open_infos,
                      "findings": findings})

    report = {
        "ts": ts, "mode": mode,
        "targets": [t["ip"] for t in targets],
        "status": "done", "reason": "",
        "duration": time.time() - started,
        "stages": {
            "discovery": discovery_note,
            "ports_per_host": len(ports),
            "hosts_scanned": len(targets),
            "open_ports": total_open,
            "services_identified":
                sum(len(h["open"]) for h in hosts),
            "checks": "rule-based (Telnet/FTP/DB/SMB/RDP/VNC/HTTP/"
                      "honeypot recognition)",
        },
        "hosts": hosts, "counts": counts,
    }
    _store_audit(report)
    return report


def _audit_thread(mode, custom_target):
    try:
        _state["progress"] = "Stage 1–4 চলছে…"
        run_audit(mode, custom_target)
    except Exception as exc:  # an audit must never kill the UI server
        _state["progress"] = f"⚠️ Audit failed: {exc}"
    finally:
        _state["auditing"] = False


# ---------------------------------------------------------------- web UI
STYLE = """
body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;margin:24px}
h1{font-size:22px} h2{font-size:17px;margin:18px 0 8px}
h3{font-size:15px;margin:14px 0 6px}
table{border-collapse:collapse;width:100%}
td,th{border:1px solid #334155;padding:6px 8px;text-align:left;
font-size:13px;vertical-align:top}
input,select{padding:8px;background:#0f172a;color:#e2e8f0;
border:1px solid #334155;border-radius:6px}
button{padding:8px 16px;background:#2563eb;color:#fff;border:0;
border-radius:6px;cursor:pointer}
.stat{display:inline-block;background:#1e293b;border-radius:8px;
padding:8px 12px;margin:0 8px 8px 0}
.stat b{font-size:18px;display:block}
.sev-high{color:#f87171;font-weight:bold}
.sev-medium{color:#fbbf24;font-weight:bold}
.sev-low{color:#7dd3fc;font-weight:bold}
.sev-info{color:#94a3b8;font-weight:bold}
.stage{display:inline-block;background:#1e293b;border-radius:8px;
padding:6px 10px;margin:0 6px 6px 0;font-size:13px}
.warn{color:#fbbf24}.bad{color:#f87171}
a{color:#7dd3fc} code{background:#1e293b;padding:1px 5px;border-radius:4px}
"""

SEV_ICON = {"high": "🔴", "medium": "🟠", "low": "🔵", "info": "⚪"}


def _report_html(report):
    if report is None:
        return "<p>No audit yet — উপরে থেকে একটা audit চালাও।</p>"
    if report.get("status") == "refused":
        return (f"<div class='card'><h2>🚫 Audit refused</h2>"
                f"<p class='bad'>{html.escape(report.get('reason', ''))}"
                f"</p><p>{html.escape(report.get('ts', ''))}</p></div>")
    st = report.get("stages", {})
    c = report.get("counts", {})
    parts = [
        f"<h2>📋 Audit report — {html.escape(report.get('ts', ''))} "
        f"({html.escape(report.get('mode', ''))}, "
        f"{report.get('duration', 0):.1f}s)</h2>",
        "<div>"
        f"<span class='stage'>① Discovery: "
        f"{html.escape(str(st.get('discovery', '')))}</span>"
        f"<span class='stage'>② Port scan: "
        f"{st.get('ports_per_host', 0)} ports × "
        f"{st.get('hosts_scanned', 0)} host(s)</span>"
        f"<span class='stage'>③ Services identified: "
        f"{st.get('services_identified', 0)}</span>"
        f"<span class='stage'>④ Checks: "
        f"{html.escape(str(st.get('checks', '')))}</span>"
        f"<span class='stage'>⑤ Report: saved</span></div>",
        "<div>"
        f"<span class='stat'>🔴 High<b>{c.get('high', 0)}</b></span>"
        f"<span class='stat'>🟠 Medium<b>{c.get('medium', 0)}</b></span>"
        f"<span class='stat'>🔵 Low<b>{c.get('low', 0)}</b></span>"
        f"<span class='stat'>⚪ Info<b>{c.get('info', 0)}</b></span>"
        f"<span class='stat'>Open ports<b>{st.get('open_ports', 0)}"
        f"</b></span></div>",
    ]
    for host in report.get("hosts", []):
        name = html.escape(host.get("name") or "")
        parts.append(
            f"<h3>🖥️ {html.escape(host['ip'])}"
            f"{(' — ' + name) if name else ''}</h3>")
        if host["open"]:
            rows = "".join(
                f"<tr><td>{o['port']}</td>"
                f"<td>{html.escape(o['identified'])}</td>"
                f"<td>{html.escape(o['banner'] or '—')}</td></tr>"
                for o in host["open"])
            parts.append(
                "<table><tr><th>Port</th><th>Service</th>"
                f"<th>Banner</th></tr>{rows}</table>")
        rows = "".join(
            f"<tr><td class='sev-{f['severity']}'>"
            f"{SEV_ICON.get(f['severity'], '')} {f['severity']}</td>"
            f"<td><b>{html.escape(f['title'])}</b>"
            f"{(' (port ' + str(f['port']) + ')') if f['port'] else ''}"
            f"<br>{html.escape(f['meaning'])}</td>"
            f"<td>{html.escape(f['fix'])}</td></tr>"
            for f in host["findings"])
        parts.append(
            "<table><tr><th>Severity</th><th>Finding — মানে কী</th>"
            f"<th>Fix — কী করবে</th></tr>{rows}</table>")
    return "".join(parts)


def _ui_page(audit_id=None):
    report = _get_audit(audit_id)
    hist = _history(10)
    rows = ""
    for r in hist:
        try:
            counts = json.loads(r["counts"] or "{}")
        except Exception:
            counts = {}
        rows += (
            f"<tr><td>{html.escape(r['ts'])}</td>"
            f"<td>{html.escape(r['mode'])}</td>"
            f"<td>{html.escape(r['targets'] or '—')}</td>"
            f"<td>{html.escape(r['status'])}</td>"
            f"<td>🔴{counts.get('high', 0)} 🟠{counts.get('medium', 0)} "
            f"🔵{counts.get('low', 0)} ⚪{counts.get('info', 0)}</td>"
            f"<td><a href='/?audit={r['id']}'>view</a></td></tr>")
    if not rows:
        rows = "<tr><td colspan='6'>No audits yet.</td></tr>"
    running_note = ""
    if _state["auditing"]:
        running_note = ("<p class='warn'>⏳ Audit চলছে… "
                        f"{html.escape(_state['progress'])} "
                        "(page auto-refresh হবে)</p>"
                        "<meta http-equiv='refresh' content='3'>")
    return f"""<!DOCTYPE html><html><head><meta charset='utf-8'>
<title>Sentinel Self Audit</title><style>{STYLE}</style></head><body>
<h1>🛡️ Sentinel Self Audit — নিজের network-এর staged audit</h1>
<p>Stage 1 discovery → Stage 2 port scan → Stage 3 service ID →
Stage 4 safe checks → Stage 5 একটাই report। শুধু <b>নিজের device /
নিজের LAN</b> — public IP দিলে tool নিজেই refuse করবে। কোনো
exploit, brute force বা login attempt নেই — শুধু দেখা আর পরামর্শ।</p>
{running_note}
<form method='POST' action='/audit'>
<label><input type='radio' name='mode' value='localhost' checked>
 এই device (localhost)</label>
<label><input type='radio' name='mode' value='lan'>
 আমার LAN (Device Diary-র device-গুলো)</label>
<label><input type='radio' name='mode' value='custom'>
 Custom target:</label>
<input name='target' placeholder='192.168.1.1' size='16'>
<button type='submit'>🛡️ Run audit</button></form>
{_report_html(report)}
<h2>🕘 Audit history</h2>
<table><tr><th>Time</th><th>Mode</th><th>Targets</th><th>Status</th>
<th>Findings</th><th></th></tr>{rows}</table>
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

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path not in ("/", "/index.html"):
            self._send("<p>Not found.</p>", status=404)
            return
        audit_id = None
        qs = parse_qs(parsed.query)
        if qs.get("audit"):
            try:
                audit_id = int(qs["audit"][0])
            except ValueError:
                audit_id = None
        self._send(_ui_page(audit_id))

    def do_POST(self):
        if self.path != "/audit":
            self._send("<p>Not found.</p>", status=404)
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = 0
        raw = self.rfile.read(length).decode("utf-8", "replace")
        form = parse_qs(raw)
        mode = form.get("mode", ["localhost"])[0]
        target = form.get("target", [""])[0]
        if mode not in ("localhost", "lan", "custom"):
            mode = "localhost"
        if mode == "custom":
            ok, _ip, _reason = classify_target(target)
            if not ok:
                # Record the refusal synchronously (no sockets used).
                run_audit("custom", target)
                self._redirect()
                return
        with _lock:
            if not _state["auditing"]:
                _state["auditing"] = True
                _state["progress"] = "শুরু হয়েছে…"
                threading.Thread(target=_audit_thread,
                                 args=(mode, target),
                                 daemon=True).start()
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
    latest = _get_audit()
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop sentinel" if running else "▶ Start sentinel"
    summary = "<p>No audit run yet.</p>"
    if latest and latest.get("status") == "done":
        c = latest.get("counts", {})
        summary = (
            f"<span class='stat'>Last audit<b>"
            f"{html.escape(latest.get('ts', ''))}</b></span>"
            f"<span class='stat'>🔴 High<b>{c.get('high', 0)}</b></span>"
            f"<span class='stat'>🟠 Medium<b>{c.get('medium', 0)}"
            f"</b></span>"
            f"<span class='stat'>🔵 Low<b>{c.get('low', 0)}</b></span>"
            f"<span class='stat'>⚪ Info<b>{c.get('info', 0)}</b></span>")
    elif latest and latest.get("status") == "refused":
        summary = ("<p>Last audit attempt was <b>refused</b> "
                   "(out-of-scope target) — ঠিক এমনটাই হওয়ার কথা।</p>")
    return (
        f"<div class='card'><h2>🛡️ Sentinel Self Audit</h2>"
        f"<p>Staged audit of YOUR OWN network: discovery → port scan "
        f"→ service ID → safe config checks → one report. "
        f"Localhost/LAN only — public targets are refused. "
        f"UI: <a href='http://localhost:{PORT}/'>localhost:{PORT}</a>"
        f"</p>"
        f"<form method='post' action='/module/sentinel/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button>"
        f"</form></div>"
        f"<div class='card'><h2>📊 Latest</h2>{summary}</div>")


MODULE = {
    "id": "sentinel",
    "name": "Sentinel Self Audit",
    "icon": "🛡️",
    "description": "Staged self-audit of your own network: discovery, "
                   "port scan, service ID, safe checks, one report. "
                   "LAN/localhost only.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
