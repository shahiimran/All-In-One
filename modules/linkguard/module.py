"""Phishing Link Guard — সন্দেহজনক লিংক পরীক্ষা। Port 8901."""
import base64
import html
import ipaddress
import json
import os
import re
import threading
import urllib.error
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

from core.db import connect

PORT = 8901
_state = {"servers": [], "running": False}
_lock = threading.Lock()

BRANDS = ["google","facebook","youtube","instagram","whatsapp","bkash","nagad","rocket","upay","daraz","pathao","amazon","netflix","paypal","apple","microsoft","binance"]
SUSPICIOUS_TLDS = {".zip",".mov",".top",".xyz",".click",".loan",".tk",".ml",".ga",".cf",".gq",".buzz",".club",".online",".site",".fun",".icu",".rest",".best",".pw",".su",".cam",".live"}
SHORTENERS = {"bit.ly","tinyurl.com","t.co","goo.gl","rb.gy","shorturl.at","is.gd","buff.ly"}

def _db():
    conn = connect("linkguard.db")
    conn.execute("CREATE TABLE IF NOT EXISTS checks (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, url TEXT, final_url TEXT, score INTEGER, verdict TEXT)")
    conn.commit()
    return conn

def log_check(url, final_url, score, verdict):
    try:
        conn = _db()
        with conn:
            conn.execute("INSERT INTO checks (ts, url, final_url, score, verdict) VALUES (?,?,?,?,?)",
                         (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), url, final_url, score, verdict))
        conn.close()
    except Exception:
        pass

def levenshtein(a, b):
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b)+1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j]+1, cur[j-1]+1, prev[j-1]+(0 if ca==cb else 1)))
        prev = cur
    return prev[-1]

def _digit_norm(s):
    table = str.maketrans({"0":"o","1":"l","3":"e","5":"s","7":"t","8":"b","@":"a","$":"s"})
    return s.translate(table)

def verdict_for(score):
    if score >= 60:
        return "Dangerous (বিপজ্জনক)"
    if score >= 30:
        return "Suspicious (সন্দেহজনক)"
    return "Safe-ish (মোটামুটি নিরাপদ)"

def _follow_redirects(url):
    """Return (final_url, chain_list, error_or_None). HEAD first, GET fallback, max 5 redirects."""
    chain = [url]
    # Custom handler to record redirects but let urllib follow up to limit
    class Recorder(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            if len(chain) >= 6:  # original + 5 redirects
                return None
            chain.append(newurl)
            return super().redirect_request(req, fp, code, msg, headers, newurl)
    opener = urllib.request.build_opener(Recorder)
    headers = {"User-Agent": "Mozilla/5.0 LinkGuard/1.0"}
    last_err = None
    for method in ("HEAD", "GET"):
        try:
            req = urllib.request.Request(url, headers=headers, method=method)
            with opener.open(req, timeout=6) as resp:
                final = resp.geturl()
                if chain[-1] != final:
                    chain.append(final)
                return final, chain, None
        except urllib.error.HTTPError as e:
            # HTTP error still gives a final URL; treat as fetched
            try:
                final = e.geturl() or chain[-1]
            except Exception:
                final = chain[-1]
            return final, chain, None
        except Exception as e:
            last_err = str(e)
            chain = [url]  # reset for GET retry
            continue
    return url, [url], f"could not fetch: {last_err}" if last_err else "could not fetch"

def _vt_lookup(url):
    key = os.environ.get("VT_API_KEY")
    if not key:
        return "skipped (no API key)"
    try:
        uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        req = urllib.request.Request(f"https://www.virustotal.com/api/v3/urls/{uid}", headers={"x-apikey": key, "accept": "application/json"})
        with urllib.request.urlopen(req, timeout=6) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return f"malicious={stats.get('malicious',0)}, suspicious={stats.get('suspicious',0)}, harmless={stats.get('harmless',0)}"
    except Exception as e:
        return f"lookup failed: {e}"

def analyze_url(raw_url):
    url = (raw_url or "").strip()
    reasons = []  # list of (points, label)
    if not url:
        return {"url": url, "final_url": url, "chain": [], "score": 0, "verdict": verdict_for(0), "reasons": [], "fetch_error": "empty URL", "virustotal": "skipped (no API key)"}
    # Add scheme if missing for parsing
    parse_url = url if "://" in url else "http://" + url
    parsed = urlparse(parse_url)
    host = (parsed.hostname or "").lower()
    scheme = (parsed.scheme or "").lower()

    # Redirect following only for http/https
    final_url, chain, fetch_error = url, [url], None
    if scheme in ("http", "https"):
        final_url, chain, fetch_error = _follow_redirects(parse_url)
    final_parsed = urlparse(final_url if "://" in final_url else parse_url)
    final_host = (final_parsed.hostname or host).lower()
    # Use final host for heuristics if available, else original
    eff_host = final_host or host
    eff_parsed = final_parsed if final_host else parsed

    # (scheme) Non-HTTPS
    if scheme != "https":
        if scheme == "http":
            reasons.append((15, "Non-HTTPS / HTTP লিংক — ডেটা নিরাপদ নয় (not secure)"))
        else:
            reasons.append((20, f"অস্বাভাবিক scheme '{scheme}' — unusual scheme"))

    # @ sign in URL (before path, in netloc area of raw string)
    # urlparse puts userinfo; also check raw: '@' before first '/' after scheme
    if "@" in parse_url.split("://",1)[-1].split("/")[0] or (parsed.username is not None):
        reasons.append((25, "URL-এ @ চিহ্ন আছে — আসল ডোমেইন লুকানো হতে পারে (@ hides real domain)"))
    elif "@" in url:
        reasons.append((25, "URL-এ @ চিহ্ন আছে — আসল ডোমেইন লুকানো হতে পারে (@ hides real domain)"))

    # IP-literal host
    is_ip = False
    try:
        ipaddress.ip_address(eff_host)
        is_ip = True
    except Exception:
        is_ip = False
    if is_ip:
        reasons.append((30, "Domain-এর বদলে সরাসরি IP address — IP-literal host, খুব সন্দেহজনক"))
        # @ trick: text before @ looks like a domain (e.g. bkash-secure-login.xyz@1.2.3.4) — score it too
        netloc_raw = parse_url.split("://", 1)[-1].split("/")[0]
        if "@" in netloc_raw:
            apparent = netloc_raw.rsplit("@", 1)[0].lower()
            for brand in BRANDS:
                toks = re.split(r"[-.]", apparent)
                hit = any(_digit_norm(t) == brand and t != brand for t in toks) or brand in toks or any(brand in t for t in toks)
                if hit:
                    reasons.append((30, f"@-এর আগে ভুয়া ব্র্যান্ড ডোমেইন '{apparent}' — '{brand}' সেজে আসল IP লুকানো (brand impersonation via @)"))
                    break
                for t in toks:
                    if 1 <= levenshtein(t, brand) <= 2 and len(t) >= 4:
                        reasons.append((30, f"Typosquat সন্দেহ: '{t}' আসল ব্র্যান্ড '{brand}'-এর কাছাকাছি"))
                        hit = True
                        break
                if hit:
                    break
            for tld in SUSPICIOUS_TLDS:
                if apparent.endswith(tld):
                    reasons.append((20, f"সন্দেহজনক TLD '{tld}' (@-এর আগের ভুয়া ডোমেইনে)"))
                    break
            if "xn--" in url.lower():
                pass  # punycode scored below

    # Punycode
    if "xn--" in eff_host or "xn--" in url.lower():
        reasons.append((25, "Punycode (xn--) ডোমেইন — দেখতে একরকম অন্য ব্র্যান্ড সাজানো হতে পারে"))

    if not is_ip and eff_host:
        labels = eff_host.split(".")
        # TLD
        tld = "." + labels[-1] if labels else ""
        if tld in SUSPICIOUS_TLDS:
            reasons.append((20, f"সন্দেহজনক TLD '{tld}' — suspicious extension often used in phishing"))
        # Excessive subdomains
        if len(labels) > 2:
            sub_count = len(labels) - 2
            if sub_count >= 3:
                reasons.append((20, f"অনেক বেশি subdomain ({sub_count}টি) — excessive subdomains"))
            elif sub_count >= 2:
                reasons.append((15, f"বেশি subdomain ({sub_count}টি) — many subdomains"))
            elif sub_count == 1 and len(labels) >= 4:
                reasons.append((15, "বেশি subdomain — many subdomains"))
        # Hyphen-heavy
        hyphen_count = eff_host.count("-")
        if hyphen_count >= 3:
            reasons.append((15, f"ডোমেইনে অনেক hyphen ({hyphen_count}টি) — hyphen-heavy domain"))
        elif hyphen_count == 2:
            reasons.append((10, "ডোমেইনে একাধিক hyphen — hyphen-heavy domain"))
        # Brand typosquat
        # Candidate tokens: each label, label without hyphens, and digit-normalized
        tokens = []
        for lab in labels[:-1]:  # exclude TLD
            tokens.append(lab)
            tokens.append(lab.replace("-", ""))
            for part in lab.split("-"):
                tokens.append(part)
        brand_hit = None
        for brand in BRANDS:
            # Official-ish exact domain check: host == brand.<tld> or www.brand.<tld>
            if eff_host in (f"{brand}.com", f"www.{brand}.com", f"{brand}.com.bd", f"www.{brand}.com.bd", f"{brand}.net", f"{brand}.org"):
                continue
            for tok in set(tokens):
                if not tok:
                    continue
                if _digit_norm(tok) == brand and tok != brand:
                    brand_hit = (brand, f"Digit-substitution typosquat: '{tok}' দেখতে '{brand}'-এর মতো (g00gle-style)")
                    break
                if tok == brand:
                    # Brand name used but not official domain (e.g. bkash-secure-login.xyz, google-login.example.com)
                    brand_hit = (brand, f"ব্র্যান্ডের নাম '{brand}' ব্যবহার করা হয়েছে কিন্তু অফিসিয়াল ডোমেইন নয় — brand impersonation")
                    break
                # brand embedded in longer token e.g. bkashsecure
                if brand in tok and tok != brand and len(tok) <= len(brand) + 10:
                    brand_hit = (brand, f"ব্র্যান্ডের নাম '{brand}' ডোমেইনের ভিতরে লুকানো — brand name embedded in fake domain")
                    break
                d = levenshtein(tok, brand)
                if 1 <= d <= 2 and len(tok) >= 4:
                    brand_hit = (brand, f"Typosquat সন্দেহ: '{tok}' আসল ব্র্যান্ড '{brand}'-এর খুব কাছাকাছি (distance {d})")
                    break
            if brand_hit:
                break
        if brand_hit:
            reasons.append((30, brand_hit[1]))
        if eff_host in SHORTENERS:
            reasons.append((5, "URL shortener — আসল গন্তব্য লুকানো থাকে (shortened link)"))

    # Long URL / encoded chars (on original)
    if len(url) > 200:
        reasons.append((10, f"URL অনেক লম্বা ({len(url)} অক্ষর) — unusually long URL"))
    elif len(url) > 100:
        reasons.append((5, f"URL লম্বা ({len(url)} অক্ষর) — long URL"))
    enc_count = url.count("%")
    if enc_count >= 6:
        reasons.append((10, f"অনেক encoded অক্ষর (% x{enc_count}) — many encoded characters"))
    elif enc_count >= 3:
        reasons.append((5, f"কিছু encoded অক্ষর (% x{enc_count})"))
    # Also check unquoted path length etc.
    if url.count(".") >= 6 and not is_ip:
        # already subdomain handled, small extra if not counted? skip
        pass

    score = sum(p for p, _ in reasons)
    score = max(0, min(100, score))
    verdict = verdict_for(score)
    vt = _vt_lookup(url)
    if vt.startswith("malicious="):
        try:
            m = int(re.search(r"malicious=(\d+)", vt).group(1))
            if m > 0:
                reasons.append((20, f"VirusTotal: {m}টি engine malicious বলেছে"))
                score = max(0, min(100, score + 20))
                verdict = verdict_for(score)
        except Exception:
            pass
    result = {"url": url, "final_url": final_url, "chain": chain, "score": score, "verdict": verdict,
              "reasons": [{"points": p, "label": l} for p, l in reasons], "fetch_error": fetch_error, "virustotal": vt, "host": eff_host}
    log_check(url, final_url, score, verdict)
    return result

# ---------------------------------------------------------------- web UI
CSS = "body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:20px} .box{max-width:760px;margin:auto;background:#1e293b;padding:24px;border-radius:12px} input{width:100%;padding:10px;box-sizing:border-box} button{padding:10px 18px;background:#2563eb;color:#fff;border:0;border-radius:6px;cursor:pointer} a{color:#93c5fd} .safe{color:#4ade80}.sus{color:#facc15}.danger{color:#f87171} li{margin:6px 0} code{word-break:break-all}"
FORM_PAGE = """<!DOCTYPE html><html><head><meta charset='utf-8'><title>LinkGuard</title><style>__CSS__</style></head><body><div class='box'><h1>🛡️ Phishing Link Guard</h1><p>সন্দেহজনক লিংক paste করুন — Check a link before you click.</p><form method='POST' action='/check'><input name='url' placeholder='https://example.com/...' required><br><br><button type='submit'>Check Link / লিংক পরীক্ষা করুন</button></form><p>Examples (fictional): <code>https://example.com/</code></p></div></body></html>"""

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
        url = fields.get("url", [""])[0].strip()
        result = analyze_url(url)
        cls = "safe" if result["score"] < 30 else ("sus" if result["score"] < 60 else "danger")
        reasons_html = "".join(f"<li>+{r['points']} — {html.escape(r['label'])}</li>" for r in result["reasons"]) or "<li>কোনো বড় ঝুঁকি পাওয়া যায়নি — No major risk found</li>"
        chain_html = "".join(f"<li><code>{html.escape(c)}</code></li>" for c in result["chain"])
        fetch_html = f"<p>Fetch: {html.escape(result['fetch_error'])}</p>" if result.get("fetch_error") else "<p>Fetch: OK (redirects followed)</p>"
        body = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><title>LinkGuard Result</title><style>{CSS}</style></head><body><div class='box'><h1>🛡️ Result / ফলাফল</h1><p>URL: <code>{html.escape(result['url'])}</code></p><p>Final URL: <code>{html.escape(result['final_url'])}</code></p><h2 class='{cls}'>Score: {result['score']}/100 — {html.escape(result['verdict'])}</h2><h3>কারণসমূহ / Reasons</h3><ul>{reasons_html}</ul><h3>Redirect chain</h3><ul>{chain_html}</ul>{fetch_html}<p>VirusTotal: {html.escape(str(result['virustotal']))}</p><p><a href='/'>← আবার পরীক্ষা করুন / Check another</a></p></div></body></html>"""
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
    rows_data = conn.execute("SELECT ts, url, final_url, score, verdict FROM checks ORDER BY id DESC LIMIT 10").fetchall()
    conn.close()
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop" if running else "▶ Start"
    rows = "".join(f"<tr><td>{html.escape(r['ts'])}</td><td>{html.escape(r['url'])}</td><td>{html.escape(r['final_url'] or '')}</td><td>{r['score']}</td><td>{html.escape(r['verdict'])}</td></tr>" for r in rows_data) or "<tr><td colspan='5'>No checks yet.</td></tr>"
    return (f"<div class='card'><h2>🛡️ Phishing Link Guard</h2><p>সন্দেহজনক লিংক পরীক্ষা করুন। Tool runs on its own port <code>{PORT}</code>.</p>"
            f"<form method='post' action='/module/linkguard/{action}'><button class='btn primary' type='submit'>{label}</button></form> "
            f"<p><a href='http://127.0.0.1:{PORT}/' target='_blank'>🔗 Open LinkGuard Tool (:{PORT})</a></p></div>"
            f"<div class='card'><h2>🕵️ Last checks</h2><table><tr><th>Time</th><th>URL</th><th>Final</th><th>Score</th><th>Verdict</th></tr>{rows}</table></div>")

MODULE = {"id": "linkguard", "name": "Phishing Link Guard", "icon": "🛡️", "description": "Check a suspicious link for phishing signs before you click.", "start": start, "stop": stop, "is_running": is_running, "page": page}
