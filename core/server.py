"""Dashboard web server (stdlib http.server only).

Routes:
    GET  /                        home: card for every discovered module
    GET  /module/<id>             the module's own page (MODULE["page"]())
    POST /module/<id>/start       start a module, redirect back to its page
    POST /module/<id>/stop        stop a module, redirect back to its page
"""
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from core.db import data_path

TELEGRAM_URL = "https://t.me/ceoAlphaProgrammer"


def _first_launch():
    """True only the very first time the dashboard is opened.

    Tracked by the flag file data/.welcomed (data/ is gitignored, so
    every fresh install gets exactly one welcome). The flag is created
    the moment the welcome page is served, so the Telegram channel
    auto-opens once and never again.
    """
    flag = data_path(".welcomed")
    if flag.exists():
        return False
    try:
        flag.write_text("welcomed\n", encoding="utf-8")
    except Exception:
        pass
    return True


def welcome_page():
    body = (
        "<div class='card' style='text-align:center;padding:32px 16px'>"
        "<h2 style='font-size:24px'>🧰 Welcome to All In One!</h2>"
        "<p>Created by <b>Louris</b></p>"
        "<p>The Alpha Programmer Telegram channel is opening in a new "
        "tab — join it for new tools and updates. 📢</p>"
        f"<p><a class='btn primary' href='{TELEGRAM_URL}' "
        "target='_blank' rel='noopener'>📢 Open Alpha Programmer — "
        "Telegram Channel</a></p>"
        "<p><a class='btn' href='/'>➡️ Continue to All In One</a></p>"
        "<p style='color:#94a3b8;font-size:13px'>This welcome shows "
        "only once. The channel button stays in the header "
        "forever.</p></div>"
        f"<script>window.open('{TELEGRAM_URL}', '_blank');"
        "setTimeout(function(){ window.location.href = '/'; }, 5000);"
        "</script>")
    return layout("Welcome", body)

CSS = """
* { box-sizing: border-box; }
body { font-family: system-ui, sans-serif; margin: 0; background: #0f172a;
       color: #e2e8f0; }
header { padding: 16px; background: #1e293b; }
header h1 { margin: 0; font-size: 22px; }
header p { margin: 4px 0 0; color: #94a3b8; font-size: 13px; }
main { padding: 16px; max-width: 720px; margin: 0 auto; }
.card { background: #1e293b; border-radius: 12px; padding: 16px;
        margin-bottom: 12px; }
.card h2 { margin: 0 0 4px; font-size: 18px; }
.card p { margin: 0 0 12px; color: #94a3b8; font-size: 14px; }
.dot { font-size: 12px; }
.on { color: #4ade80; } .off { color: #64748b; }
a.btn, button.btn { display: inline-block; background: #334155; color: #e2e8f0;
  border: 0; border-radius: 8px; padding: 8px 14px; font-size: 14px;
  text-decoration: none; cursor: pointer; margin-right: 6px; }
a.btn.primary, button.btn.primary { background: #2563eb; color: #fff; }
form { display: inline; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid #334155;
         word-break: break-all; }
th { color: #94a3b8; }
.stat { display: inline-block; background: #0f172a; border-radius: 8px;
        padding: 8px 12px; margin: 0 8px 8px 0; font-size: 14px; }
.stat b { font-size: 18px; display: block; }
code { background: #0f172a; padding: 1px 5px; border-radius: 4px; }
"""


def layout(title, body):
    return (f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
            f"<meta name='viewport' content='width=device-width, "
            f"initial-scale=1'><title>{html.escape(title)} — All In One"
            f"</title><style>{CSS}</style></head><body>"
            f"<header><h1>🧰 All In One</h1>"
            f"<p>Created by Louris &nbsp;·&nbsp; "
            f"<a href='https://t.me/ceoAlphaProgrammer' "
            f"style='color:#7dd3fc'>📢 Alpha Programmer — Telegram "
            f"Channel</a></p>"
            f"<p><a href='/' style='color:#7dd3fc'>← All tools</a></p>"
            f"</header><main>{body}</main></body></html>")


def home_page(modules):
    cards = []
    for m in modules:
        running = False
        try:
            running = bool(m["is_running"]())
        except Exception:
            pass
        dot = ("<span class='dot on'>● Running</span>" if running
               else "<span class='dot off'>○ Stopped</span>")
        action = "stop" if running else "start"
        label = "⏹ Stop" if running else "▶ Start"
        cards.append(
            f"<div class='card'><h2>{m.get('icon','🔧')} "
            f"{html.escape(m['name'])} &nbsp;{dot}</h2>"
            f"<p>{html.escape(m.get('description',''))}</p>"
            f"<a class='btn primary' href='/module/{m['id']}'>Open</a>"
            f"<form method='post' action='/module/{m['id']}/{action}'>"
            f"<button class='btn' type='submit'>{label}</button></form>"
            f"</div>")
    body = "".join(cards) or "<p>No modules found in modules/.</p>"
    return layout("Home", body)


def make_handler(modules):
    by_id = {m["id"]: m for m in modules}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep console quiet
            pass

        def _send(self, body, code=200):
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _redirect(self, path):
            self.send_response(303)
            self.send_header("Location", path)
            self.end_headers()

        def do_GET(self):
            path = urlparse(self.path).path
            if path == "/":
                if _first_launch():
                    self._send(welcome_page())
                else:
                    self._send(home_page(modules))
                return
            parts = path.strip("/").split("/")
            if len(parts) == 2 and parts[0] == "module":
                m = by_id.get(parts[1])
                if m:
                    try:
                        self._send(layout(m["name"], m["page"]()))
                    except Exception as exc:
                        self._send(layout("Error", f"<p>⚠️ {exc}</p>"), 500)
                    return
            self._send(layout("404", "<p>Not found.</p>"), 404)

        def do_POST(self):
            path = urlparse(self.path).path
            parts = path.strip("/").split("/")
            if (len(parts) == 3 and parts[0] == "module"
                    and parts[2] in ("start", "stop")):
                m = by_id.get(parts[1])
                if m:
                    try:
                        m[parts[2]]()
                    except Exception as exc:
                        print(f"[server] {parts[1]} {parts[2]} failed: {exc}")
                    self._redirect(f"/module/{parts[1]}")
                    return
            self._send(layout("404", "<p>Not found.</p>"), 404)

    return Handler


def serve(modules, port=8899):
    server = ThreadingHTTPServer(("0.0.0.0", port), make_handler(modules))
    print(f"🧰 All In One dashboard → http://127.0.0.1:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nBye!")
