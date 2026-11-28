"""Secret Chat — end-to-end encrypted LAN chat (learning build).

Protocol (pure stdlib):
    1. Diffie-Hellman key exchange over TCP using the 2048-bit MODP
       group 14 prime from RFC 3526, generator 2 (stdlib pow()).
       Each side first sends a length-prefixed JSON handshake
       {"pub": "<hex public value>"} and reads the peer's.
    2. Shared secret -> session keys via core.crypto's HKDF-like
       HMAC expansion (session_keys_from_secret).
    3. Every message is a length-prefixed frame:
       nonce(16) || tag(32) || ciphertext, encrypted with
       core.crypto.encrypt_frame (HMAC-SHA256 keystream + MAC).
       The plaintext never appears on the wire.

Module mode: start() runs a chat server on TCP 5550 plus a web UI on
:8904 (see messages, send to the connected peer, or connect out to a
peer host:port). One peer connection at a time.

CLI peer mode (second phone / terminal, no dashboard needed):
    python modules/secretchat/module.py listen 5551
    python modules/secretchat/module.py peer 192.0.2.10 5551

Honest note: no authentication of the peer's public value, so a
man-in-the-middle on the LAN is NOT stopped — this is a learning
build. Real messengers add identity keys / safety numbers for that.
"""
import html
import json
import os
import socket
import struct
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))))
from core import crypto  # noqa: E402

UI_PORT = 8904
CHAT_PORT = 5550

# RFC 3526, 2048-bit MODP group 14 prime, generator 2.
_P_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF")
DH_P = int(_P_HEX, 16)
DH_G = 2

_state = {"servers": [], "running": False}
_lock = threading.Lock()
_chat = {"messages": [], "peer": None, "keys": None, "listener": None}
_chat_lock = threading.Lock()


# ------------------------------------------------------------- protocol
def _send_raw(sock, data):
    sock.sendall(struct.pack(">I", len(data)) + data)


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed the connection")
        buf += chunk
    return buf


def _recv_raw(sock):
    (length,) = struct.unpack(">I", _recv_exact(sock, 4))
    if length > 10_000_000:
        raise ValueError("frame too large")
    return _recv_raw_body(sock, length)


def _recv_raw_body(sock, length):
    return _recv_exact(sock, length)


def dh_handshake(sock):
    """Exchange DH public values; return (enc_key, mac_key)."""
    private = int.from_bytes(os.urandom(32), "big") % (DH_P - 2) + 1
    public = pow(DH_G, private, DH_P)
    _send_raw(sock, json.dumps({"pub": format(public, "x")}).encode())
    peer_pub = int(json.loads(_recv_raw(sock).decode())["pub"], 16)
    if not (1 < peer_pub < DH_P - 1):
        raise ValueError("invalid peer public value")
    shared = pow(peer_pub, private, DH_P)
    return crypto.session_keys_from_secret(shared.to_bytes(256, "big"))


def send_message(sock, keys, text):
    frame = crypto.encrypt_frame(keys[0], keys[1], text.encode("utf-8"))
    _send_raw(sock, frame)
    return frame  # returned so tests can inspect the wire bytes


def recv_message(sock, keys):
    frame = _recv_raw(sock)
    return crypto.decrypt_frame(keys[0], keys[1], frame).decode("utf-8")


# ----------------------------------------------------------- chat state
def _log(direction, text):
    with _chat_lock:
        _chat["messages"].append((direction, text))
        del _chat["messages"][:-100]


def _peer_reader(sock, keys):
    try:
        while True:
            _log("peer", recv_message(sock, keys))
    except Exception:
        _log("system", "peer disconnected")
        with _chat_lock:
            if _chat["peer"] is sock:
                _chat["peer"] = None
                _chat["keys"] = None


def _attach_peer(sock, label):
    try:
        keys = dh_handshake(sock)
    except Exception as exc:
        _log("system", f"handshake failed: {exc}")
        try:
            sock.close()
        except Exception:
            pass
        return
    with _chat_lock:
        old = _chat["peer"]
        _chat["peer"] = sock
        _chat["keys"] = keys
    if old is not None:
        try:
            old.close()
        except Exception:
            pass
    _log("system", f"secure connection established ({label})")
    threading.Thread(target=_peer_reader, args=(sock, keys),
                     daemon=True).start()


def _accept_loop(listener):
    while True:
        try:
            conn, addr = listener.accept()
        except OSError:
            return
        _attach_peer(conn, f"inbound from {addr[0]}:{addr[1]}")


def connect_peer(host, port):
    sock = socket.create_connection((host, int(port)), timeout=10)
    _attach_peer(sock, f"outbound to {host}:{port}")


# ------------------------------------------------------------------ UI
CSS = ("body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;"
       "max-width:760px;margin:0 auto;padding:16px}"
       ".card{background:#1e293b;padding:18px;border-radius:10px;"
       "margin:14px 0}input{width:100%;padding:9px;margin:5px 0;"
       "box-sizing:border-box;border-radius:6px;border:1px solid "
       "#475569;background:#0f172a;color:#e2e8f0}button{padding:9px "
       "16px;background:#2563eb;color:#fff;border:0;border-radius:6px;"
       "cursor:pointer;margin:4px 2px}.warn{color:#fbbf24}"
       "a{color:#60a5fa}.peer{color:#4ade80}.me{color:#93c5fd}"
       ".sys{color:#94a3b8}")


def _home(msg=""):
    with _chat_lock:
        msgs = list(_chat["messages"])
        connected = _chat["peer"] is not None
    lines = ""
    for direction, text in msgs[-50:]:
        cls = {"peer": "peer", "me": "me"}.get(direction, "sys")
        who = {"peer": "Peer", "me": "Me"}.get(direction, "•")
        lines += (f"<p class='{cls}'><b>{who}:</b> "
                  f"{html.escape(text)}</p>")
    status = ("🟢 Connected to a peer (encrypted)" if connected
              else "⚪ No peer connected")
    return (
        f"<!DOCTYPE html><html><head><meta charset='utf-8'>"
        f"<meta name='viewport' content='width=device-width,"
        f"initial-scale=1'><title>Secret Chat</title><style>{CSS}"
        f"</style></head><body><h1>🔐 Secret Chat</h1>{msg}"
        f"<div class='card'><p>Status: {status}</p>"
        f"<p>This device listens on TCP <code>{CHAT_PORT}</code>. "
        f"A peer can also join from a terminal: "
        f"<code>python modules/secretchat/module.py peer "
        f"&lt;host&gt; {CHAT_PORT}</code></p>"
        f"<h3>Connect out to a peer</h3>"
        f"<form method='POST' action='/connect'>"
        f"<input name='host' placeholder='Peer host (e.g. 192.0.2.10)'>"
        f"<input name='port' placeholder='Port' value='{CHAT_PORT}'>"
        f"<button>Connect</button></form></div>"
        f"<div class='card'><h2>💬 Messages</h2>{lines or '<p>No messages yet.</p>'}"
        f"<form method='POST' action='/send'>"
        f"<input name='text' autocomplete='off' "
        f"placeholder='Type an encrypted message…'>"
        f"<button>Send 🔒</button></form>"
        f"<p><a href='/'>↻ Refresh</a></p></div>"
        f"<div class='card'><p class='warn'>⚠️ Learning build: DH "
        f"handshake is unauthenticated, so it does not stop a "
        f"man-in-the-middle on your LAN.</p></div></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, status=200):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(_home())

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = 0
        f = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        path = self.path.split("?")[0]
        if path == "/send":
            text = f.get("text", [""])[0]
            with _chat_lock:
                sock, keys = _chat["peer"], _chat["keys"]
            if sock is None:
                self._send(_home("<p>⚠️ No peer connected yet.</p>"))
            elif text:
                try:
                    send_message(sock, keys, text)
                    _log("me", text)
                    self._send(_home())
                except Exception as exc:
                    self._send(_home(f"<p>Send failed: "
                                     f"{html.escape(str(exc))}</p>"))
            else:
                self._send(_home())
        elif path == "/connect":
            host = f.get("host", [""])[0].strip()
            port = f.get("port", [str(CHAT_PORT)])[0]
            try:
                connect_peer(host, int(port))
                self._send(_home("<p>✅ Connected.</p>"))
            except Exception as exc:
                self._send(_home(f"<p>❌ Connect failed: "
                                 f"{html.escape(str(exc))}</p>"))
        else:
            self._send(_home(), status=404)


# -------------------------------------------------------------- lifecycle
def start():
    with _lock:
        if _state["running"]:
            return
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("0.0.0.0", CHAT_PORT))
        listener.listen(5)
        with _chat_lock:
            _chat["listener"] = listener
        threading.Thread(target=_accept_loop, args=(listener,),
                         daemon=True).start()
        srv = ThreadingHTTPServer(("0.0.0.0", UI_PORT), Handler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        _state["servers"] = [srv]
        _state["running"] = True


def stop():
    with _lock:
        with _chat_lock:
            peer, listener = _chat["peer"], _chat["listener"]
            _chat["peer"] = None
            _chat["keys"] = None
            _chat["listener"] = None
        for sock in (peer, listener):
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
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
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop Secret Chat" if running else "▶ Start Secret Chat"
    link = (f"<p>👉 Open the chat UI: <a href='http://127.0.0.1:"
            f"{UI_PORT}/' target='_blank'>127.0.0.1:{UI_PORT}</a></p>"
            ) if running else ""
    with _chat_lock:
        connected = _chat["peer"] is not None
        count = len(_chat["messages"])
    return (
        f"<div class='card'><h2>🔐 Secret Chat</h2>"
        f"<p>End-to-end encrypted LAN chat: Diffie-Hellman (RFC 3526 "
        f"group 14) key exchange + HMAC-SHA256 encrypted frames from "
        f"core/crypto.py. Chat server listens on TCP "
        f"<code>{CHAT_PORT}</code>; a second phone can join from a "
        f"terminal with the CLI peer mode.</p>"
        f"<p>Status: {'🟢 peer connected' if connected else '⚪ no peer'}"
        f" · messages this session: {count}</p>"
        f"<p class='warn'>⚠️ Learning build — the DH handshake is "
        f"unauthenticated (no MITM protection).</p>"
        f"<form method='post' action='/module/secretchat/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button>"
        f"</form>{link}</div>")


MODULE = {
    "id": "secretchat",
    "name": "Secret Chat",
    "icon": "🔐",
    "description": "End-to-end encrypted LAN chat (Diffie-Hellman + "
                   "HMAC-SHA256 frames).",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}


# ------------------------------------------------------------ CLI mode
def _cli_chat(sock):
    keys = dh_handshake(sock)
    print("🔒 Secure connection established. Type and press Enter; "
          "Ctrl-C / empty line to quit.")

    def reader():
        try:
            while True:
                print(f"\nPeer: {recv_message(sock, keys)}\n> ",
                      end="", flush=True)
        except Exception:
            print("\nPeer disconnected.")

    threading.Thread(target=reader, daemon=True).start()
    try:
        while True:
            line = input("> ")
            if not line:
                break
            send_message(sock, keys, line)
    except (EOFError, KeyboardInterrupt):
        pass
    try:
        sock.close()
    except Exception:
        pass


def _cli_listen(port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(1)
    print(f"Listening on port {port} — waiting for a peer…")
    conn, addr = srv.accept()
    print(f"Peer connected from {addr[0]}:{addr[1]}")
    _cli_chat(conn)
    srv.close()


def _cli_peer(host, port):
    _cli_chat(socket.create_connection((host, port), timeout=15))


if __name__ == "__main__":
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "listen":
        _cli_listen(int(args[1]))
    elif len(args) == 3 and args[0] == "peer":
        _cli_peer(args[1], int(args[2]))
    else:
        print("Usage:\n"
              "  python modules/secretchat/module.py listen <port>\n"
              "  python modules/secretchat/module.py peer <host> <port>")
        sys.exit(2)
