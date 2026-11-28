"""RoomVerse — 3D room planner (dashboard-এর ভিতরে)।

The planner itself is 100% client-side: the page served on this
module's own port contains an inline isometric canvas planner (no CDN,
no external files — works fully offline in Termux). The server side is
pure stdlib and only stores/loads design JSON in SQLite
(data/roomverse.db, gitignored).

Features: room length/width/height, furniture palette (bed, table,
chair, sofa, wardrobe, desk, TV stand), drag to move, rotate, delete,
wall colour picker, measurements (room size, selected item size,
free floor space), save / load / delete designs.
"""
import html
import json
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from core.db import connect

UI_PORT = 8912

_state = {"server": None, "running": False}
_lock = threading.Lock()


# ---------------------------------------------------------------- storage
def _db():
    conn = connect("roomverse.db")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS designs ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT,"
        " name TEXT, ts TEXT, json TEXT)")
    conn.commit()
    return conn


def save_design(name, design):
    conn = _db()
    with conn:
        cur = conn.execute(
            "INSERT INTO designs (name, ts, json) VALUES (?, ?, ?)",
            (name or "Untitled room",
             datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
             json.dumps(design)))
        new_id = cur.lastrowid
    conn.close()
    return new_id


def list_designs():
    conn = _db()
    rows = conn.execute(
        "SELECT id, name, ts FROM designs ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def load_design(design_id):
    conn = _db()
    row = conn.execute("SELECT json FROM designs WHERE id = ?",
                       (design_id,)).fetchone()
    conn.close()
    return json.loads(row["json"]) if row else None


def delete_design(design_id):
    conn = _db()
    with conn:
        conn.execute("DELETE FROM designs WHERE id = ?", (design_id,))
    conn.close()


# ------------------------------------------------------------- planner page
PLANNER_HTML = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RoomVerse — 3D Room Planner</title>
<style>
* { box-sizing: border-box; }
body { font-family: system-ui, sans-serif; margin: 0; background: #0f172a;
       color: #e2e8f0; }
header { padding: 12px 16px; background: #1e293b; }
header h1 { margin: 0; font-size: 20px; }
main { padding: 12px; max-width: 860px; margin: 0 auto; }
.card { background: #1e293b; border-radius: 12px; padding: 12px;
        margin-bottom: 12px; }
button, .pal { background: #334155; color: #e2e8f0; border: 0;
  border-radius: 8px; padding: 8px 12px; font-size: 14px; cursor: pointer;
  margin: 2px; }
button.primary { background: #2563eb; color: #fff; }
button.danger { background: #7f1d1d; }
.pal:hover, button:hover { filter: brightness(1.2); }
input, select { background: #0f172a; color: #e2e8f0; border: 1px solid #334155;
  border-radius: 6px; padding: 6px 8px; font-size: 14px; width: 76px; }
input[type=text] { width: 160px; }
input[type=color] { width: 48px; padding: 2px; }
label { font-size: 13px; color: #94a3b8; margin-right: 8px; }
canvas { background: #020617; border-radius: 10px; width: 100%;
  touch-action: none; display: block; }
.stat { display: inline-block; background: #0f172a; border-radius: 8px;
  padding: 6px 10px; margin: 2px 4px 2px 0; font-size: 13px; }
.hint { color: #94a3b8; font-size: 13px; }
</style></head>
<body>
<header><h1>🏠 RoomVerse — 3D Room Planner</h1></header>
<main>
<div class="card">
  <label>Room length (m) <input id="roomL" type="number" step="0.5" min="2" max="15" value="5"></label>
  <label>Width (m) <input id="roomW" type="number" step="0.5" min="2" max="15" value="4"></label>
  <label>Height (m) <input id="roomH" type="number" step="0.1" min="2" max="5" value="2.7"></label>
  <label>Wall colour <input id="wallColor" type="color" value="#3b5bdb"></label>
</div>
<div class="card">
  <div style="margin-bottom:6px">🛋️ <b>Furniture — tap to add:</b></div>
  <span id="palette"></span>
</div>
<div class="card">
  <canvas id="cv" width="800" height="540"></canvas>
  <p class="hint">Drag an item to move it. Tap an item to select it, then:
  </p>
  <button id="btnRotate">🔄 Rotate</button>
  <button id="btnDelete" class="danger">🗑 Delete selected</button>
  <button id="btnClear" class="danger">Clear all</button>
  <div style="margin-top:8px">
    <span class="stat" id="statRoom"></span>
    <span class="stat" id="statItem">No item selected</span>
    <span class="stat" id="statFree"></span>
  </div>
</div>
<div class="card">
  <input id="designName" type="text" placeholder="Design name">
  <button id="btnSave" class="primary">💾 Save design</button>
  <select id="designList" style="width:200px"></select>
  <button id="btnLoad">📂 Load</button>
  <button id="btnDelDesign" class="danger">Delete saved</button>
  <span class="hint" id="saveMsg"></span>
</div>
</main>
<script>
"use strict";
// ---------------- furniture catalogue: w x d footprint (m), h height (m)
const CATALOG = {
  bed:      { label: "🛏️ Bed",      w: 2.0,  d: 1.5,  h: 0.55, color: "#8d6e63" },
  table:    { label: "🍽️ Table",    w: 1.2,  d: 0.8,  h: 0.75, color: "#a1887f" },
  chair:    { label: "🪑 Chair",    w: 0.45, d: 0.45, h: 0.9,  color: "#90a4ae" },
  sofa:     { label: "🛋️ Sofa",     w: 2.0,  d: 0.9,  h: 0.85, color: "#5c6bc0" },
  wardrobe: { label: "🚪 Wardrobe", w: 1.2,  d: 0.6,  h: 2.0,  color: "#6d4c41" },
  desk:     { label: "🖥️ Desk",     w: 1.4,  d: 0.7,  h: 0.75, color: "#78909c" },
  tvstand:  { label: "📺 TV stand", w: 1.6,  d: 0.45, h: 0.5,  color: "#546e7a" }
};
let room = { L: 5, W: 4, H: 2.7, wall: "#3b5bdb" };
let items = [];           // {type, x, z, rot}  x,z = centre, metres
let selected = -1;
let drag = null;          // {idx, dx, dz}

const cv = document.getElementById("cv");
const ctx = cv.getContext("2d");
const COS = Math.cos(Math.PI / 6), SIN = Math.sin(Math.PI / 6);
let S = 46, OX = 400, OY = 70;   // iso scale + origin

function fitView() {
  const span = (room.L + room.W) * COS;
  S = Math.min(92, (cv.width - 40) / span * 1.9);
  OX = cv.width / 2;
  OY = 56;
}
function proj(x, z, y) {
  return [OX + (x - z) * COS * S, OY + (x + z) * SIN * S - (y || 0) * S];
}
function unprojFloor(sx, sy) {           // inverse for the floor plane
  const a = (sx - OX) / (COS * S), b = (sy - OY) / (SIN * S);
  return [(a + b) / 2, (b - a) / 2];
}
function dims(it) {
  const c = CATALOG[it.type];
  return (it.rot % 180 === 0) ? [c.w, c.d] : [c.d, c.w];
}
function shade(hex, f) {
  const n = parseInt(hex.slice(1), 16);
  let r = (n >> 16) & 255, g = (n >> 8) & 255, b = n & 255;
  r = Math.min(255, Math.round(r * f)); g = Math.min(255, Math.round(g * f));
  b = Math.min(255, Math.round(b * f));
  return "rgb(" + r + "," + g + "," + b + ")";
}
function poly(pts, fill, stroke) {
  ctx.beginPath();
  pts.forEach((p, i) => i ? ctx.lineTo(p[0], p[1]) : ctx.moveTo(p[0], p[1]));
  ctx.closePath();
  ctx.fillStyle = fill; ctx.fill();
  if (stroke) { ctx.strokeStyle = stroke; ctx.stroke(); }
}
function drawBox(x, z, w, d, h, color, sel) {
  const x0 = x - w / 2, x1 = x + w / 2, z0 = z - d / 2, z1 = z + d / 2;
  const A = proj(x0, z0, 0), B = proj(x1, z0, 0), C = proj(x1, z1, 0), D = proj(x0, z1, 0);
  const A2 = proj(x0, z0, h), B2 = proj(x1, z0, h), C2 = proj(x1, z1, h), D2 = proj(x0, z1, h);
  const line = sel ? "#facc15" : "rgba(0,0,0,0.35)";
  poly([D, C, C2, D2], shade(color, 0.75), line);   // front-left face
  poly([B, C, C2, B2], shade(color, 0.9), line);    // front-right face
  poly([A2, B2, C2, D2], shade(color, 1.12), line); // top
  if (sel) { ctx.lineWidth = 2.5; poly([A2, B2, C2, D2], "rgba(0,0,0,0)", "#facc15"); ctx.lineWidth = 1; }
}
function draw() {
  fitView();
  ctx.clearRect(0, 0, cv.width, cv.height);
  const L = room.L, W = room.W, H = room.H;
  // walls (back-left and back-right), floor first then walls behind items
  const fA = proj(0, 0, 0), fB = proj(L, 0, 0), fC = proj(L, W, 0), fD = proj(0, W, 0);
  const tA = proj(0, 0, H), tB = proj(L, 0, H), tD = proj(0, W, H);
  poly([fA, fB, tB, tA], shade(room.wall, 0.85), "rgba(0,0,0,0.3)");  // back-right wall
  poly([fA, fD, tD, tA], shade(room.wall, 0.65), "rgba(0,0,0,0.3)");  // back-left wall
  poly([fA, fB, fC, fD], "#26314d", "rgba(255,255,255,0.15)");        // floor
  ctx.strokeStyle = "rgba(255,255,255,0.06)";
  for (let gx = 1; gx < L; gx++) { const a = proj(gx, 0, 0), b = proj(gx, W, 0);
    ctx.beginPath(); ctx.moveTo(a[0], a[1]); ctx.lineTo(b[0], b[1]); ctx.stroke(); }
  for (let gz = 1; gz < W; gz++) { const a = proj(0, gz, 0), b = proj(L, gz, 0);
    ctx.beginPath(); ctx.moveTo(a[0], a[1]); ctx.lineTo(b[0], b[1]); ctx.stroke(); }
  const order = items.map((it, i) => [it.x + it.z, i]).sort((a, b) => a[0] - b[0]);
  order.forEach(([_, i]) => {
    const it = items[i], [w, d] = dims(it), c = CATALOG[it.type];
    drawBox(it.x, it.z, w, d, c.h, c.color, i === selected);
  });
  updateStats();
}
function updateStats() {
  const area = room.L * room.W;
  let used = 0;
  items.forEach(it => { const [w, d] = dims(it); used += w * d; });
  const free = Math.max(0, area - used);
  document.getElementById("statRoom").textContent =
    "📐 Room: " + room.L + " × " + room.W + " × " + room.H + " m (" + area.toFixed(1) + " m²)";
  document.getElementById("statFree").textContent =
    "🆓 Free space: " + free.toFixed(1) + " m² (" + Math.round(free / area * 100) + "%)";
  const el = document.getElementById("statItem");
  if (selected >= 0 && items[selected]) {
    const it = items[selected], [w, d] = dims(it), c = CATALOG[it.type];
    el.textContent = "🎯 " + c.label + ": " + w.toFixed(2) + " × " + d.toFixed(2) +
      " × " + c.h + " m, rot " + it.rot + "°";
  } else el.textContent = "No item selected";
}
// ---------------- interaction
function canvasPos(ev) {
  const r = cv.getBoundingClientRect();
  const cx = (ev.touches ? ev.touches[0].clientX : ev.clientX) - r.left;
  const cy = (ev.touches ? ev.touches[0].clientY : ev.clientY) - r.top;
  return [cx * cv.width / r.width, cy * cv.height / r.height];
}
function hitItem(sx, sy) {
  const [fx, fz] = unprojFloor(sx, sy);
  const order = items.map((it, i) => [it.x + it.z, i]).sort((a, b) => b[0] - a[0]);
  for (const [_, i] of order) {
    const it = items[i], [w, d] = dims(it);
    if (Math.abs(fx - it.x) <= w / 2 + 0.15 && Math.abs(fz - it.z) <= d / 2 + 0.15) return i;
  }
  return -1;
}
function onDown(ev) {
  const [sx, sy] = canvasPos(ev);
  const i = hitItem(sx, sy);
  selected = i;
  if (i >= 0) {
    const [fx, fz] = unprojFloor(sx, sy);
    drag = { idx: i, dx: items[i].x - fx, dz: items[i].z - fz };
  }
  draw(); ev.preventDefault();
}
function onMove(ev) {
  if (!drag) return;
  const [sx, sy] = canvasPos(ev);
  const [fx, fz] = unprojFloor(sx, sy);
  const it = items[drag.idx], [w, d] = dims(it);
  it.x = Math.min(room.L - w / 2, Math.max(w / 2, fx + drag.dx));
  it.z = Math.min(room.W - d / 2, Math.max(d / 2, fz + drag.dz));
  draw(); ev.preventDefault();
}
function onUp() { drag = null; }
cv.addEventListener("mousedown", onDown);
cv.addEventListener("mousemove", onMove);
window.addEventListener("mouseup", onUp);
cv.addEventListener("touchstart", onDown, { passive: false });
cv.addEventListener("touchmove", onMove, { passive: false });
cv.addEventListener("touchend", onUp);
// ---------------- controls
const pal = document.getElementById("palette");
Object.keys(CATALOG).forEach(k => {
  const b = document.createElement("button");
  b.className = "pal"; b.textContent = CATALOG[k].label;
  b.onclick = () => {
    items.push({ type: k, x: room.L / 2, z: room.W / 2, rot: 0 });
    selected = items.length - 1; draw();
  };
  pal.appendChild(b);
});
function bindRoom(id, key, isColor) {
  document.getElementById(id).addEventListener("input", e => {
    room[key] = isColor ? e.target.value : parseFloat(e.target.value) || room[key];
    draw();
  });
}
bindRoom("roomL", "L"); bindRoom("roomW", "W"); bindRoom("roomH", "H");
bindRoom("wallColor", "wall", true);
document.getElementById("btnRotate").onclick = () => {
  if (selected >= 0) { items[selected].rot = (items[selected].rot + 90) % 360; draw(); }
};
document.getElementById("btnDelete").onclick = () => {
  if (selected >= 0) { items.splice(selected, 1); selected = -1; draw(); }
};
document.getElementById("btnClear").onclick = () => { items = []; selected = -1; draw(); };
// ---------------- save / load
function currentDesign() {
  return { room: room, items: items };
}
function applyDesign(d) {
  room = d.room; items = d.items || []; selected = -1;
  document.getElementById("roomL").value = room.L;
  document.getElementById("roomW").value = room.W;
  document.getElementById("roomH").value = room.H;
  document.getElementById("wallColor").value = room.wall;
  draw();
}
async function refreshList() {
  const sel = document.getElementById("designList");
  try {
    const rows = await (await fetch("/api/list")).json();
    sel.innerHTML = rows.map(r =>
      "<option value='" + r.id + "'>" + r.name + " (" + r.ts + ")</option>").join("")
      || "<option value=''>— no saved designs —</option>";
  } catch (e) { sel.innerHTML = "<option value=''>— server error —</option>"; }
}
document.getElementById("btnSave").onclick = async () => {
  const name = document.getElementById("designName").value.trim() || "Untitled room";
  const r = await fetch("/api/save", { method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name: name, design: currentDesign() }) });
  const j = await r.json();
  document.getElementById("saveMsg").textContent = j.ok ? "✅ Saved (id " + j.id + ")" : "❌ " + j.error;
  refreshList();
};
document.getElementById("btnLoad").onclick = async () => {
  const id = document.getElementById("designList").value;
  if (!id) return;
  const d = await (await fetch("/api/load?id=" + id)).json();
  if (d && d.room) applyDesign(d);
};
document.getElementById("btnDelDesign").onclick = async () => {
  const id = document.getElementById("designList").value;
  if (!id) return;
  await fetch("/api/delete", { method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ id: parseInt(id) }) });
  refreshList();
};
refreshList();
draw();
</script>
</body></html>
"""


# ---------------------------------------------------------------- web UI
class UIHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, code=200, ctype="text/html; charset=utf-8"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, obj, code=200):
        self._send(json.dumps(obj), code, "application/json")

    def _body_json(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = 0
        raw = self.rfile.read(length).decode("utf-8", "replace")
        try:
            return json.loads(raw) if raw else {}
        except ValueError:
            return {}

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/":
            self._send(PLANNER_HTML)
        elif parsed.path == "/api/list":
            self._json(list_designs())
        elif parsed.path == "/api/load":
            qs = parse_qs(parsed.query)
            try:
                design_id = int(qs.get("id", ["0"])[0])
            except ValueError:
                design_id = 0
            design = load_design(design_id)
            self._json(design if design is not None
                       else {"error": "not found"},
                       200 if design is not None else 404)
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/save":
            payload = self._body_json()
            design = payload.get("design")
            if not isinstance(design, dict) or "room" not in design:
                self._json({"ok": False, "error": "invalid design"}, 400)
                return
            new_id = save_design(str(payload.get("name", ""))[:80], design)
            self._json({"ok": True, "id": new_id})
        elif parsed.path == "/api/delete":
            payload = self._body_json()
            try:
                delete_design(int(payload.get("id", 0)))
                self._json({"ok": True})
            except (TypeError, ValueError):
                self._json({"ok": False, "error": "invalid id"}, 400)
        else:
            self._json({"error": "not found"}, 404)


# -------------------------------------------------------------- lifecycle
class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start():
    with _lock:
        if _state["running"]:
            return
        _db().close()
        srv = _Server(("0.0.0.0", UI_PORT), UIHandler)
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
    try:
        count = len(list_designs())
    except Exception:
        count = 0
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop RoomVerse" if running else "▶ Start RoomVerse"
    state = "● Running" if running else "○ Stopped"
    return (
        f"<div class='card'><h2>🏠 RoomVerse — 3D Room Planner</h2>"
        f"<p>Design your room in an isometric 3D view: set the room "
        f"size, add furniture (bed, table, chair, sofa, wardrobe, desk, "
        f"TV stand), drag items around, rotate them, pick a wall "
        f"colour, and save your designs. Everything runs in the page — "
        f"no internet needed. <span class='dot'>State: {state}</span></p>"
        f"<form method='post' action='/module/roomverse/{action}'>"
        f"<button class='btn primary' type='submit'>{label}</button>"
        f"</form> "
        f"<a class='btn' href='http://127.0.0.1:{UI_PORT}/' "
        f"target='_blank' rel='noopener'>🎨 Open the planner</a>"
        f"<p style='margin-top:10px'>💾 Saved designs: <b>{count}</b></p>"
        f"</div>")


MODULE = {
    "id": "roomverse",
    "name": "RoomVerse",
    "icon": "🏠",
    "description": "3D room planner: design a room, place furniture, "
                   "pick wall colours, save your layouts.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
