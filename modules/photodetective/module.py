"""Photo Detective — ছবির EXIF থেকে গোপন তথ্য খোঁজা।

Minimal stdlib EXIF parser: JPEG APP1, TIFF IFD0/Exif/GPS.
Own web UI on port 8910. Pure stdlib only.
"""
import html
import os
import struct
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from core.db import connect, data_path

PORT = 8910
ROOT = Path(__file__).resolve().parent.parent.parent

_state = {"servers": [], "running": False, "last": None, "msg": ""}
_lock = threading.Lock()

# TIFF type sizes
_TYPE_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8}


def _read_value(tiff, endian, typ, count, raw4, offset_base=0):
    size = _TYPE_SIZES.get(typ, 1) * count
    if size <= 4:
        data = raw4[:size]
    else:
        off = struct.unpack(endian + "I", raw4)[0]
        data = tiff[off:off + size]
        if len(data) < size:
            return None
    try:
        if typ == 2:
            return data.decode("ascii", "replace").rstrip("\x00").strip()
        if typ == 3:
            vals = struct.unpack(endian + "H" * count, data)
            return vals[0] if count == 1 else vals
        if typ == 4:
            vals = struct.unpack(endian + "I" * count, data)
            return vals[0] if count == 1 else vals
        if typ == 9:
            vals = struct.unpack(endian + "i" * count, data)
            return vals[0] if count == 1 else vals
        if typ == 5:
            vals = []
            for i in range(count):
                num, den = struct.unpack(endian + "II", data[i*8:i*8+8])
                vals.append(num / den if den else 0.0)
            return vals[0] if count == 1 else vals
        if typ == 10:
            vals = []
            for i in range(count):
                num, den = struct.unpack(endian + "ii", data[i*8:i*8+8])
                vals.append(num / den if den else 0.0)
            return vals[0] if count == 1 else vals
        if typ in (1, 6, 7):
            return data
        return data
    except Exception:
        return None


def _parse_ifd(tiff, endian, offset):
    entries = {}
    if offset + 2 > len(tiff):
        return entries
    count = struct.unpack(endian + "H", tiff[offset:offset+2])[0]
    for i in range(count):
        pos = offset + 2 + i * 12
        if pos + 12 > len(tiff):
            break
        tag, typ, cnt = struct.unpack(endian + "HHI", tiff[pos:pos+8])
        raw4 = tiff[pos+8:pos+12]
        val = _read_value(tiff, endian, typ, cnt, raw4)
        entries[tag] = val
    return entries


def _gps_coord(vals, ref):
    if vals is None:
        return None
    try:
        if isinstance(vals, (int, float)):
            dec = float(vals)
        else:
            lst = list(vals)
            dec = float(lst[0]) + float(lst[1]) / 60.0 + (float(lst[2]) / 3600.0 if len(lst) > 2 else 0.0)
        if ref in ("S", "W"):
            dec = -dec
        return dec
    except Exception:
        return None


def parse_exif(data):
    """Return dict of fields or {} / None info. Also returns has_exif flag via key check."""
    result = {}
    if len(data) < 4 or data[0:2] != b"\xff\xd8":
        return result
    pos = 2
    tiff = None
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            break
        marker = data[pos+1]
        if marker == 0xDA:  # SOS
            break
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        if pos + 4 > len(data):
            break
        length = struct.unpack(">H", data[pos+2:pos+4])[0]
        if length < 2:
            break
        seg = data[pos+4:pos+2+length]
        if marker == 0xE1 and seg[:6] == b"Exif\x00\x00":
            tiff = seg[6:]
            break
        pos += 2 + length
    if tiff is None or len(tiff) < 8:
        return result
    try:
        order = tiff[0:2]
        if order == b"II":
            endian = "<"
        elif order == b"MM":
            endian = ">"
        else:
            return result
        magic = struct.unpack(endian + "H", tiff[2:4])[0]
        if magic != 42:
            return result
        ifd0_off = struct.unpack(endian + "I", tiff[4:8])[0]
        ifd0 = _parse_ifd(tiff, endian, ifd0_off)
        # IFD0 fields
        tag_names = {0x010F: "Make", 0x0110: "Model", 0x0132: "DateTime", 0x0131: "Software", 0x010E: "ImageDescription", 0x0112: "Orientation"}
        for tag, name in tag_names.items():
            if tag in ifd0 and ifd0[tag] is not None:
                result[name] = ifd0[tag]
        # Exif IFD
        if 0x8769 in ifd0 and isinstance(ifd0[0x8769], int):
            exif_ifd = _parse_ifd(tiff, endian, ifd0[0x8769])
            if 0x9003 in exif_ifd:
                result["DateTimeOriginal"] = exif_ifd[0x9003]
            if 0x9004 in exif_ifd:
                result["DateTimeDigitized"] = exif_ifd[0x9004]
            if 0xA002 in exif_ifd:
                result["PixelXDimension"] = exif_ifd[0xA002]
            if 0xA003 in exif_ifd:
                result["PixelYDimension"] = exif_ifd[0xA003]
        # GPS IFD
        if 0x8825 in ifd0 and isinstance(ifd0[0x8825], int):
            gps = _parse_ifd(tiff, endian, ifd0[0x8825])
            lat = _gps_coord(gps.get(0x0002), gps.get(0x0001) if isinstance(gps.get(0x0001), str) else (gps.get(0x0001).decode("ascii","replace").rstrip("\x00") if isinstance(gps.get(0x0001), bytes) else gps.get(0x0001)))
            # GPS refs may be parsed as bytes if type handling; normalize
            # Actually ASCII type returns str, so above fine; fallback:
            lon_ref = gps.get(0x0003)
            if isinstance(lon_ref, bytes):
                lon_ref = lon_ref.decode("ascii", "replace").rstrip("\x00")
            lat_ref = gps.get(0x0001)
            if isinstance(lat_ref, bytes):
                lat_ref = lat_ref.decode("ascii", "replace").rstrip("\x00")
                lat = _gps_coord(gps.get(0x0002), lat_ref)
            lon = _gps_coord(gps.get(0x0004), lon_ref)
            if lat is not None:
                result["GPSLatitude"] = lat
                if lat_ref:
                    result["GPSLatitudeRef"] = lat_ref
            if lon is not None:
                result["GPSLongitude"] = lon
                if lon_ref:
                    result["GPSLongitudeRef"] = lon_ref
    except Exception:
        return result
    return result


def jpeg_dimensions(data):
    if len(data) < 4 or data[0:2] != b"\xff\xd8":
        return (None, None)
    pos = 2
    while pos + 9 <= len(data):
        if data[pos] != 0xFF:
            break
        marker = data[pos+1]
        if marker == 0xDA:
            break
        if marker in (0xC0, 0xC2):
            # length 2, precision 1, height 2, width 2
            h = struct.unpack(">H", data[pos+5:pos+7])[0]
            w = struct.unpack(">H", data[pos+7:pos+9])[0]
            return (w, h)
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        if pos + 4 > len(data):
            break
        length = struct.unpack(">H", data[pos+2:pos+4])[0]
        if length < 2:
            break
        pos += 2 + length
    return (None, None)


def analyze_file(path):
    p = Path(path)
    data = p.read_bytes()
    w, h = jpeg_dimensions(data)
    exif = parse_exif(data)
    return {"path": str(p), "size": len(data), "width": w, "height": h, "exif": exif, "has_exif": bool(exif)}


def analyze_bytes(data, label="bytes"):
    w, h = jpeg_dimensions(data)
    exif = parse_exif(data)
    return {"path": label, "size": len(data), "width": w, "height": h, "exif": exif, "has_exif": bool(exif)}


def _make_demo_jpeg():
    """Build a minimal synthetic JPEG with EXIF using only stdlib struct.
    Contains fictional DemoCam X100, 2024:01:15 10:30:00, GPS 12.3456/98.7654 (sea)."""
    # Build TIFF little-endian
    # Layout: header 8 bytes, IFD0, exif data, Exif IFD, GPS IFD, string/rational data
    # Simplify: construct with offsets calculated manually.
    # Strings
    make_str = b"DemoCam\x00"  # 8
    model_str = b"DemoCam X100\x00"  # 13
    dt_str = b"2024:01:15 10:30:00\x00"  # 20
    soft_str = b"DemoSoft 1.0\x00"
    # GPS rationals: lat 12.3456 = 12 + 20/60 + 44.16/3600 -> use 12, 20, 4416/100
    # Simpler: deg 12, min 20, sec rational 4416/100 =44.16 => 12.3456 exactly? 20/60=0.3333, 44.16/3600=0.012266 => total 12.3456 yes
    # Lon 98.7654: 98 + 45/60=0.75, sec 55.44 =>55.44/3600=0.0154 total 98.7654
    # We'll build TIFF dynamically
    endian = "<"
    # Plan offsets: header 8
    # IFD0 at 8: count 6 entries? Make, Model, DateTime, Software, ExifPtr, GPSPtr =6 => 2+6*12+4=78 bytes => next at 86
    ifd0_off = 8
    ifd0_size = 2 + 6*12 + 4
    exif_off = ifd0_off + ifd0_size  # 86
    exif_size = 2 + 1*12 + 4  # 1 entry DateTimeOriginal
    gps_off = exif_off + exif_size  # 104? compute: 86+18=104
    gps_size = 2 + 4*12 + 4  # 54
    data_off = gps_off + gps_size  # 158
    # Data section layout sequential
    cur = data_off
    offsets = {}
    def alloc(name, blob):
        nonlocal cur
        offsets[name] = cur
        cur += len(blob)
        # pad to even?
        if cur % 2 == 1:
            cur += 1
        return offsets[name]
    make_off = alloc("make", make_str)
    model_off = alloc("model", model_str)
    dt_off = alloc("dt", dt_str)
    soft_off = alloc("soft", soft_str)
    dto_off = alloc("dto", dt_str)
    lat_off = alloc("lat", b"\x00"*24)
    lon_off = alloc("lon", b"\x00"*24)
    total = cur
    tiff = bytearray(total)
    tiff[0:2] = b"II"
    struct.pack_into("<H", tiff, 2, 42)
    struct.pack_into("<I", tiff, 4, ifd0_off)
    # helper to write IFD
    def write_ifd(off, entries):
        struct.pack_into("<H", tiff, off, len(entries))
        for i, (tag, typ, cnt, val_bytes_or_int) in enumerate(entries):
            pos = off + 2 + i*12
            struct.pack_into("<HHI", tiff, pos, tag, typ, cnt)
            if isinstance(val_bytes_or_int, int):
                struct.pack_into("<I", tiff, pos+8, val_bytes_or_int)
            else:
                # offset int already handled; for inline, caller passes bytes padded
                tiff[pos+8:pos+12] = val_bytes_or_int
        struct.pack_into("<I", tiff, off+2+len(entries)*12, 0)
    def ascii_entry(tag, s_off, s_len):
        return (tag, 2, s_len, s_off)
    # IFD0 entries sorted by tag
    write_ifd(ifd0_off, [
        ascii_entry(0x010F, make_off, len(make_str)),
        ascii_entry(0x0110, model_off, len(model_str)),
        ascii_entry(0x0131, soft_off, len(soft_str)),
        ascii_entry(0x0132, dt_off, len(dt_str)),
        (0x8769, 4, 1, exif_off),
        (0x8825, 4, 1, gps_off),
    ])
    write_ifd(exif_off, [
        ascii_entry(0x9003, dto_off, len(dt_str)),
    ])
    # GPS entries: LatRef ASCII "N\x00" inline, Lat rational count3 offset, LonRef "E\x00", Lon
    write_ifd(gps_off, [
        (0x0001, 2, 2, b"N\x00\x00\x00"),
        (0x0002, 5, 3, lat_off),
        (0x0003, 2, 2, b"E\x00\x00\x00"),
        (0x0004, 5, 3, lon_off),
    ])
    # write data blobs
    tiff[make_off:make_off+len(make_str)] = make_str
    tiff[model_off:model_off+len(model_str)] = model_str
    tiff[dt_off:dt_off+len(dt_str)] = dt_str
    tiff[soft_off:soft_off+len(soft_str)] = soft_str
    tiff[dto_off:dto_off+len(dt_str)] = dt_str
    # rationals lat: (12,1),(20,1),(4416,100)
    for i, (n, d) in enumerate([(12,1),(20,1),(4416,100)]):
        struct.pack_into("<II", tiff, lat_off+i*8, n, d)
    for i, (n, d) in enumerate([(98,1),(45,1),(5544,100)]):
        struct.pack_into("<II", tiff, lon_off+i*8, n, d)
    exif_seg_payload = b"Exif\x00\x00" + bytes(tiff)
    app1_len = len(exif_seg_payload) + 2
    app1 = b"\xff\xe1" + struct.pack(">H", app1_len) + exif_seg_payload
    # Minimal JPEG: SOI, APP1, SOF0 (8x8, 1 component), SOS + minimal scan, EOI
    sof_payload = struct.pack(">H", 8+3) + bytes([8]) + struct.pack(">HH", 8, 8) + bytes([1, 1, 0x11, 0])
    # SOF length = 8 + 3*components = 11
    sof = b"\xff\xc0" + sof_payload
    # DHT/DQT omitted - parser only reads segments before SOS, file won't decode in viewers but parses fine.
    # Add a minimal SOS
    sos_payload = struct.pack(">H", 6+2) + bytes([1, 1, 0]) + bytes([0, 63, 0])
    sos = b"\xff\xda" + sos_payload + b"\x00\x3f\x00"
    jpeg = b"\xff\xd8" + app1 + sof + sos + b"\xff\xd9"
    out = data_path("demo_synthetic.jpg")
    out.write_bytes(jpeg)
    return str(out)


# ---------------------------------------------------------------- web UI
CSS = "body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;margin:0}main{max-width:760px;margin:0 auto;padding:16px}.card{background:#1e293b;border-radius:12px;padding:16px;margin-bottom:12px}input{padding:8px;width:70%}button{background:#2563eb;color:#fff;border:0;padding:8px 14px;border-radius:8px;cursor:pointer}table{width:100%;border-collapse:collapse}td,th{padding:6px 8px;border-bottom:1px solid #334155;text-align:left;word-break:break-all}a{color:#7dd3fc}"

def _report_html(res):
    if res is None:
        return ""
    esc = html.escape
    rows = ""
    if res["has_exif"]:
        for k, v in res["exif"].items():
            rows += f"<tr><td>{esc(str(k))}</td><td>{esc(str(v))}</td></tr>"
    else:
        rows = "<tr><td colspan='2'>No EXIF found — এই ছবিতে কোনো EXIF তথ্য পাওয়া যায়নি।</td></tr>"
    verdict = ""
    if res["has_exif"]:
        parts = []
        ex = res["exif"]
        if "GPSLatitude" in ex or "GPSLongitude" in ex:
            parts.append("<p>📍 <b>GPS পাওয়া গেছে!</b> এর মানে ছবিটি ঠিক কোথায় তোলা হয়েছিল, সেই সঠিক জায়গা (latitude/longitude) যে কেউ বের করতে পারবে। বাড়ির ছবি শেয়ার করলে বাড়ির ঠিকানা ফাঁস হয়ে যেতে পারে।</p>")
        if "Model" in ex or "Make" in ex:
            parts.append("<p>📱 <b>Device fingerprint:</b> কোন ফোন/ক্যামেরা দিয়ে ছবি তোলা হয়েছে তা জানা যাচ্ছে — এটি আপনার device চেনার একটি চিহ্ন।</p>")
        if "DateTime" in ex or "DateTimeOriginal" in ex:
            parts.append("<p>🕐 <b>Time fingerprint:</b> ঠিক কবে, কখন ছবি তোলা হয়েছিল তা জানা যাচ্ছে।</p>")
        if not parts:
            parts.append("<p>কিছু EXIF তথ্য আছে, তবে বড় ধরনের leak দেখা যাচ্ছে না।</p>")
        verdict = "".join(parts) + "<p>💡 <b>Tip:</b> ছবি শেয়ার করার আগে EXIF strip করুন — screenshot নিলে বা EXIF remover tool ব্যবহার করলে GPS/device তথ্য মুছে যায়। WhatsApp-এ পাঠালে অনেক তথ্য এমনিতেই কমে যায়, কিন্তু original file পাঠালে সব থেকে যায়।</p>"
    else:
        verdict = "<p>✅ এই ছবিতে EXIF leak নেই। তবু শেয়ার করার আগে সবসময় check করা ভালো।</p>"
    return f"<div class='card'><h2>Report</h2><p>File: {esc(res['path'])}<br>Size: {res['size']} bytes<br>Dimensions: {res['width']} x {res['height']}</p><table>{rows}</table></div><div class='card'><h2>🔒 Privacy verdict</h2>{verdict}</div>"


def _ui_page():
    msg = html.escape(_state.get("msg") or "")
    report = _report_html(_state.get("last"))
    return f"""<!DOCTYPE html><html><head><meta charset='utf-8'><title>Photo Detective</title><style>{CSS}</style></head><body><main>
<div class='card'><h2>📸 Photo Detective</h2><p>JPEG ছবির EXIF তথ্য পরীক্ষা করুন — GPS, device, time leak আছে কিনা দেখুন।</p><p>{msg}</p>
<form method='post' action='/analyze'><input name='path' placeholder='/path/to/photo.jpg'><button type='submit'>Analyze</button></form>
<form method='post' action='/demo'><button type='submit'>Generate &amp; analyze demo photo</button></form></div>
{report}
</main></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def _send(self, body):
        data = body.encode()
        self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def _redirect(self):
        self.send_response(303); self.send_header("Location", "/"); self.end_headers()
    def do_GET(self):
        self._send(_ui_page())
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        fields = parse_qs(raw)
        path = urlparse(self.path).path
        try:
            if path == "/analyze":
                p = fields.get("path", [""])[0].strip()
                fp = Path(p)
                if not fp.is_absolute():
                    fp = (ROOT / fp).resolve()
                if not fp.exists():
                    _state["msg"] = "File not found."
                    _state["last"] = None
                else:
                    _state["last"] = analyze_file(str(fp)); _state["msg"] = "Analyzed."
            elif path == "/demo":
                demo_path = _make_demo_jpeg()
                _state["last"] = analyze_file(demo_path); _state["msg"] = f"Demo generated: {demo_path}"
        except Exception as e:
            _state["msg"] = f"Error: {e}"
        self._redirect()


def start():
    with _lock:
        if _state["running"]:
            return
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
    running = is_running()
    action = "stop" if running else "start"
    label = "⏹ Stop" if running else "▶ Start"
    return (
        f"<div class='card'><h2>📸 Photo Detective</h2>"
        f"<p>ছবির ভেতরে লুকানো EXIF তথ্য — GPS location, device model, তোলার সময় — পরীক্ষা করুন। অনেক সময় ছবি শেয়ার করলেই এই তথ্য ফাঁস হয়ে যায়।</p>"
        f"<form method='post' action='/module/photodetective/{action}'><button class='btn primary' type='submit'>{label}</button></form>"
        f"<p>Open the full UI: <a class='btn primary' href='http://127.0.0.1:{PORT}/' target='_blank'>Photo Detective UI :{PORT}</a></p></div>"
    )


MODULE = {
    "id": "photodetective",
    "name": "Photo Detective",
    "icon": "📸",
    "description": "Check a JPEG photo's hidden EXIF data — GPS location, device and time leaks.",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
