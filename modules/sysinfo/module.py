"""System Info — a tiny second module.

It exists to PROVE the module system: this folder was dropped into
modules/ and appeared on the dashboard with zero changes to the core.
It simply shows information about the phone / Python environment.
"""
import html
import os
import platform
import sys
from datetime import datetime

_state = {"running": True}


def start():
    _state["running"] = True


def stop():
    _state["running"] = False


def is_running():
    return _state["running"]


def page():
    rows = [
        ("📱 System", platform.system()),
        ("🏗️ Release", platform.release()),
        ("🧠 Machine", platform.machine()),
        ("🐍 Python", sys.version.split()[0]),
        ("⚙️ CPU cores", str(os.cpu_count() or "?")),
        ("📂 Working dir", os.getcwd()),
        ("🏠 Termux PREFIX", os.environ.get("PREFIX", "—")),
        ("📦 Termux version", os.environ.get("TERMUX_VERSION", "—")),
        ("🕐 Time now", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
    ]
    trs = "".join(
        f"<tr><td>{html.escape(k)}</td><td>{html.escape(v)}</td></tr>"
        for k, v in rows)
    return (f"<div class='card'><h2>ℹ️ System Info</h2>"
            f"<p>This page is rendered entirely by "
            f"<code>modules/sysinfo/module.py</code>.</p>"
            f"<table>{trs}</table></div>")


MODULE = {
    "id": "sysinfo",
    "name": "System Info",
    "icon": "ℹ️",
    "description": "Shows phone / Python environment info. "
                   "(Proof that modules are auto-discovered.)",
    "start": start,
    "stop": stop,
    "is_running": is_running,
    "page": page,
}
