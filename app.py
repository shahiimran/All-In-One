#!/usr/bin/env python3
"""All In One — একটাই toolbox, সব cyber tools এক জায়গায়।

Run:  python app.py
Then open http://127.0.0.1:8899 in the browser.

Modules are auto-discovered from the modules/ folder — see
core/registry.py. Nothing else needs to change when a tool is added.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from core.registry import discover
from core.server import serve

PORT = 8899


def main():
    modules = discover()
    names = ", ".join(m["id"] for m in modules) or "none"
    print(f"Loaded {len(modules)} module(s): {names}")
    serve(modules, port=PORT)


if __name__ == "__main__":
    main()
