"""Module auto-discovery.

Every tool lives in its own folder:  modules/<tool_id>/module.py
That file must expose a dict called MODULE with the keys:

    {
        "id":          "honeypot",
        "name":        "Honeypot Trap",
        "icon":        "🪤",
        "description": "What the tool does, one line.",
        "start":       callable,   # start the tool
        "stop":        callable,   # stop the tool
        "is_running":  callable,   # -> bool
        "page":        callable,   # -> HTML string for the tool's page
    }

Dropping a new folder into modules/ is ALL that is needed for a new
tool to appear on the dashboard. The core never has to be edited.
"""
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODULES_DIR = ROOT / "modules"


def discover():
    """Scan modules/ and load every module.py that defines MODULE."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    modules = []
    if not MODULES_DIR.is_dir():
        return modules
    for folder in sorted(MODULES_DIR.iterdir()):
        mod_file = folder / "module.py"
        if not folder.is_dir() or not mod_file.exists():
            continue
        spec = importlib.util.spec_from_file_location(
            f"aio_module_{folder.name}", mod_file)
        mod = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(mod)
        except Exception as exc:  # a broken module must not kill the app
            print(f"[registry] skipped {folder.name}: {exc}")
            continue
        meta = getattr(mod, "MODULE", None)
        if isinstance(meta, dict) and "id" in meta:
            modules.append(meta)
    return modules
