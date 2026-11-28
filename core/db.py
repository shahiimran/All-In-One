"""Tiny SQLite helper shared by all modules.

Every module gets its own database file inside the project's data/
folder (created automatically). Pure stdlib, no dependencies.
"""
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"


def data_path(name: str) -> Path:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    return DATA_DIR / name


def connect(name: str) -> sqlite3.Connection:
    """Open (creating if needed) the SQLite DB file data/<name>."""
    conn = sqlite3.connect(str(data_path(name)), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn
