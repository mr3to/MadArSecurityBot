import sqlite3
from pathlib import Path
from core.config import DATABASE_PATH

def _connect():
    Path(DATABASE_PATH).parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(DATABASE_PATH)

def init_db():
    with _connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            action TEXT NOT NULL,
            detail TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )""")
        db.execute("""CREATE TABLE IF NOT EXISTS subscribers (
            user_id INTEGER PRIMARY KEY,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )""")

def log_event(user_id, action, detail=""):
    with _connect() as db:
        db.execute("INSERT INTO audit_log(user_id, action, detail) VALUES (?, ?, ?)",
                   (int(user_id), str(action)[:80], str(detail)[:300]))
