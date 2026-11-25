import sqlite3
from pathlib import Path
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "database" / "adto.db"


class DatabaseManager:

    def __init__(self):

        DB_PATH.parent.mkdir(parents=True, exist_ok=True)

        self.initialize_database()

    def connect(self):

        connection = sqlite3.connect(DB_PATH, timeout=10)

        connection.row_factory = sqlite3.Row

        return connection

    def initialize_database(self):

        with self.connect() as conn:

            conn.execute("PRAGMA journal_mode=WAL")

            conn.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    source TEXT,
                    src_ip TEXT,
                    eventid TEXT,
                    username TEXT,
                    command TEXT,
                    method TEXT,
                    path TEXT,
                    points INTEGER,
                    risk_score INTEGER,
                    threat_level TEXT
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS blocks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    src_ip TEXT,
                    blocked_at INTEGER,
                    expires_at INTEGER,
                    risk_score INTEGER,
                    reason TEXT
                )
            """)

        print("[DATABASE] SQLite database initialized")

    def save_event(self, event):

        with self.connect() as conn:

            conn.execute("""
                INSERT INTO events (
                    timestamp,
                    source,
                    src_ip,
                    eventid,
                    username,
                    command,
                    method,
                    path,
                    points,
                    risk_score,
                    threat_level
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                event.get("timestamp"),
                event.get("source"),
                event.get("src_ip"),
                event.get("eventid"),
                event.get("username", ""),
                event.get("command", ""),
                event.get("method", ""),
                event.get("path", ""),
                event.get("points", 0),
                event.get("risk_score", 0),
                event.get("threat_level", "LOW")
            ))

    def save_block(self, ip, score, duration=600):

        now = int(datetime.now(timezone.utc).timestamp())

        expires = now + duration

        with self.connect() as conn:

            conn.execute("""
                INSERT INTO blocks (
                    src_ip,
                    blocked_at,
                    expires_at,
                    risk_score,
                    reason
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                ip,
                now,
                expires,
                score,
                "Critical threat threshold reached"
            ))

        print(f"[DATABASE] Mitigation recorded: {ip}")
