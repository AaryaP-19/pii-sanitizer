import sqlite3
import bcrypt
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "pii_sanitizer.db")


def get_db():
    """Get database connection with row factory for dict-like access."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def demo_mode_enabled() -> bool:
    """True only when DEMO_MODE is explicitly switched on. Off by default."""
    return os.environ.get("DEMO_MODE", "").strip().lower() in ("1", "true", "yes", "on")


def init_db():
    """Initialize database schema; seed the demo users only when DEMO_MODE is on."""
    conn = get_db()
    cursor = conn.cursor()

    # --- Users table ---
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin', 'user')),
            created_at TEXT NOT NULL
        )
    """)

    # --- Files table ---
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            original_filename TEXT NOT NULL,
            original_path TEXT NOT NULL,
            sanitized_path TEXT,
            uploaded_by INTEGER NOT NULL,
            uploaded_by_username TEXT NOT NULL,
            upload_time TEXT NOT NULL,
            pii_count INTEGER DEFAULT 0,
            pii_types TEXT DEFAULT '',
            masking_mode TEXT DEFAULT 'redact',
            file_type TEXT DEFAULT '',
            status TEXT DEFAULT 'processing',
            risk_score INTEGER DEFAULT 0,
            risk_level TEXT DEFAULT 'LOW',
            FOREIGN KEY (uploaded_by) REFERENCES users(id)
        )
    """)

    # Migrate existing DB: add risk_score / risk_level columns if missing
    existing_cols = [
        row[1] for row in cursor.execute("PRAGMA table_info(files)").fetchall()
    ]
    if "risk_score" not in existing_cols:
        cursor.execute("ALTER TABLE files ADD COLUMN risk_score INTEGER DEFAULT 0")
    if "risk_level" not in existing_cols:
        cursor.execute("ALTER TABLE files ADD COLUMN risk_level TEXT DEFAULT 'LOW'")
    if "masking_purpose" not in existing_cols:
        cursor.execute("ALTER TABLE files ADD COLUMN masking_purpose TEXT DEFAULT 'general'")

    # --- Audit logs table ---
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            username TEXT NOT NULL,
            action TEXT NOT NULL,
            filename TEXT DEFAULT '',
            details TEXT DEFAULT '',
            timestamp TEXT NOT NULL
        )
    """)

    conn.commit()

    # --- Seed demo users (local dev / demos only) ---
    # admin/admin123 and user/user123 are publicly documented, so they are only
    # created when DEMO_MODE is switched on — never by default in a deployment.
    if demo_mode_enabled():
        _seed_user(cursor, conn, "admin", "admin123", "admin")
        _seed_user(cursor, conn, "user", "user123", "user")
    else:
        print("[DB] DEMO_MODE is off — demo users not seeded.")

    conn.close()
    print("[DB] Database initialized successfully.")


def _seed_user(cursor, conn, username: str, password: str, role: str):
    """Insert default user if it doesn't already exist."""
    existing = cursor.execute(
        "SELECT id FROM users WHERE username = ?", (username,)
    ).fetchone()
    if not existing:
        password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
        cursor.execute(
            "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (username, password_hash, role, datetime.utcnow().isoformat()),
        )
        conn.commit()
        print(f"[DB] Seeded user: {username} ({role})")


# ── User helpers ─────────────────────────────────────────────────────────────

def get_user_by_username(username: str):
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def get_user_by_id(user_id: int):
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def get_all_users():
    conn = get_db()
    rows = conn.execute("SELECT id, username, role, created_at FROM users").fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ── File helpers ──────────────────────────────────────────────────────────────

def insert_file(
    original_filename: str,
    original_path: str,
    sanitized_path: str,
    uploaded_by: int,
    uploaded_by_username: str,
    pii_count: int,
    pii_types: str,
    masking_mode: str,
    file_type: str,
    status: str = "done",
    risk_score: int = 0,
    risk_level: str = "LOW",
    masking_purpose: str = "general",
) -> int:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        """INSERT INTO files
           (original_filename, original_path, sanitized_path, uploaded_by,
            uploaded_by_username, upload_time, pii_count, pii_types, masking_mode,
            file_type, status, risk_score, risk_level, masking_purpose)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            original_filename,
            original_path,
            sanitized_path,
            uploaded_by,
            uploaded_by_username,
            datetime.utcnow().isoformat(),
            pii_count,
            pii_types,
            masking_mode,
            file_type,
            status,
            risk_score,
            risk_level,
            masking_purpose,
        ),
    )
    file_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return file_id


def get_file_by_id(file_id: int):
    conn = get_db()
    row = conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def get_all_files():
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM files ORDER BY upload_time DESC"
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def update_file_status(file_id: int, status: str, sanitized_path: str = None,
                       pii_count: int = None, pii_types: str = None):
    conn = get_db()
    if sanitized_path and pii_count is not None:
        conn.execute(
            "UPDATE files SET status=?, sanitized_path=?, pii_count=?, pii_types=? WHERE id=?",
            (status, sanitized_path, pii_count, pii_types, file_id),
        )
    else:
        conn.execute("UPDATE files SET status=? WHERE id=?", (status, file_id))
    conn.commit()
    conn.close()


# ── Audit log helpers ─────────────────────────────────────────────────────────

def log_audit(user_id: int, username: str, action: str,
              filename: str = "", details: str = ""):
    conn = get_db()
    conn.execute(
        """INSERT INTO audit_logs (user_id, username, action, filename, details, timestamp)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (user_id, username, action, filename, details, datetime.utcnow().isoformat()),
    )
    conn.commit()
    conn.close()


def get_audit_logs(limit: int = 100):
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]
