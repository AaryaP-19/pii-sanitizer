"""SQLite storage for API keys, jobs and the structured API audit log.

These are new tables in the existing ``pii_sanitizer.db``; nothing that the
original app writes is touched.
"""

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

DB_PATH = os.environ.get(
    "PII_API_DB",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "pii_sanitizer.db"),
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    """Create the API tables if they do not exist. Never drops anything."""
    with connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS api_keys (
                key_id TEXT PRIMARY KEY,
                key_hash TEXT NOT NULL UNIQUE,
                key_prefix TEXT NOT NULL,
                environment TEXT NOT NULL,
                org_id TEXT NOT NULL,
                label TEXT DEFAULT '',
                allowed_modules TEXT NOT NULL,
                rate_limit_tier TEXT NOT NULL DEFAULT 'standard',
                status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL,
                revoked_at TEXT,
                rotated_to TEXT,
                last_used_at TEXT
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_api_keys_org ON api_keys(org_id)")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS api_jobs (
                job_id TEXT PRIMARY KEY,
                key_id TEXT NOT NULL,
                org_id TEXT NOT NULL,
                job_type TEXT NOT NULL,
                status TEXT NOT NULL,
                purpose TEXT,
                mode TEXT,
                created_at TEXT NOT NULL,
                completed_at TEXT,
                result_json TEXT,
                error TEXT
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_api_jobs_key ON api_jobs(key_id)")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS api_audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                key_id TEXT,
                org_id TEXT,
                action TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                purpose_module TEXT,
                mode TEXT,
                job_id TEXT,
                status_code INTEGER,
                entity_types TEXT,
                entity_counts TEXT,
                entity_total INTEGER DEFAULT 0,
                risk_score INTEGER,
                risk_level TEXT,
                k_before INTEGER,
                k_after INTEGER,
                k_target INTEGER,
                rows_flagged INTEGER,
                outcome TEXT,
                detail TEXT
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_ts ON api_audit_log(timestamp)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_org ON api_audit_log(org_id)")


# ── API keys ──────────────────────────────────────────────────────────────────


def insert_key(record: Dict[str, Any]) -> None:
    with connection() as conn:
        conn.execute(
            """
            INSERT INTO api_keys
                (key_id, key_hash, key_prefix, environment, org_id, label,
                 allowed_modules, rate_limit_tier, status, created_at)
            VALUES (:key_id, :key_hash, :key_prefix, :environment, :org_id, :label,
                    :allowed_modules, :rate_limit_tier, :status, :created_at)
            """,
            record,
        )


def get_key_by_hash(key_hash: str) -> Optional[Dict[str, Any]]:
    with connection() as conn:
        row = conn.execute(
            "SELECT * FROM api_keys WHERE key_hash = ?", (key_hash,)
        ).fetchone()
    return dict(row) if row else None


def get_key_by_id(key_id: str) -> Optional[Dict[str, Any]]:
    with connection() as conn:
        row = conn.execute("SELECT * FROM api_keys WHERE key_id = ?", (key_id,)).fetchone()
    return dict(row) if row else None


def list_keys(org_id: Optional[str] = None) -> List[Dict[str, Any]]:
    with connection() as conn:
        if org_id:
            rows = conn.execute(
                "SELECT * FROM api_keys WHERE org_id = ? ORDER BY created_at DESC", (org_id,)
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM api_keys ORDER BY created_at DESC").fetchall()
    return [dict(r) for r in rows]


def revoke_key(key_id: str, rotated_to: Optional[str] = None) -> None:
    with connection() as conn:
        conn.execute(
            "UPDATE api_keys SET status='revoked', revoked_at=?, rotated_to=? WHERE key_id=?",
            (utc_now(), rotated_to, key_id),
        )


def touch_key(key_id: str) -> None:
    with connection() as conn:
        conn.execute("UPDATE api_keys SET last_used_at=? WHERE key_id=?", (utc_now(), key_id))


# ── Jobs ──────────────────────────────────────────────────────────────────────


def insert_job(
    job_id: str,
    key_id: str,
    org_id: str,
    job_type: str,
    purpose: Optional[str] = None,
    mode: Optional[str] = None,
    status: str = "running",
) -> None:
    with connection() as conn:
        conn.execute(
            """
            INSERT INTO api_jobs
                (job_id, key_id, org_id, job_type, status, purpose, mode, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (job_id, key_id, org_id, job_type, status, purpose, mode, utc_now()),
        )


def complete_job(job_id: str, result: Dict[str, Any]) -> None:
    with connection() as conn:
        conn.execute(
            "UPDATE api_jobs SET status='succeeded', completed_at=?, result_json=? WHERE job_id=?",
            (utc_now(), json.dumps(result, default=str), job_id),
        )


def fail_job(job_id: str, error: str) -> None:
    with connection() as conn:
        conn.execute(
            "UPDATE api_jobs SET status='failed', completed_at=?, error=? WHERE job_id=?",
            (utc_now(), error, job_id),
        )


def get_job(job_id: str) -> Optional[Dict[str, Any]]:
    with connection() as conn:
        row = conn.execute("SELECT * FROM api_jobs WHERE job_id = ?", (job_id,)).fetchone()
    if not row:
        return None
    job = dict(row)
    if job.get("result_json"):
        try:
            job["result"] = json.loads(job["result_json"])
        except json.JSONDecodeError:
            job["result"] = None
    else:
        job["result"] = None
    job.pop("result_json", None)
    return job


# ── Audit log ─────────────────────────────────────────────────────────────────


def insert_audit_event(event: Dict[str, Any]) -> None:
    columns = (
        "event_id", "timestamp", "key_id", "org_id", "action", "endpoint",
        "purpose_module", "mode", "job_id", "status_code", "entity_types",
        "entity_counts", "entity_total", "risk_score", "risk_level",
        "k_before", "k_after", "k_target", "rows_flagged", "outcome", "detail",
    )
    payload = {col: event.get(col) for col in columns}
    with connection() as conn:
        conn.execute(
            f"INSERT INTO api_audit_log ({', '.join(columns)}) "
            f"VALUES ({', '.join(':' + c for c in columns)})",
            payload,
        )


def list_audit_events(
    org_id: Optional[str] = None, limit: int = 100, offset: int = 0
) -> List[Dict[str, Any]]:
    with connection() as conn:
        if org_id:
            rows = conn.execute(
                "SELECT * FROM api_audit_log WHERE org_id = ? "
                "ORDER BY id DESC LIMIT ? OFFSET ?",
                (org_id, limit, offset),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM api_audit_log ORDER BY id DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()

    events = []
    for row in rows:
        event = dict(row)
        for field in ("entity_types", "entity_counts"):
            if event.get(field):
                try:
                    event[field] = json.loads(event[field])
                except json.JSONDecodeError:
                    event[field] = None
        events.append(event)
    return events
