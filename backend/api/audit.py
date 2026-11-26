"""Structured per-request audit logging.

Records who called, what purpose module they used, what entity types and counts
were found, the risk score, and — for residual-risk calls — the before/after k
values.

It never records PII values or the contents of flagged rows. What goes in is
entity *types* and *counts*, row *positions* and group *sizes*; the values
themselves stay out of the log by construction.
"""

import json
import logging
import uuid
from typing import Any, Dict, List, Optional

from . import store

logger = logging.getLogger("pii.audit")

#: Keys that must never appear in an audit record, whatever the caller passes.
FORBIDDEN_FIELDS = frozenset(
    {"value", "values", "text", "sanitized_text", "original_text", "rows",
     "flagged_rows", "row_values", "sample", "content"}
)


def _scrub(detail: Optional[Dict[str, Any]]) -> Optional[str]:
    """Drop any field that could carry PII, then serialize what is left."""
    if not detail:
        return None
    safe = {k: v for k, v in detail.items() if k not in FORBIDDEN_FIELDS}
    return json.dumps(safe, default=str) if safe else None


def record_event(
    action: str,
    endpoint: str,
    key_id: Optional[str] = None,
    org_id: Optional[str] = None,
    purpose_module: Optional[str] = None,
    mode: Optional[str] = None,
    job_id: Optional[str] = None,
    status_code: int = 200,
    entity_counts: Optional[Dict[str, int]] = None,
    risk_score: Optional[int] = None,
    risk_level: Optional[str] = None,
    k_before: Optional[int] = None,
    k_after: Optional[int] = None,
    k_target: Optional[int] = None,
    rows_flagged: Optional[int] = None,
    outcome: str = "ok",
    detail: Optional[Dict[str, Any]] = None,
) -> str:
    """Write one audit row. Returns the event id."""
    counts = entity_counts or {}
    entity_types: List[str] = sorted(counts.keys())

    event = {
        "event_id": str(uuid.uuid4()),
        "timestamp": store.utc_now(),
        "key_id": key_id,
        "org_id": org_id,
        "action": action,
        "endpoint": endpoint,
        "purpose_module": purpose_module,
        "mode": mode,
        "job_id": job_id,
        "status_code": status_code,
        # Types and counts only — never the matched values.
        "entity_types": json.dumps(entity_types) if entity_types else None,
        "entity_counts": json.dumps(counts) if counts else None,
        "entity_total": sum(counts.values()) if counts else 0,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "k_before": k_before,
        "k_after": k_after,
        "k_target": k_target,
        "rows_flagged": rows_flagged,
        "outcome": outcome,
        "detail": _scrub(detail),
    }

    try:
        store.insert_audit_event(event)
    except Exception:  # auditing must never break the request path
        logger.exception("[Audit] failed to persist audit event for %s", endpoint)

    logger.info(
        "[Audit] %s %s org=%s key=%s purpose=%s entities=%s risk=%s k=%s->%s outcome=%s",
        action,
        endpoint,
        org_id,
        key_id,
        purpose_module,
        event["entity_total"],
        risk_score,
        k_before,
        k_after,
        outcome,
    )
    return event["event_id"]


def list_events(
    org_id: Optional[str] = None, limit: int = 100, offset: int = 0
) -> List[Dict[str, Any]]:
    return store.list_audit_events(org_id=org_id, limit=limit, offset=offset)
