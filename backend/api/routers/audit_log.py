"""GET /api/v1/audit-log — the structured audit trail for the calling org."""

from fastapi import APIRouter, Depends, Query

from .. import audit as audit_service
from ..deps import ApiKeyContext, verify_api_key
from ..schemas import AuditLogEntry, AuditLogResponse

router = APIRouter(prefix="/api/v1", tags=["Audit Log"])


@router.get(
    "/audit-log",
    response_model=AuditLogResponse,
    summary="Read this organisation's audit trail",
)
def get_audit_log(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    context: ApiKeyContext = Depends(verify_api_key),
) -> AuditLogResponse:
    """Audit events for the caller's organisation.

    Entries carry entity types and counts, risk scores and k values — never the
    PII values themselves and never the contents of flagged rows.
    """
    events = audit_service.list_events(
        org_id=context.org_id, limit=limit, offset=offset
    )
    entries = [
        AuditLogEntry(
            event_id=event["event_id"],
            timestamp=event["timestamp"],
            key_id=event.get("key_id"),
            org_id=event.get("org_id"),
            action=event["action"],
            endpoint=event["endpoint"],
            purpose_module=event.get("purpose_module"),
            mode=event.get("mode"),
            job_id=event.get("job_id"),
            status_code=event.get("status_code"),
            entity_types=event.get("entity_types"),
            entity_counts=event.get("entity_counts"),
            entity_total=event.get("entity_total") or 0,
            risk_score=event.get("risk_score"),
            risk_level=event.get("risk_level"),
            k_before=event.get("k_before"),
            k_after=event.get("k_after"),
            k_target=event.get("k_target"),
            rows_flagged=event.get("rows_flagged"),
            outcome=event.get("outcome"),
        )
        for event in events
    ]
    return AuditLogResponse(count=len(entries), events=entries)
