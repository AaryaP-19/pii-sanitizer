"""POST /api/v1/keys/rotate — revoke a key and issue its replacement."""

import logging

from fastapi import APIRouter, Depends, HTTPException, status

from .. import audit as audit_log
from .. import keys as keystore
from ..deps import ApiKeyContext, verify_api_key
from ..ratelimit import limiter
from ..schemas import KeyInfo, KeyRotateRequest, KeyRotateResponse

logger = logging.getLogger("pii.api.keys")

router = APIRouter(prefix="/api/v1/keys", tags=["Keys"])


@router.post(
    "/rotate",
    response_model=KeyRotateResponse,
    summary="Rotate an API key (revokes the old one, returns the new one once)",
)
def rotate(
    request: KeyRotateRequest,
    context: ApiKeyContext = Depends(verify_api_key),
) -> KeyRotateResponse:
    """Issue a replacement key with the same org, modules and tier.

    The old key is revoked immediately. The raw replacement is returned in this
    response and nowhere else — only its hash is stored.
    """
    target_id = request.key_id or context.key_id

    if request.key_id and request.key_id != context.key_id:
        target = keystore.store.get_key_by_id(request.key_id)
        if not target or target["org_id"] != context.org_id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No such key in this organisation: {request.key_id}",
            )
        if target["status"] != "active":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="That key is already revoked.",
            )

    try:
        new_raw, new_record, old_record = keystore.rotate_key(target_id, request.label)
    except keystore.KeyError_ as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    # The revoked key's budget is no longer meaningful.
    limiter.reset(old_record.key_id)

    audit_log.record_event(
        action="KEY_ROTATE",
        endpoint="/api/v1/keys/rotate",
        key_id=context.key_id,
        org_id=context.org_id,
        detail={
            "revoked_key_id": old_record.key_id,
            "new_key_id": new_record.key_id,
            "environment": new_record.environment,
            "allowed_modules": new_record.allowed_modules,
            "rate_limit_tier": new_record.rate_limit_tier,
        },
    )

    return KeyRotateResponse(
        message=(
            "Key rotated. Store the new key now — it will not be shown again."
        ),
        api_key=new_raw,
        new_key=KeyInfo(**new_record.to_dict()),
        revoked_key=KeyInfo(**old_record.to_dict()),
    )
