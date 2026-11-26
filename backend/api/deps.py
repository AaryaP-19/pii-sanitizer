"""FastAPI dependencies: API-key authentication, scoping and rate limiting.

``verify_api_key`` is the single gate on every v1 endpoint. It:

* rejects a missing, malformed, unknown or revoked key with **401**
* rejects a purpose module the key is not scoped for with **403**
* rejects a key over its tier's rolling-minute budget with **429**
"""

import json
import logging
from dataclasses import dataclass
from typing import Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from core.masking.purposes import VALID_PURPOSES, min_k_for_purpose

from . import keys as keystore
from . import store
from .ratelimit import limiter

logger = logging.getLogger("pii.auth")

bearer_scheme = HTTPBearer(auto_error=False, description="pii_sk_test_... / pii_sk_live_...")


@dataclass
class ApiKeyContext:
    """The authenticated caller, passed to every route."""

    record: keystore.ApiKeyRecord
    rate_limit: int
    rate_remaining: int

    @property
    def key_id(self) -> str:
        return self.record.key_id

    @property
    def org_id(self) -> str:
        return self.record.org_id

    @property
    def allowed_modules(self):
        return self.record.allowed_modules

    def require_module(self, purpose: str) -> str:
        """Assert this key may use ``purpose``, or raise 403.

        Routes that take multipart bodies call this explicitly, because the
        purpose only becomes readable once the form has been parsed.
        """
        if purpose not in VALID_PURPOSES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"Unknown purpose module '{purpose}'. "
                    f"Valid modules: {', '.join(VALID_PURPOSES)}"
                ),
            )
        if not self.record.allows(purpose):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"This API key is not permitted to use the '{purpose}' purpose "
                    f"module. Allowed modules: {', '.join(self.allowed_modules)}"
                ),
            )
        return purpose

    def min_k_target(self, purpose: str) -> int:
        """The k floor the calling key's purpose module insists on."""
        return min_k_for_purpose(purpose)


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


async def _purpose_from_request(request: Request) -> Optional[str]:
    """Best-effort read of the requested purpose module.

    Query parameters and JSON bodies are readable here (Starlette caches the
    body, so the route still receives it). Multipart form bodies are left
    alone — those routes call :meth:`ApiKeyContext.require_module` themselves.
    """
    purpose = request.query_params.get("purpose")
    if purpose:
        return purpose

    content_type = request.headers.get("content-type", "")
    if not content_type.startswith("application/json"):
        return None

    try:
        body = await request.body()
        if not body:
            return None
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None

    if isinstance(payload, dict):
        value = payload.get("purpose")
        return value if isinstance(value, str) else None
    return None


async def verify_api_key(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
) -> ApiKeyContext:
    """Authenticate, scope-check and rate-limit the caller."""
    if credentials is None or not credentials.credentials:
        raise _unauthorized("Missing API key. Send 'Authorization: Bearer pii_sk_...'.")

    raw_key = credentials.credentials.strip()
    record = keystore.lookup(raw_key)

    if record is None:
        raise _unauthorized("Invalid API key.")
    if not record.is_active:
        raise _unauthorized("This API key has been revoked.")

    state = limiter.check(record.key_id, record.rate_limit_per_minute)
    if not state.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                f"Rate limit exceeded for the '{record.rate_limit_tier}' tier "
                f"({state.limit} requests/minute). Retry in {state.retry_after}s."
            ),
            headers={
                "Retry-After": str(state.retry_after),
                "X-RateLimit-Limit": str(state.limit),
                "X-RateLimit-Remaining": "0",
            },
        )

    context = ApiKeyContext(
        record=record, rate_limit=state.limit, rate_remaining=state.remaining
    )

    purpose = await _purpose_from_request(request)
    if purpose:
        context.require_module(purpose)

    try:
        store.touch_key(record.key_id)
    except Exception:  # last-used tracking is not worth failing a request over
        logger.debug("[Auth] could not update last_used_at for %s", record.key_id)

    request.state.api_key = context
    return context
