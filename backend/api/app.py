"""The API-first delivery layer for the PII sanitizer.

All sanitization, masking and risk logic lives in ``core``; this package only
handles HTTP, authentication, rate limiting, jobs and auditing.

Interactive docs: ``/docs`` (Swagger UI) and ``/redoc``; the raw schema is at
``/openapi.json``.
"""

import logging
import os
from contextlib import asynccontextmanager

from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

load_dotenv(dotenv_path=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env"))

from . import store  # noqa: E402
from .bootstrap import ensure_internal_key  # noqa: E402
from .routers import audit_log, jobs, keys, modules, residual_risk, sanitize  # noqa: E402

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("pii.api")

DESCRIPTION = """
API-first PII sanitization.

**Authentication** — every `/api/v1` endpoint takes an API key:

```
Authorization: Bearer pii_sk_test_...
```

Keys are scoped to an organisation and to a set of purpose modules, and are
rate limited per key. A call to a module the key is not scoped for returns
`403`; a revoked or unknown key returns `401`; exceeding the tier budget
returns `429`.

**Purpose modules** — `general`, `medical`, `hr`, `legal`, `vendor`,
`research`. Each declares which PII types it may keep in the clear and the
minimum k-anonymity it accepts for a tabular release.

**Residual risk** — masking removes direct identifiers; it does not stop a
combination of age, pincode and gender identifying someone. `/audit/residual-risk`
measures k on already-masked tabular data, generalizes the quasi-identifiers
until the target is met, and reports what it cost.
"""

@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Create the API tables and make sure the internal frontend key exists."""
    store.init_db()
    if os.environ.get("PII_SKIP_BOOTSTRAP") != "1":
        raw, record = ensure_internal_key()
        if raw:
            logger.info(
                "[Startup] internal frontend key ready: %s (%s)",
                record.key_id,
                record.key_prefix,
            )
    logger.info("[Startup] PII Sanitizer API v3 ready — docs at /docs")
    yield


app = FastAPI(
    title="PII Sanitizer API",
    description=DESCRIPTION,
    version="3.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(sanitize.router)
app.include_router(residual_risk.router)
app.include_router(jobs.router)
app.include_router(modules.router)
app.include_router(audit_log.router)
app.include_router(keys.router)


@app.get("/health", tags=["System"], summary="Liveness probe")
def health() -> dict:
    return {"status": "ok", "service": "PII Sanitizer API", "version": app.version}
