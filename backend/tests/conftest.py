"""Shared fixtures: an isolated database and API keys for each test."""

import os
import sys
import tempfile

import pytest

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

# Point the API at a throwaway database and skip the internal-key bootstrap
# before any api.* module reads these at import time.
_TMP_DB = os.path.join(tempfile.mkdtemp(prefix="pii_test_db_"), "test_api.db")
os.environ["PII_API_DB"] = _TMP_DB
os.environ["PII_SKIP_BOOTSTRAP"] = "1"
os.environ.pop("GEMINI_API_KEY", None)  # keep tests offline: regex detection only
# auth.py refuses to import without a JWT key; tests get a throwaway one.
os.environ["SECRET_KEY"] = "test-only-secret-not-for-production"

from fastapi.testclient import TestClient  # noqa: E402

from api import keys as keystore  # noqa: E402
from api import store  # noqa: E402
from api.app import app  # noqa: E402
from api.ratelimit import limiter  # noqa: E402


@pytest.fixture(autouse=True)
def clean_state():
    """Fresh tables and rate-limit counters for every test."""
    store.init_db()
    with store.connection() as conn:
        conn.execute("DELETE FROM api_keys")
        conn.execute("DELETE FROM api_jobs")
        conn.execute("DELETE FROM api_audit_log")
    limiter.reset()
    yield
    limiter.reset()


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def make_key(
    modules=("general", "medical", "research"),
    tier="standard",
    org_id="org_test",
    environment="test",
    label="test-key",
):
    """Issue a key and return ``(raw_key, record)``."""
    return keystore.create_key(
        org_id=org_id,
        allowed_modules=list(modules),
        rate_limit_tier=tier,
        environment=environment,
        label=label,
    )


@pytest.fixture
def api_key():
    raw, record = make_key()
    return raw, record


@pytest.fixture
def auth(api_key):
    raw, _record = api_key
    return {"Authorization": f"Bearer {raw}"}
