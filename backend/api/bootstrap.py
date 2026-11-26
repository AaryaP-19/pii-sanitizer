"""Bootstrap the internal API key the bundled frontend uses.

The frontend is a first-party client, so it gets its own key rather than
calling core functions directly. The raw key is written once to a local file
the dev server can read; only its hash reaches the database.
"""

import logging
import os
from typing import Optional, Tuple

from core.masking.purposes import VALID_PURPOSES

from . import keys as keystore

logger = logging.getLogger("pii.bootstrap")

INTERNAL_ORG_ID = os.environ.get("PII_INTERNAL_ORG_ID", "org_internal_frontend")
INTERNAL_LABEL = "internal-frontend"

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROJECT_DIR = os.path.dirname(BACKEND_DIR)
KEY_FILE = os.path.join(BACKEND_DIR, ".internal_api_key")
FRONTEND_ENV_FILE = os.path.join(PROJECT_DIR, "frontend", ".env.local")


def _active_internal_key() -> Optional[keystore.ApiKeyRecord]:
    for record in keystore.list_keys(INTERNAL_ORG_ID):
        if record.is_active and record.label == INTERNAL_LABEL:
            return record
    return None


def _write_key_files(raw_key: str) -> None:
    """Persist the raw key where the dev frontend can pick it up."""
    try:
        with open(KEY_FILE, "w", encoding="utf-8") as handle:
            handle.write(raw_key + "\n")
    except OSError:
        logger.warning("[Bootstrap] could not write %s", KEY_FILE)

    if not os.path.isdir(os.path.dirname(FRONTEND_ENV_FILE)):
        return
    try:
        lines = []
        if os.path.exists(FRONTEND_ENV_FILE):
            with open(FRONTEND_ENV_FILE, "r", encoding="utf-8") as handle:
                lines = [
                    line for line in handle.read().splitlines()
                    if not line.startswith("REACT_APP_PII_API_KEY=")
                ]
        lines.append(f"REACT_APP_PII_API_KEY={raw_key}")
        with open(FRONTEND_ENV_FILE, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines).strip() + "\n")
    except OSError:
        logger.warning("[Bootstrap] could not write %s", FRONTEND_ENV_FILE)


def ensure_internal_key() -> Tuple[Optional[str], keystore.ApiKeyRecord]:
    """Make sure an internal frontend key exists.

    Order of preference:
      1. ``PII_INTERNAL_API_KEY`` from the environment — registered if unknown.
      2. An existing active internal key in the database.
      3. A freshly minted key, written to ``backend/.internal_api_key`` and
         ``frontend/.env.local``.

    Returns ``(raw_key_or_None, record)``. The raw key is None when the key
    already existed and its secret is not recoverable.
    """
    configured = os.environ.get("PII_INTERNAL_API_KEY", "").strip()
    if configured:
        existing = keystore.lookup(configured)
        if existing and existing.is_active:
            return configured, existing
        raw, record = keystore.create_key(
            org_id=INTERNAL_ORG_ID,
            allowed_modules=list(VALID_PURPOSES),
            rate_limit_tier="internal",
            environment=keystore.environment_of(configured) or "test",
            label=INTERNAL_LABEL,
            raw_key=configured,
        )
        logger.info("[Bootstrap] registered internal key from PII_INTERNAL_API_KEY")
        return raw, record

    existing = _active_internal_key()
    if existing:
        return None, existing

    raw, record = keystore.create_key(
        org_id=INTERNAL_ORG_ID,
        allowed_modules=list(VALID_PURPOSES),
        rate_limit_tier="internal",
        environment="test",
        label=INTERNAL_LABEL,
    )
    _write_key_files(raw)
    logger.info(
        "[Bootstrap] minted internal frontend key %s (written to %s)",
        record.key_id,
        KEY_FILE,
    )
    return raw, record


def read_internal_key_file() -> Optional[str]:
    """Read back the raw internal key from disk, if it was written there."""
    try:
        with open(KEY_FILE, "r", encoding="utf-8") as handle:
            return handle.read().strip() or None
    except OSError:
        return None
