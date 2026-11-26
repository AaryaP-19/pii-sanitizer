"""Optional bridge from an API sanitize call into the app's file library.

The bundled dashboard lists, previews and downloads processed files from the
legacy ``files`` table. When a first-party client sanitizes through the API it
can ask for the result to be indexed there too, so that view keeps working.

This is the API layer's business, not the core's — ``core`` knows nothing about
the app's database.
"""

import logging
import os
import shutil
from typing import Optional

logger = logging.getLogger("pii.api.library")


def register(
    username: str,
    original_path: str,
    original_filename: str,
    sanitized_path: Optional[str],
    pii_count: int,
    pii_types: str,
    mode: str,
    purpose: str,
    file_type: str,
    risk_score: int,
    risk_level: str,
) -> Optional[int]:
    """Index a sanitized file in the app library. Returns the file id, or None.

    Failure here never fails the API call — the sanitize result stands on its
    own; only the dashboard listing is affected.
    """
    try:
        import database
    except ImportError:
        logger.debug("[Library] app database not importable; skipping registration")
        return None

    try:
        user = database.get_user_by_username(username)
        if not user:
            logger.info("[Library] unknown user '%s'; not registering", username)
            return None

        file_id = database.insert_file(
            original_filename=original_filename,
            original_path=original_path,
            sanitized_path=sanitized_path,
            uploaded_by=user["id"],
            uploaded_by_username=user["username"],
            pii_count=pii_count,
            pii_types=pii_types,
            masking_mode=mode,
            file_type=file_type,
            status="done",
            risk_score=risk_score,
            risk_level=risk_level,
            masking_purpose=purpose,
        )
        database.log_audit(
            user_id=user["id"],
            username=user["username"],
            action="UPLOAD",
            filename=original_filename,
            details=(
                f"Detected {pii_count} PII items via API. Mode={mode}. "
                f"Purpose={purpose}. Risk={risk_level}({risk_score}). Types: {pii_types}"
            ),
        )
        return file_id
    except Exception:
        logger.exception("[Library] could not register %s", original_filename)
        return None


def keep_original(temp_path: str, filename: str) -> Optional[str]:
    """Copy an uploaded file into the app's originals directory.

    The library's preview and 'download original' views read from there, so a
    registered file needs its original to outlive the request's temp directory.
    """
    try:
        from core.files.processors import ORIGINALS_DIR, _safe_filename

        import time

        os.makedirs(ORIGINALS_DIR, exist_ok=True)
        stored_name = f"{int(time.time())}_{_safe_filename(filename)}"
        destination = os.path.join(ORIGINALS_DIR, stored_name)
        shutil.copyfile(temp_path, destination)
        return destination
    except Exception:
        logger.exception("[Library] could not retain original for %s", filename)
        return None
