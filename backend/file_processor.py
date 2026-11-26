"""Backwards-compatible shim.

The file processors now live in ``core.files.processors``. This module
re-exports them so the existing app (``main.py``) keeps working unchanged.
"""

from core.files.processors import (  # noqa: F401
    ORIGINALS_DIR,
    SANITIZED_DIR,
    _dedup_findings,
    _read_raw_text,
    _safe_filename,
    _sanitized_name,
    process_csv,
    process_docx,
    process_excel,
    process_file,
    process_json,
    process_pdf,
    process_sql,
    process_text,
)
