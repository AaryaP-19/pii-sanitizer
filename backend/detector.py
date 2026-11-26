"""Backwards-compatible shim.

The detection logic now lives in ``core.detection``. This module re-exports it
so the existing app (``main.py``) keeps working unchanged.
"""

from core.detection.ai_detector import (  # noqa: F401
    _gemini_cache,
    _locate_in_text,
    detect_all_for_file,
    detect_with_gemini,
    detect_with_gemini_once,
)
from core.detection.regex_engine import (  # noqa: F401
    COLUMN_NAME_MAP,
    PATTERNS,
    _run_regex_on_text,
    detect_all,
    detect_regex,
    get_pii_summary,
)
from core.detection.risk import RISK_WEIGHTS, calculate_risk_score  # noqa: F401
