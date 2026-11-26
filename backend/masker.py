"""Backwards-compatible shim.

The masking logic now lives in ``core.masking``. This module re-exports it so
the existing app (``main.py``) keeps working unchanged.
"""

from core.masking.purposes import EXEMPT_BY_PURPOSE  # noqa: F401
from core.masking.strategies import (  # noqa: F401
    _mask_value,
    _sort_findings,
    apply_masking,
    mask,
    mask_findings,
    redact,
    tokenize,
)
