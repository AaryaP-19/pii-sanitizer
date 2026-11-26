"""Standalone PII sanitization core.

Pure Python: detection, masking, file processing, risk scoring and the
k-anonymity residual-risk audit. No FastAPI / Flask imports live anywhere in
this package, so it can be used from an API, a CLI or a batch job.
"""

from core.masking.purposes import PURPOSE_MODULES, PurposeModule, get_purpose
from core.sanitizer import VALID_MODES, sanitize, sanitize_file
from core.types import Finding, RiskScore, SanitizeResult

__all__ = [
    "sanitize",
    "sanitize_file",
    "SanitizeResult",
    "Finding",
    "RiskScore",
    "PURPOSE_MODULES",
    "PurposeModule",
    "get_purpose",
    "VALID_MODES",
]
