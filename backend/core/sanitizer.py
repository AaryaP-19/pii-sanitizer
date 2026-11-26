"""The core entry points: ``sanitize`` and ``sanitize_file``.

Plain functions with no web-framework dependency. They wire together the
existing detection, masking and risk-scoring logic without altering it.
"""

import os
from typing import Any, Dict, Optional

from core.detection.ai_detector import detect_all_for_file
from core.detection.regex_engine import get_pii_summary
from core.detection.risk import calculate_risk_score
from core.files import processors
from core.masking.purposes import get_purpose
from core.masking.strategies import apply_masking
from core.types import RiskScore, SanitizeResult
from core.verification import verify_masked_text

VALID_MODES = ("redact", "mask", "tokenize")


def _validate(purpose: str, mode: str) -> None:
    get_purpose(purpose)  # raises ValueError on an unknown module
    if mode not in VALID_MODES:
        raise ValueError(
            f"Unknown masking mode '{mode}'. Valid modes: {', '.join(VALID_MODES)}"
        )


def _risk_from_counts(entity_counts: Dict[str, int]) -> RiskScore:
    """Expand a {type: count} summary back into the list the scorer expects."""
    pii_list = []
    for pii_type, count in entity_counts.items():
        pii_list.extend({"type": pii_type} for _ in range(count))
    scored = calculate_risk_score(pii_list)
    return RiskScore(score=scored["score"], level=scored["level"])


def sanitize(input: str, purpose: str = "general", mode: str = "redact") -> SanitizeResult:
    """Detect and mask PII in a block of text.

    Runs the same regex engine plus the single contextual (Gemini) pass the
    web app has always used, then applies the purpose-aware masking strategy.
    """
    _validate(purpose, mode)

    findings = detect_all_for_file(input)
    sanitized_text, count = apply_masking(input, findings, mode, purpose)
    entity_counts = get_pii_summary(findings)

    # Re-run detection over the masked output. Anything still matching means
    # the sanitization did not do its job, so the result is flagged rather
    # than handed back as if it had succeeded.
    verification = verify_masked_text(sanitized_text, purpose)

    return SanitizeResult(
        sanitized_text=sanitized_text,
        original_text=input,
        pii_count=count,
        entity_counts=entity_counts,
        risk=_risk_from_counts(entity_counts),
        purpose=purpose,
        mode=mode,
        file_type="TEXT",
        status="done" if verification.clean else "leak_detected",
        error=None if verification.clean else (
            f"Verification found {len(verification.leaks)} PII match(es) "
            "still present after masking."
        ),
        verification=verification.to_dict(),
    )


def sanitize_file(
    original_path: str,
    original_filename: Optional[str] = None,
    purpose: str = "general",
    mode: str = "redact",
) -> SanitizeResult:
    """Detect and mask PII in a file, writing a sanitized copy alongside it."""
    _validate(purpose, mode)
    filename = original_filename or os.path.basename(original_path)

    result: Dict[str, Any] = processors.process_file(
        original_path, filename, mode, purpose
    )

    entity_counts = result.get("pii_summary") or {}

    # Same verification pass for files, over the extracted masked text.
    verification = verify_masked_text(result.get("sanitized_text", ""), purpose)
    status = result.get("status", "done")
    error = result.get("error")
    if status == "done" and not verification.clean:
        status = "leak_detected"
        error = (
            f"Verification found {len(verification.leaks)} PII match(es) "
            "still present after masking."
        )

    return SanitizeResult(
        sanitized_text=result.get("sanitized_text", ""),
        original_text=result.get("original_text", ""),
        pii_count=result.get("pii_count", 0),
        entity_counts=entity_counts,
        risk=_risk_from_counts(entity_counts),
        purpose=purpose,
        mode=mode,
        file_type=result.get("file_type", "UNKNOWN"),
        sanitized_path=result.get("sanitized_path"),
        status=status,
        error=error,
        verification=verification.to_dict(),
    )
