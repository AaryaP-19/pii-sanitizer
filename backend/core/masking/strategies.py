"""Masking strategies: redact, partial mask, tokenize.

Extracted verbatim from the original ``backend/masker.py``. Per-type mask
shapes and the purpose-exemption behaviour are unchanged.
"""

import re
from typing import List, Dict, Any, Tuple

from .purposes import EXEMPT_BY_PURPOSE
from .spans import apply_spans

def _sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Sort findings by start position descending (for safe in-place replacement)."""
    return sorted(findings, key=lambda x: x["start"], reverse=True)


# ── Masking helpers ───────────────────────────────────────────────────────────

def _mask_value(pii_type: str, value: str) -> str:
    """Apply type-specific partial masking."""
    v = value.strip()

    if pii_type == "EMAIL":
        parts = v.split("@")
        if len(parts) == 2:
            return f"****@{parts[1]}"
        return "****@****.***"

    if pii_type == "PHONE":
        digits = re.sub(r"\D", "", v)
        if len(digits) >= 10:
            return digits[:3] + "****" + digits[-3:]
        return "*" * len(v)

    if pii_type == "AADHAAR":
        # FIX: fully mask all groups — XXXX XXXX XXXX
        digits = re.sub(r"\s", "", v)
        # Preserve original spacing pattern if present
        if " " in v:
            parts = v.split()
            return " ".join("X" * len(p) for p in parts)
        # No spaces: mask in groups of 4
        groups = [digits[i:i+4] for i in range(0, len(digits), 4)]
        return " ".join("X" * len(g) for g in groups)

    if pii_type == "PAN":
        # FIX: XXXXX1234X — mask the 5 letters, keep 4 digits, mask last letter
        # PAN format: AAAAA9999A  (5 alpha, 4 digits, 1 alpha)
        if len(v) == 10:
            return "X" * 5 + v[5:9] + "X"
        # Fallback for non-standard length
        return "X" * (len(v) - 4) + v[-4:]

    if pii_type == "CREDIT_CARD":
        digits = re.sub(r"[\s\-]", "", v)
        return "**** **** **** " + digits[-4:]

    if pii_type == "BANK_ACCOUNT":
        # FIX: mask everything except last 4 digits → XXXXXXXXXX9834
        digits = re.sub(r"\s", "", v)
        if len(digits) <= 4:
            return "X" * len(digits)
        return "X" * (len(digits) - 4) + digits[-4:]

    if pii_type == "IP_ADDRESS":
        parts = v.split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.***,***"
        return "***.***.***,***"

    if pii_type in ("NAME", "ADDRESS"):
        words = v.split()
        if len(words) == 1:
            return words[0][0] + "***" if words[0] else "***"
        return words[0][0] + "*** " + " ".join("***" for _ in words[1:])

    if pii_type == "DOB":
        return "**/**/****"

    if pii_type == "CVV":
        return "***"

    if pii_type == "PIN_CODE":
        return v[:3] + "***"

    if pii_type == "VOTER_ID":
        return v[:3] + "*" * (len(v) - 3)

    if pii_type == "DRIVING_LICENSE":
        return v[:3] + "*" * (len(v) - 3)

    if pii_type == "GSTIN":
        return v[:2] + "*" * (len(v) - 2)

    if pii_type == "VEHICLE_REG":
        return v[:2] + "*" * (len(v) - 2)

    if pii_type == "CARD_EXPIRY":
        return "**/**"

    if pii_type == "SALARY":
        return "[SALARY REDACTED]"

    if pii_type == "MAC_ADDRESS":
        return v[:6] + "**:**:**"

    if pii_type == "IMEI":
        return v[:6] + "*" * (len(v) - 6)

    if pii_type == "GPS_COORDINATES":
        return "[LOCATION REDACTED]"

    if pii_type == "DEVICE_ID":
        parts = v.split("-")
        return f"{parts[0]}-****" if len(parts) > 1 else "****"

    if pii_type == "FINGERPRINT":
        return "fp_hash_****"

    if pii_type == "FACE_TEMPLATE":
        return "face_tmp_****"

    if pii_type == "INSURANCE_POLICY":
        parts = v.split("-")
        return f"{parts[0]}-*******" if len(parts) > 1 else v[:4] + "*******"

    if pii_type == "BLOOD_GROUP":
        return "[REDACTED]"

    if pii_type == "MEDICAL_RECORD":
        parts = v.split("-")
        return f"{parts[0]}-****-****" if len(parts) >= 3 else v[:4] + "****"

    if pii_type == "PATIENT_ID":
        return v[:3] + "*" * (len(v) - 3)

    if pii_type == "PASSPORT":
        return v[0] + "****" + v[-3:] if len(v) >= 4 else v[0] + "****"

    if pii_type == "UPI_ID":
        parts = v.split("@")
        return "****@" + parts[1] if len(parts) == 2 else "****@upi"

    if pii_type == "IFSC":
        return v[:4] + "****"

    if pii_type == "TRANSACTION_ID":
        return v[:3] + "*" * (len(v) - 3)

    if pii_type == "MOBILE_INTL":
        digits = re.sub(r"\D", "", v)
        if len(digits) >= 10:
            return digits[:3] + "****" + digits[-3:]
        return "*" * len(v)

    if pii_type == "TAN":
        return v[:4] + "****" + v[-1:]

    # Generic fallback
    if len(v) <= 4:
        return "*" * len(v)
    return v[0] + "*" * (len(v) - 2) + v[-1]


# ── Public API ────────────────────────────────────────────────────────────────

def redact(text: str, findings: List[Dict[str, Any]], purpose: str = "general") -> Tuple[str, int]:
    """
    Replace all PII spans with [REDACTED].
    Skips PII types exempted by the given purpose.
    Returns (masked_text, total_count).

    Offsets are resolved against the original text and applied in one pass, so
    overlapping or duplicated spans cannot corrupt each other.
    """
    exempt = EXEMPT_BY_PURPOSE.get(purpose, [])
    result, count, _dropped = apply_spans(
        text, findings, lambda f: "[REDACTED]", exempt
    )
    return result, count


def mask_findings(text: str, findings: List[Dict[str, Any]], purpose: str = "general") -> Tuple[str, int]:
    """
    Replace PII spans with type-specific partial mask.
    Skips PII types exempted by the given purpose.
    Returns (masked_text, total_count).
    """
    exempt = EXEMPT_BY_PURPOSE.get(purpose, [])
    result, count, _dropped = apply_spans(
        text, findings, lambda f: _mask_value(f["type"], f["value"]), exempt
    )
    return result, count

def mask(text: str, pii_type: str, purpose: str = "general") -> str:
    """
    Scalar mask function for individual text items.
    """
    if pii_type in EXEMPT_BY_PURPOSE.get(purpose, []):
        return text
    return _mask_value(pii_type, text)


def tokenize(text: str, findings: List[Dict[str, Any]], purpose: str = "general") -> Tuple[str, int]:
    """
    Replace distinct PII values with sequential tokens (TOKEN_001 …).
    Same value always gets the same token.
    Returns (masked_text, total_count).
    """
    # Build value → token mapping (preserve order)
    token_map: Dict[str, str] = {}
    counter = 1
    for f in sorted(findings, key=lambda x: x["start"]):
        canonical = f["value"].strip()
        if canonical not in token_map:
            token_map[canonical] = f"TOKEN_{counter:03d}"
            counter += 1

    exempt = EXEMPT_BY_PURPOSE.get(purpose, [])
    result, count, _dropped = apply_spans(
        text,
        findings,
        lambda f: token_map.get(f["value"].strip(), "TOKEN_XXX"),
        exempt,
    )
    return result, count


def apply_masking(text: str, findings: List[Dict[str, Any]], mode: str = "redact", purpose: str = "general") -> Tuple[str, int]:
    """
    Dispatch to the appropriate masking function based on mode.
    mode: 'redact' | 'mask' | 'tokenize'
    Returns (masked_text, count).
    """
    mode = mode.lower().strip()
    if mode == "redact":
        return redact(text, findings, purpose)
    elif mode == "mask":
        return mask_findings(text, findings, purpose)
    elif mode == "tokenize":
        return tokenize(text, findings, purpose)
    else:
        return redact(text, findings)  # safe default
