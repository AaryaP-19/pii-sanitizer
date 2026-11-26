"""The extraction into ``core`` must not have changed detection or masking.

These lock in the behaviour the web app had before the restructure: the same
patterns, the same per-type mask shapes, the same purpose exemptions and the
same risk weights.
"""

import pytest

import detector
import file_processor
import masker
from core.detection.regex_engine import PATTERNS, detect_regex, get_pii_summary
from core.detection.risk import RISK_WEIGHTS, calculate_risk_score
from core.masking.purposes import EXEMPT_BY_PURPOSE, PURPOSE_MODULES
from core.masking.strategies import apply_masking
from core.sanitizer import sanitize


# ── core has no web-framework dependency ──────────────────────────────────────


def test_core_imports_no_web_framework():
    """Nothing under ``core`` may import FastAPI, Starlette or Flask."""
    import os

    core_dir = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "core"
    )
    offenders = []
    for root, _dirs, files in os.walk(core_dir):
        for name in files:
            if not name.endswith(".py"):
                continue
            path = os.path.join(root, name)
            with open(path, "r", encoding="utf-8") as handle:
                source = handle.read()
            for banned in ("fastapi", "starlette", "flask"):
                if f"import {banned}" in source or f"from {banned}" in source:
                    offenders.append((path, banned))

    assert offenders == []


# ── The shims still expose the old API ────────────────────────────────────────


def test_legacy_modules_still_expose_their_old_names():
    assert detector.PATTERNS is PATTERNS
    assert detector.RISK_WEIGHTS is RISK_WEIGHTS
    assert masker.EXEMPT_BY_PURPOSE is EXEMPT_BY_PURPOSE
    assert callable(detector.detect_all)
    assert callable(masker.apply_masking)
    assert callable(file_processor.process_file)


# ── Detection is unchanged ────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "text,expected_type",
    [
        ("Aadhaar 2345 6789 0123", "AADHAAR"),
        ("PAN ABCDE1234F", "PAN"),
        ("mail me at rahul.sharma@example.com", "EMAIL"),
        ("card 4111111111111111", "CREDIT_CARD"),
        ("MRN-2024-1234", "MEDICAL_RECORD"),
        ("PAT12345", "PATIENT_ID"),
        ("IFSC HDFC0001234", "IFSC"),
        ("upi rahul@okicici", "UPI_ID"),
    ],
)
def test_known_entities_are_still_detected(text, expected_type):
    types = {finding["type"] for finding in detect_regex(text)}
    assert expected_type in types


def test_pattern_and_weight_tables_are_intact():
    assert len(PATTERNS) == 32
    assert len(RISK_WEIGHTS) == 33
    assert RISK_WEIGHTS["AADHAAR"] == 25
    assert RISK_WEIGHTS["INSURANCE_POLICY"] == 10


def test_risk_scoring_is_unchanged():
    assert calculate_risk_score([]) == {"score": 0, "level": "LOW"}
    assert calculate_risk_score([{"type": "PIN_CODE"}]) == {"score": 5, "level": "LOW"}
    assert calculate_risk_score(
        [{"type": "AADHAAR"}, {"type": "PAN"}]
    ) == {"score": 45, "level": "MEDIUM"}
    # The score saturates at 100.
    assert calculate_risk_score([{"type": "AADHAAR"}] * 10)["score"] == 100
    assert calculate_risk_score([{"type": "AADHAAR"}] * 10)["level"] == "CRITICAL"


# ── Masking is unchanged ──────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "pii_type,value,expected",
    [
        ("AADHAAR", "2345 6789 0123", "XXXX XXXX XXXX"),
        ("PAN", "ABCDE1234F", "XXXXX1234X"),
        ("EMAIL", "rahul@example.com", "****@example.com"),
        ("CREDIT_CARD", "4111111111111111", "**** **** **** 1111"),
        ("DOB", "01/01/1990", "**/**/****"),
        ("CVV", "123", "***"),
        ("PIN_CODE", "380001", "380***"),
        ("SALARY", "Rs 850000", "[SALARY REDACTED]"),
        ("BLOOD_GROUP", "O+", "[REDACTED]"),
        ("GPS_COORDINATES", "23.0225,72.5714", "[LOCATION REDACTED]"),
    ],
)
def test_mask_shapes_are_unchanged(pii_type, value, expected):
    assert masker._mask_value(pii_type, value) == expected


def test_redact_mask_and_tokenize_modes_behave_as_before():
    text = "Rahul 9876543210 and rahul@example.com"
    findings = detect_regex(text)

    redacted, redacted_count = apply_masking(text, findings, "redact", "general")
    masked, masked_count = apply_masking(text, findings, "mask", "general")
    tokenized, tokenized_count = apply_masking(text, findings, "tokenize", "general")

    assert "[REDACTED]" in redacted
    assert "9876543210" not in masked
    assert "TOKEN_001" in tokenized
    assert redacted_count == masked_count == tokenized_count == len(findings)


def test_unknown_mode_falls_back_to_redaction():
    text = "mail rahul@example.com"
    findings = detect_regex(text)
    result, _count = apply_masking(text, findings, "nonsense", "general")
    assert "[REDACTED]" in result


# ── Purpose modules ───────────────────────────────────────────────────────────


def test_the_six_purpose_modules_keep_their_exemptions():
    assert set(PURPOSE_MODULES) == {
        "general", "medical", "hr", "legal", "vendor", "research",
    }
    assert EXEMPT_BY_PURPOSE["medical"] == [
        "NAME", "BLOOD_GROUP", "MEDICAL_RECORD", "PATIENT_ID", "DIAGNOSIS", "SALARY",
    ]
    assert EXEMPT_BY_PURPOSE["hr"] == [
        "NAME", "SALARY", "DEPARTMENT", "EMPLOYEE_ID", "DESIGNATION",
    ]
    assert EXEMPT_BY_PURPOSE["legal"] == ["NAME", "ADDRESS", "DOB", "PASSPORT"]
    assert EXEMPT_BY_PURPOSE["vendor"] == ["PHONE"]
    assert EXEMPT_BY_PURPOSE["general"] == [
        "DEPARTMENT", "DESIGNATION", "EMPLOYEE_ID",
    ]


def test_exempt_types_survive_masking():
    text = "Patient PAT12345 record MRN-2024-1234 PAN ABCDE1234F"
    findings = detect_regex(text)

    medical, _ = apply_masking(text, findings, "redact", "medical")
    general, _ = apply_masking(text, findings, "redact", "general")

    # Medical staff keep the patient and record identifiers they work from.
    assert "PAT12345" in medical
    assert "MRN-2024-1234" in medical
    # The general profile masks them.
    assert "PAT12345" not in general
    assert "MRN-2024-1234" not in general
    # Neither profile exempts PAN.
    assert "ABCDE1234F" not in medical
    assert "ABCDE1234F" not in general


def test_each_module_declares_a_k_target():
    assert PURPOSE_MODULES["vendor"].min_k_target == 20
    assert PURPOSE_MODULES["research"].min_k_target == 5
    for module in PURPOSE_MODULES.values():
        assert module.min_k_target >= 1


# ── The sanitize() entry point ────────────────────────────────────────────────


def test_sanitize_returns_a_plain_result_object():
    result = sanitize("PAN ABCDE1234F", purpose="general", mode="redact")

    assert result.pii_count == 1
    assert result.entity_counts == {"PAN": 1}
    assert result.entity_types == ["PAN"]
    assert result.risk.score == 20
    assert "[REDACTED]" in result.sanitized_text
    assert result.to_dict(include_text=False).get("sanitized_text") is None


@pytest.mark.parametrize("bad_purpose", ["marketing", "", "GENERAL "])
def test_sanitize_rejects_unknown_purposes(bad_purpose):
    with pytest.raises(ValueError):
        sanitize("hello", purpose=bad_purpose)


def test_sanitize_rejects_unknown_modes():
    with pytest.raises(ValueError, match="mode"):
        sanitize("hello", purpose="general", mode="scramble")


def test_summary_counts_match_findings():
    text = "rahul@example.com and priya@example.com and PAN ABCDE1234F"
    findings = detect_regex(text)
    summary = get_pii_summary(findings)

    assert summary["EMAIL"] == 2
    assert summary["PAN"] == 1
