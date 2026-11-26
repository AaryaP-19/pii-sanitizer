"""The post-masking verification pass.

Masking is only trustworthy if the output genuinely contains no PII. These
tests deliberately try to defeat the masker — adjacent instances of one type,
overlapping spans, values split across line breaks, deliberately broken
offsets — and confirm the verification pass refuses to call any of it clean.
"""

import pytest

from core.detection.regex_engine import detect_regex
from core.masking.strategies import apply_masking
from core.sanitizer import sanitize
from core.verification import (
    SanitizationLeakError,
    assert_masked,
    verify_masked_text,
)

MODES = ["redact", "mask", "tokenize"]

# Checksum-valid Aadhaar values from UIDAI's 9999 sandbox range.
AADHAAR_A = "999999990019"
AADHAAR_B = "999941057058"


def mask_fully(text, mode="redact", purpose="general"):
    return apply_masking(text, detect_regex(text), mode, purpose)


# ── The pass finds leaks ──────────────────────────────────────────────────────


def test_unmasked_text_is_reported_as_leaking():
    result = verify_masked_text("PAN ABCDE1234F", "general")

    assert result.clean is False
    assert "PAN" in result.leak_counts


def test_leak_report_carries_no_values():
    """Positions and types only — the leaked value must never be reported."""
    secret = "ABCDE1234F"
    result = verify_masked_text(f"PAN {secret}", "general")

    serialized = str(result.to_dict())
    assert secret not in serialized
    for leak in result.leaks:
        assert set(leak.to_dict()) == {"type", "start", "end", "length"}


def test_assert_masked_raises_on_a_leak():
    with pytest.raises(SanitizationLeakError) as excinfo:
        assert_masked("Aadhaar 999999990019", "general")

    assert excinfo.value.result.clean is False
    assert "999999990019" not in str(excinfo.value)


def test_a_broken_offset_that_masks_nothing_is_caught():
    """The failure the old masker hid: it reported success while masking nothing."""
    text = "PAN ABCDE1234F"
    stale = [{"type": "PAN", "value": "ABCDE1234F", "start": 400, "end": 410}]
    masked, count = apply_masking(text, stale, "redact", "general")

    assert count == 0
    assert verify_masked_text(masked, "general").clean is False


# ── Adversarial inputs that must still verify clean ──────────────────────────


ADVERSARIAL = [
    ("adjacent same type", f"{AADHAAR_A} {AADHAAR_B}"),
    ("three phones in a row", "9876543210 9123456789 9988776655"),
    ("no separator between values", f"PAN ABCDE1234F,{AADHAAR_A};a@b.com"),
    ("aadhaar split across a newline", "Aadhaar: 9999 9999\n0019 trailing"),
    ("phone split across a newline", "Call 98765\n43210 now"),
    ("value at the very start", f"{AADHAAR_A} is the number"),
    ("value at the very end", f"the number is {AADHAAR_A}"),
    ("repeated identical value", f"{AADHAAR_A} and again {AADHAAR_A}"),
    ("mixed types densely packed", f"{AADHAAR_A} ABCDE1234F 9876543210 a@b.com"),
    ("overlapping candidates", "4111111111111111 and 111111111111"),
    ("tabs between groups", "Aadhaar\t9999\t9999\t0019"),
    ("multiple lines each with pii", f"{AADHAAR_A}\n9876543210\na@b.com"),
]


@pytest.mark.parametrize("name,text", ADVERSARIAL, ids=[n for n, _ in ADVERSARIAL])
@pytest.mark.parametrize("mode", MODES)
def test_adversarial_inputs_verify_clean(name, text, mode):
    """Every mode must leave nothing the detector can still find."""
    masked, _count = mask_fully(text, mode)
    result = verify_masked_text(masked, "general")

    assert result.clean, (
        f"{name} [{mode}] leaked {result.leak_counts}"
    )


@pytest.mark.parametrize("name,text", ADVERSARIAL, ids=[n for n, _ in ADVERSARIAL])
def test_adversarial_inputs_leave_no_literal_value_behind(name, text):
    """Independent of the detector: the raw digits must be gone."""
    masked, _ = mask_fully(text, "redact")

    for literal in (AADHAAR_A, AADHAAR_B, "ABCDE1234F", "9876543210", "a@b.com"):
        if literal in text:
            assert literal not in masked, f"{name}: {literal} survived"


# ── Masking placeholders are not mistaken for PII ────────────────────────────


@pytest.mark.parametrize("mode", MODES)
def test_the_maskers_own_output_is_not_reported_as_a_leak(mode):
    """A masked PAN is XXXXX1234X, which matches the broadened PAN pattern."""
    masked, _ = mask_fully("PAN ABCDE1234F", mode)
    assert verify_masked_text(masked, "general").clean


def test_purpose_exempt_types_are_retained_not_reported_as_leaks():
    """Keeping a type readable is a documented purpose behaviour, not a failure."""
    text = "Patient PAT12345 record MRN-2024-1234"
    masked, _ = mask_fully(text, "redact", "medical")

    result = verify_masked_text(masked, "medical")
    assert result.clean
    assert result.exempt_retained, "exempt types should be reported separately"


def test_the_same_retained_type_is_a_leak_for_a_purpose_that_does_not_exempt_it():
    text = "Patient PAT12345 record MRN-2024-1234"
    masked_for_medical, _ = mask_fully(text, "redact", "medical")

    # The medical output is fine for medical, but would leak if released
    # under a purpose that does not exempt those types.
    assert verify_masked_text(masked_for_medical, "medical").clean
    assert not verify_masked_text(masked_for_medical, "general").clean


# ── sanitize() surfaces the verdict ──────────────────────────────────────────


def test_sanitize_reports_a_clean_verification():
    result = sanitize(f"PAN ABCDE1234F and {AADHAAR_A}", "general", "redact")

    assert result.status == "done"
    assert result.verification["clean"] is True
    assert result.error is None


def test_sanitize_result_exposes_verification_in_its_payload():
    payload = sanitize("mail a@b.com", "general", "redact").to_dict()

    assert payload["verified_clean"] is True
    assert "verification" in payload


@pytest.mark.parametrize("mode", MODES)
def test_sanitize_never_returns_a_leak_silently(mode):
    """Whatever happens, status and error must agree with the verification."""
    result = sanitize(f"{AADHAAR_A} ABCDE1234F 9876543210", "general", mode)

    if result.verification["clean"]:
        assert result.status == "done"
        assert result.error is None
    else:
        assert result.status == "leak_detected"
        assert result.error
