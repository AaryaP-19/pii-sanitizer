"""Offset handling in the masking pipeline.

Replacements must be computed against the ORIGINAL string's offsets and applied
without one replacement corrupting the next. Every case here reproduced real
corruption before ``core.masking.spans`` was introduced.
"""

import pytest

from core.detection.regex_engine import detect_regex
from core.masking.spans import apply_spans, resolve_spans
from core.masking.strategies import apply_masking, redact

TEXT = "ID 123456789012 here"


def finding(pii_type, value, start, end):
    return {"type": pii_type, "value": value, "start": start, "end": end}


# ── Conflicting spans ─────────────────────────────────────────────────────────


def test_overlapping_spans_do_not_corrupt_the_output():
    """Two findings over the same region must not eat each other's text."""
    findings = [
        finding("AADHAAR", "123456789012", 3, 15),
        finding("BANK_ACCOUNT", "23456789012", 4, 15),
    ]
    result, count = redact(TEXT, findings)

    assert result == "ID [REDACTED] here"
    assert count == 1, "only one of two overlapping spans may be applied"


def test_duplicate_spans_are_applied_once():
    """The same finding twice (a merge artefact) must not double-replace."""
    duplicate = finding("AADHAAR", "123456789012", 3, 15)
    result, count = redact(TEXT, [duplicate, dict(duplicate)])

    assert result == "ID [REDACTED] here"
    assert count == 1


def test_same_start_different_end_keeps_the_longer_span():
    findings = [
        finding("PIN_CODE", "123456", 3, 9),
        finding("PHONE", "123456789012", 3, 15),
    ]
    result, count = redact(TEXT, findings)

    assert result == "ID [REDACTED] here"
    assert count == 1


def test_offsets_past_the_end_are_refused_not_appended():
    """A stale offset must never silently append and leave the PII behind."""
    result, count = redact(TEXT, [finding("EMAIL", "x", 100, 120)])

    assert result == TEXT
    assert count == 0


def test_offsets_that_no_longer_match_their_value_are_refused():
    """Offsets from a different revision of the string are not trusted."""
    stale = finding("PAN", "ABCDE1234F", 0, 10)
    chosen, dropped = resolve_spans(TEXT, [stale])

    assert chosen == []
    assert dropped and "value" in dropped[0]["drop_reason"]


@pytest.mark.parametrize(
    "start,end",
    [(-1, 5), (5, 3), (5, 5), (0, 999)],
)
def test_malformed_ranges_are_refused(start, end):
    chosen, dropped = resolve_spans(TEXT, [finding("PAN", None, start, end)])
    assert chosen == []
    assert len(dropped) == 1


def test_non_integer_offsets_are_refused():
    chosen, dropped = resolve_spans(TEXT, [finding("PAN", None, "3", 15)])
    assert chosen == []


# ── Original-offset semantics ────────────────────────────────────────────────


def test_replacements_use_original_offsets_regardless_of_length_change():
    """A long replacement early on must not shift later spans."""
    text = "a 1111111111 b 2222222222 c"
    findings = [
        finding("PHONE", "1111111111", 2, 12),
        finding("PHONE", "2222222222", 15, 25),
    ]
    long_replacement = "X" * 50
    result, count, _ = apply_spans(text, findings, lambda f: long_replacement)

    assert count == 2
    assert result == f"a {long_replacement} b {long_replacement} c"


def test_short_replacement_also_preserves_later_spans():
    text = "a 1111111111 b 2222222222 c"
    findings = [
        finding("PHONE", "1111111111", 2, 12),
        finding("PHONE", "2222222222", 15, 25),
    ]
    result, count, _ = apply_spans(text, findings, lambda f: "*")

    assert count == 2
    assert result == "a * b * c"


def test_adjacent_spans_leave_no_gap():
    text = "abcdef"
    findings = [
        finding("A", "abc", 0, 3),
        finding("B", "def", 3, 6),
    ]
    result, count, _ = apply_spans(text, findings, lambda f: f"<{f['type']}>")

    assert count == 2
    assert result == "<A><B>"


def test_text_outside_every_span_is_preserved_byte_for_byte():
    text = "keep 9876543210 keep 1234567890 keep"
    findings = detect_regex(text)
    result, _ = redact(text, findings)

    assert result.startswith("keep ")
    assert result.endswith(" keep")
    assert result.count("keep") == 3


# ── The case that broke in practice ──────────────────────────────────────────


def test_pii_split_across_a_line_break_masks_cleanly():
    """A value wrapped mid-way produced two identical spans and ate 4 chars.

    Uses a checksum-valid Aadhaar (UIDAI's 9999 sandbox range) so the strict
    path runs; an invalid one would fall through to context boosting instead.
    """
    text = "Aadhaar: 9999 9999\n0019 on file"
    findings = detect_regex(text)
    result, count = redact(text, findings)

    assert count == 1
    assert result == "Aadhaar: [REDACTED] on file"
    assert "0019" not in result


def test_multiple_instances_of_the_same_type_close_together():
    text = "Call 9876543210 or 9123456789 or 9988776655 now"
    findings = detect_regex(text)
    result, count = redact(text, findings)

    assert count == 3
    assert result == "Call [REDACTED] or [REDACTED] or [REDACTED] now"


@pytest.mark.parametrize("mode", ["redact", "mask", "tokenize"])
def test_every_mode_survives_conflicting_spans(mode):
    findings = [
        finding("AADHAAR", "123456789012", 3, 15),
        finding("BANK_ACCOUNT", "23456789012", 4, 15),
    ]
    result, count = apply_masking(TEXT, findings, mode, "general")

    assert count == 1
    assert result.startswith("ID ")
    assert result.endswith(" here")
    assert "123456789012" not in result


def test_exempt_types_are_skipped_without_consuming_their_span():
    """An exempt finding must not block a different finding over the same text."""
    text = "Blood O+x and PAN ABCDE1234F"
    findings = detect_regex(text)

    medical, _ = apply_masking(text, findings, "redact", "medical")
    general, _ = apply_masking(text, findings, "redact", "general")

    assert "ABCDE1234F" not in medical
    assert "ABCDE1234F" not in general
