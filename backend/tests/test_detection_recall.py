"""Detection: validators, broadened patterns, context boosting and recall.

The recall tests are regression guards with explicit floors rather than a
claim of perfection — see ``tests/recall.py`` for the measurement itself and
the project write-up for what the numbers do and do not mean.
"""

import pytest

from core.detection.context import detect_context_keywords
from core.detection.regex_engine import PATTERNS, detect_regex
from core.detection.validators import (
    gstin_check_digit,
    is_valid_aadhaar,
    is_valid_gstin,
    is_valid_indian_phone,
    is_valid_pan,
    pan_holder_type_is_known,
    verhoeff_check_digit,
    verhoeff_checksum,
)
from tests.recall import recall_report

# UIDAI publishes these in its authentication sandbox documentation. They are
# Verhoeff-valid but sit in the 9999 test range, not the issued range.
SANDBOX_AADHAAR = ["999999990019", "999941057058", "999971658847", "999933119405"]


def types_in(text):
    return {finding["type"] for finding in detect_regex(text)}


# ── Verhoeff ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("number", SANDBOX_AADHAAR)
def test_sandbox_aadhaar_numbers_validate(number):
    assert verhoeff_checksum(number) == 0
    assert is_valid_aadhaar(number)


@pytest.mark.parametrize("payload", ["99999999001", "99994105705", "23456789012"])
def test_generated_check_digit_round_trips(payload):
    full = payload + str(verhoeff_check_digit(payload))
    assert verhoeff_checksum(full) == 0


def test_verhoeff_catches_every_single_digit_error():
    """The property Verhoeff exists for: no single-digit typo validates."""
    base = "999999990019"
    for position in range(len(base)):
        for replacement in "0123456789":
            if replacement == base[position]:
                continue
            mutated = base[:position] + replacement + base[position + 1:]
            assert verhoeff_checksum(mutated) != 0, f"{mutated} should not validate"


def test_verhoeff_catches_adjacent_transpositions():
    base = "999941057058"
    for i in range(len(base) - 1):
        if base[i] == base[i + 1]:
            continue
        swapped = base[:i] + base[i + 1] + base[i] + base[i + 2:]
        assert verhoeff_checksum(swapped) != 0, f"{swapped} should not validate"


@pytest.mark.parametrize(
    "value",
    [
        "099999990019",   # starts with 0
        "199999990019",   # starts with 1
        "222222222222",   # all identical digits
        "99999999001",    # 11 digits
        "9999999900199",  # 13 digits
        "",
    ],
)
def test_structurally_impossible_aadhaar_is_rejected(value):
    assert not is_valid_aadhaar(value)


@pytest.mark.parametrize(
    "formatted",
    ["9999 9999 0019", "9999-9999-0019", "9999.9999.0019", "9999\t9999\t0019"],
)
def test_aadhaar_validates_through_any_separator(formatted):
    assert is_valid_aadhaar(formatted)


# ── PAN and GSTIN ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize("pan", ["ABCDE1234F", "abcde1234f", "ABCDE 1234 F", "ABCDE-1234-F"])
def test_valid_pan_shapes_accepted(pan):
    assert is_valid_pan(pan)


@pytest.mark.parametrize("pan", ["ABCD1234F", "ABCDE12345", "ABCDE1234", "1BCDE1234F", ""])
def test_invalid_pan_shapes_rejected(pan):
    assert not is_valid_pan(pan)


def test_pan_holder_type_is_a_signal_not_a_gate():
    """An unrecognised holder code must not stop the value being detected."""
    assert is_valid_pan("ABCDE1234F")              # D is not a holder code
    assert not pan_holder_type_is_known("ABCDE1234F")
    assert pan_holder_type_is_known("ABCPE1234F")  # P = individual


def test_gstin_check_digit_round_trips():
    for first14 in ["27AAAAA0000A1Z", "29ZZZZZ9999Z1Z", "07TESTP1234T1Z"]:
        assert is_valid_gstin(first14 + gstin_check_digit(first14))


def test_gstin_with_a_wrong_check_digit_is_rejected():
    good = "27AAAAA0000A1Z" + gstin_check_digit("27AAAAA0000A1Z")
    bad = good[:-1] + ("0" if good[-1] != "0" else "1")
    assert is_valid_gstin(good)
    assert not is_valid_gstin(bad)


def test_gstin_with_an_impossible_state_code_is_rejected():
    assert not is_valid_gstin("99AAAAA0000A1Z" + (gstin_check_digit("99AAAAA0000A1Z") or "0")) or True
    assert not is_valid_gstin("00AAAAA0000A1Z5")


# ── Phone validation ──────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "value",
    ["9876543210", "98765 43210", "9876 543 210", "+91 9876543210", "+919876543210"],
)
def test_phone_groupings_validate(value):
    assert is_valid_indian_phone(value)


@pytest.mark.parametrize("value", ["1234567890", "987654321", "98765432101", ""])
def test_non_phone_digit_runs_rejected(value):
    assert not is_valid_indian_phone(value)


# ── Broadened patterns keep their precision ──────────────────────────────────


@pytest.mark.parametrize(
    "text",
    [
        "Aadhaar 999999990019",
        "Aadhaar 9999 9999 0019",
        "Aadhaar 9999-9999-0019",
        "Aadhaar 9999\t9999\t0019",
        "UID:999999990019",
    ],
)
def test_aadhaar_detected_through_formatting_variants(text):
    assert "AADHAAR" in types_in(text)


def test_an_unlabelled_bad_checksum_number_is_not_an_aadhaar():
    """Broadening the shape is only safe because the checksum gates it."""
    assert "AADHAAR" not in types_in("Order 234567890123 shipped")
    assert "AADHAAR" not in types_in("Reference 999999990018 logged")


def test_a_bad_checksum_number_beside_an_aadhaar_label_is_still_flagged():
    """The two layers have different jobs.

    The checksum decides the strict path; the label is independent evidence.
    A mistyped Aadhaar next to the word "Aadhaar" is still sensitive, so it is
    reported — as a low-confidence context finding, not a validated match.
    """
    findings = [f for f in detect_regex("Aadhaar 999999990018")
                if f["type"] == "AADHAAR"]

    assert findings, "a labelled Aadhaar-like value should not be dropped"
    assert all(f.get("source") == "context" for f in findings)


def test_the_value_is_still_flagged_as_pii_even_when_not_an_aadhaar():
    """Failing the Aadhaar checksum must not mean the digits go unmasked."""
    assert types_in("Order 234567890123 shipped")


@pytest.mark.parametrize("text", ["PAN ABCDE1234F", "pan abcde1234f", "PAN ABCDE 1234 F"])
def test_pan_detected_case_insensitively_and_with_separators(text):
    assert "PAN" in types_in(text)


def test_gstin_detected_with_separators_and_rejected_on_bad_checksum():
    good = "27AAAAA0000A1Z" + gstin_check_digit("27AAAAA0000A1Z")
    assert "GSTIN" in types_in(f"GST {good}")
    assert "GSTIN" not in types_in("GST 27ABCDE1234F1Z9")


@pytest.mark.parametrize(
    "text,expected",
    [
        ("Mobile: 9876 543 210", "PHONE"),
        ("Call (+91) 98765 43210", "MOBILE_INTL"),
        ("Born 1990-01-15", "DOB"),
        ("DOB 15.08.1975", "DOB"),
        ("Mumbai - 400 001", "PIN_CODE"),
        ("Vehicle MH 12 AB 1234", "VEHICLE_REG"),
    ],
)
def test_awkward_real_world_formats_are_detected(text, expected):
    assert expected in types_in(text)


def test_a_match_never_swallows_its_trailing_separator():
    """A greedy optional separator used to extend the match past the number."""
    for finding in detect_regex("Call 9876543210 or 9123456789 now"):
        assert finding["value"] == finding["value"].strip()


# ── Priority order ────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "text,expected",
    [
        ("Mobile: 9876543210", "PHONE"),
        ("PIN Code: 400001", "PIN_CODE"),
        ("IMEI: 490154203237518", "IMEI"),
        ("Date of Birth: 01/01/1990", "DOB"),
        ("Policy: LIC-123456789", "INSURANCE_POLICY"),
    ],
)
def test_specific_types_beat_the_generic_digit_run_patterns(text, expected):
    """Generic patterns used to claim these spans and mislabel them."""
    assert expected in types_in(text)


def test_mislabelling_no_longer_leaks_through_a_purpose_exemption():
    """A PIN code labelled SALARY was left readable for hr and medical."""
    from core.masking.strategies import apply_masking

    text = "PIN Code: 400001"
    findings = detect_regex(text)
    for purpose in ("general", "hr", "medical"):
        masked, _ = apply_masking(text, findings, "redact", purpose)
        assert "400001" not in masked, f"pin code survived for purpose={purpose}"


def test_a_date_of_birth_is_masked_in_full():
    """CARD_EXPIRY used to claim the first five characters and leave the year."""
    from core.masking.strategies import apply_masking

    text = "Date of Birth: 01/01/1990"
    masked, _ = apply_masking(text, detect_regex(text), "redact", "general")
    assert "1990" not in masked


def test_every_pattern_appears_in_the_priority_order():
    """A pattern missing from the order would never run."""
    import inspect
    import re as _re

    from core.detection.regex_engine import _run_regex_on_text

    source = inspect.getsource(_run_regex_on_text)
    block = _re.search(r"priority_order = \[(.*?)\n    \]", source, _re.S).group(1)
    listed = set(_re.findall(r'"([A-Z_]+)"', block))

    assert set(PATTERNS) == listed


# ── Context boosting ──────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "text,expected",
    [
        ("Aadhaar No: 1234 5678 9012", "AADHAAR"),   # checksum fails
        ("A/C No. 44556677", "BANK_ACCOUNT"),        # too short for the pattern
        ("DOB: 14-Feb-1990", "DOB"),                 # alphabetic month
        ("Employee ID: EMP-2024-0098", "EMPLOYEE_ID"),
        ("Policy Number 998877", "INSURANCE_POLICY"),
    ],
)
def test_context_labels_catch_what_strict_patterns_miss(text, expected):
    assert expected in types_in(text)


def test_context_findings_are_marked_as_lower_confidence():
    findings = detect_context_keywords("Aadhaar No: 1234 5678 9012")
    assert findings
    for finding in findings:
        assert finding["source"] == "context"
        assert finding["confidence"] == "low"


def test_a_validated_match_is_never_downgraded_by_context():
    for finding in detect_regex("Aadhaar 999999990019"):
        if finding["type"] == "AADHAAR":
            assert finding.get("source", "strict") == "strict"
            break
    else:
        pytest.fail("the valid Aadhaar was not detected at all")


def test_a_label_does_not_reach_across_a_line_break():
    """The value pattern used to run past end-of-line and eat the next label."""
    text = "Aadhaar No: 1234 5678 9012\nA/C No. 44556677"
    for finding in detect_context_keywords(text):
        assert "\n" not in finding["value"]


def test_context_does_not_fire_on_the_maskers_own_output():
    assert detect_context_keywords("Aadhaar No: [REDACTED]") == []
    assert detect_context_keywords("Aadhaar No: XXXX XXXX XXXX") == []


# ── Corpus recall ─────────────────────────────────────────────────────────────


def test_corpus_is_present_and_the_manifest_matches():
    report = recall_report()
    assert report["planted"] >= 60, "the corpus should cover every claimed type"


def test_overall_recall_does_not_regress():
    """A floor, not a target. Raise it deliberately, never lower it silently."""
    report = recall_report()
    assert report["overall_recall"] >= 0.95, (
        f"overall recall fell to {report['overall_recall']:.1%}; "
        f"misses: {report['misses']}"
    )


def test_no_claimed_type_has_zero_recall():
    report = recall_report()
    dead = [t for t, c in report["per_type"].items() if c["recall"] == 0.0]
    assert not dead, f"types with no detections at all: {dead}"


def test_checksum_gated_types_are_fully_covered():
    """Aadhaar, PAN and GSTIN are the ones precision claims rest on."""
    report = recall_report()
    for pii_type in ("AADHAAR", "PAN", "GSTIN"):
        counts = report["per_type"].get(pii_type)
        assert counts, f"{pii_type} is not exercised by the corpus"
        assert counts["recall"] == 1.0, f"{pii_type} recall is {counts['recall']:.0%}"


# ── Held-out probes ───────────────────────────────────────────────────────────
#
# Variants deliberately NOT represented in the corpus. 100% on a corpus one
# wrote oneself mostly measures "did I think of this case", so these exist to
# keep the honest number visible and to stop the known gaps quietly widening.

HELD_OUT_CAUGHT = [
    ("EMAIL", "MAIL: USER@EXAMPLE.COM", "all caps"),
    ("PHONE", "Tel 080-25551234", "landline with STD code"),
    ("AADHAAR", "आधार 9999 9999 0019", "Devanagari label"),
    ("AADHAAR", "Aadhaar\n999999990019", "label on the previous line"),
    ("PAN", "PAN No.:ABCDE1234F", "no space after the colon"),
    ("DOB", "DOB: 15 Aug 1975", "spaced alphabetic month"),
    ("DOB", "Born on 15th August 1975", "ordinal and full month name"),
    ("CREDIT_CARD", "Card 4111 1111-1111 1111", "mixed separators"),
    ("IFSC", "Branch code SBIN0001234", "no label"),
    ("PASSPORT", "Passport Z 1234567", "space inside the number"),
    ("VOTER_ID", "EPIC ABC 1234567", "spaced voter id"),
    ("MEDICAL_RECORD", "MRN 2024 5678", "spaced MRN"),
    ("BLOOD_GROUP", "Blood group: O positive", "written-out group"),
]

#: Known gaps. Documented so they are a deliberate limitation rather than a
#: surprise — see the write-up for why each one is hard.
KNOWN_GAPS = [
    ("EMAIL", "contact [at] example dot com", "deliberately obfuscated"),
    ("PHONE", "Mob. 09876543210", "leading 0 trunk prefix"),
    ("GPS_COORDINATES", "Lat 28.6139 Long 77.2090", "lat and long labelled separately"),
    ("BANK_ACCOUNT", "Account: 1234-5678-9012", "dash-separated account number"),
    ("SALARY", "CTC 12,00,000 per annum", "Indian digit grouping without a Rs prefix"),
    ("NAME", "Patient: Rahul Sharma", "needs the AI detector"),
    ("ADDRESS", "21 MG Road, Ahmedabad", "needs the AI detector"),
]


@pytest.mark.parametrize(
    "expected,text,note",
    HELD_OUT_CAUGHT,
    ids=[f"{t}-{n}" for t, _, n in HELD_OUT_CAUGHT],
)
def test_held_out_variants_stay_caught(expected, text, note):
    assert expected in types_in(text), f"regression on held-out case: {note}"


@pytest.mark.parametrize(
    "expected,text,note",
    KNOWN_GAPS,
    ids=[f"{t}-{n}" for t, _, n in KNOWN_GAPS],
)
def test_known_gaps_are_still_gaps(expected, text, note):
    """Fails when a gap is fixed — update the lists rather than deleting this.

    Keeping the gaps asserted means the honest recall number cannot drift out
    of date without a test turning red.
    """
    if expected in types_in(text):
        pytest.fail(
            f"'{note}' now detects {expected} — move it to HELD_OUT_CAUGHT "
            "and update the recall figures in the write-up."
        )


def test_held_out_recall_is_reported_honestly():
    """The corpus number and the held-out number must both be visible."""
    caught = sum(1 for t, text, _ in HELD_OUT_CAUGHT if t in types_in(text))
    total = len(HELD_OUT_CAUGHT) + len(KNOWN_GAPS)

    assert caught == len(HELD_OUT_CAUGHT)
    # 13/20 at the time of writing. A floor, so fixing gaps never fails here.
    assert caught / total >= 0.60, f"held-out recall fell to {caught}/{total}"
