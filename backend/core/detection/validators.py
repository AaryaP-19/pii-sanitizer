"""Structural and checksum validation for Indian identifiers.

These let the regexes be broadened to accept real-world formatting (extra
spaces, tabs, dashes, no separator at all) without losing precision: the loose
pattern finds the candidate, and the validator decides whether it is real.

A 12-digit run is otherwise indistinguishable from a bank account or an order
number — the Verhoeff checksum is what makes "this is an Aadhaar" a defensible
claim rather than a guess.
"""

import re
from typing import Optional

# ── Verhoeff checksum (used by UIDAI for Aadhaar) ────────────────────────────
#
# Verhoeff is a dihedral-group checksum that catches all single-digit errors
# and all adjacent transpositions — the two mistakes humans actually make when
# copying a number by hand.

_D_TABLE = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_P_TABLE = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_INV_TABLE = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def digits_only(value: str) -> str:
    """Strip every non-digit — spaces, tabs, dashes, dots."""
    return re.sub(r"\D", "", value or "")


def verhoeff_checksum(number: str) -> int:
    """Verhoeff check value of a digit string. 0 means the string validates."""
    checksum = 0
    for position, digit in enumerate(reversed(digits_only(number))):
        checksum = _D_TABLE[checksum][_P_TABLE[position % 8][int(digit)]]
    return checksum


def verhoeff_check_digit(payload: str) -> int:
    """The digit that would make ``payload`` a valid Verhoeff string."""
    checksum = 0
    for position, digit in enumerate(reversed(digits_only(payload))):
        checksum = _D_TABLE[checksum][_P_TABLE[(position + 1) % 8][int(digit)]]
    return _INV_TABLE[checksum]


def is_valid_aadhaar(value: str) -> bool:
    """True when ``value`` is a structurally valid Aadhaar number.

    Rules: exactly 12 digits once separators are stripped, the first digit is
    2-9 (UIDAI never issues numbers starting 0 or 1), and the Verhoeff
    checksum validates.
    """
    digits = digits_only(value)
    if len(digits) != 12:
        return False
    if digits[0] in "01":
        return False
    if len(set(digits)) == 1:          # 222222222222 and friends
        return False
    return verhoeff_checksum(digits) == 0


# ── PAN ───────────────────────────────────────────────────────────────────────

#: 4th character encodes the holder category.
PAN_HOLDER_TYPES = set("PCHABGJLFTKE")

_PAN_RE = re.compile(r"^[A-Z]{5}[0-9]{4}[A-Z]$")


def normalize_pan(value: str) -> str:
    """Upper-case and strip separators from a PAN candidate."""
    return re.sub(r"[^A-Za-z0-9]", "", value or "").upper()


def is_valid_pan(value: str) -> bool:
    """True when ``value`` has a valid PAN structure (AAAAA9999A).

    PAN carries no checksum, so this is a structural test only: five letters,
    four digits, one letter, once separators are stripped and case normalised.

    The 4th character officially encodes the holder category, and checking it
    would add precision — but an unrecognised code is not proof the value is
    harmless, and for a PII scanner a missed identifier costs more than an
    extra review. Holder type is therefore reported as a confidence signal by
    :func:`pan_holder_type_is_known`, not used as a gate here.
    """
    return bool(_PAN_RE.match(normalize_pan(value)))


def pan_holder_type_is_known(value: str) -> bool:
    """True when the PAN's 4th character is a recognised holder-category code.

    A confidence signal, not a validity test — see :func:`is_valid_pan`.
    """
    pan = normalize_pan(value)
    if not _PAN_RE.match(pan):
        return False
    return pan[3] in PAN_HOLDER_TYPES


# ── GSTIN ─────────────────────────────────────────────────────────────────────

_GSTIN_RE = re.compile(r"^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][0-9A-Z]Z[0-9A-Z]$")
_GSTIN_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

#: State codes 01-38 plus 97 (other territory) and 99 (centre).
_VALID_STATE_CODES = {f"{i:02d}" for i in range(1, 39)} | {"97", "99"}


def normalize_gstin(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "", value or "").upper()


def gstin_check_digit(first_14: str) -> Optional[str]:
    """The GSTIN check character for the first 14 characters, or None."""
    if len(first_14) != 14:
        return None
    total = 0
    for index, char in enumerate(first_14):
        if char not in _GSTIN_ALPHABET:
            return None
        value = _GSTIN_ALPHABET.index(char)
        factor = 2 if index % 2 else 1
        product = value * factor
        total += product // 36 + product % 36
    return _GSTIN_ALPHABET[(36 - total % 36) % 36]


def is_valid_gstin(value: str) -> bool:
    """True when ``value`` is a structurally valid GSTIN with a good check digit.

    GSTIN = 2-digit state code + PAN + entity number + 'Z' + checksum, where
    the checksum is a mod-36 weighted sum over the first 14 characters.
    """
    gstin = normalize_gstin(value)
    if not _GSTIN_RE.match(gstin):
        return False
    if gstin[:2] not in _VALID_STATE_CODES:
        return False
    if not is_valid_pan(gstin[2:12]):
        return False
    return gstin_check_digit(gstin[:14]) == gstin[14]


# ── Registry used by the detection engine ─────────────────────────────────────

# ── Phone numbers ─────────────────────────────────────────────────────────────


def is_valid_indian_phone(value: str) -> bool:
    """True when ``value`` holds exactly one Indian mobile number.

    Lets the pattern accept whatever grouping a document uses — 98765 43210,
    9876 543 210, (+91) 98765 43210 — while the digit count stays the thing
    that decides. Without this the loose pattern would match any digit run.
    """
    digits = digits_only(value)
    if digits.startswith("91") and len(digits) == 12:
        digits = digits[2:]
    elif digits.startswith("0") and len(digits) == 11:
        digits = digits[1:]
    return len(digits) == 10 and digits[0] in "6789"


def is_valid_pin_code(value: str) -> bool:
    """True when ``value`` is a six-digit Indian PIN code."""
    digits = digits_only(value)
    return len(digits) == 6 and digits[0] != "0"


#: Validators applied to broadened patterns. A type listed here is only
#: reported when its validator passes.
VALIDATORS = {
    "AADHAAR": is_valid_aadhaar,
    "PAN": is_valid_pan,
    "GSTIN": is_valid_gstin,
    "PHONE": is_valid_indian_phone,
    "MOBILE_INTL": is_valid_indian_phone,
    "PIN_CODE": is_valid_pin_code,
}


def validate(pii_type: str, value: str) -> bool:
    """Run the validator for ``pii_type``; types without one always pass."""
    validator = VALIDATORS.get(pii_type)
    return True if validator is None else validator(value)
