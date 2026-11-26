"""Auto-detection of quasi-identifier columns.

A quasi-identifier is a column that is not a direct identifier on its own, but
which narrows down individuals when combined with others — age, pincode,
gender, blood group and so on. Direct identifiers (names, Aadhaar, phone) are
excluded: the masking stage has already dealt with them, and they are not what
k-anonymity is measuring.
"""

import re
from typing import List, Sequence

import pandas as pd

from core.detection.regex_engine import PATTERNS

# Column names that are direct identifiers — never treated as quasi-identifiers.
DIRECT_IDENTIFIER_HINTS = (
    "name", "aadhaar", "aadhar", "pan", "phone", "mobile", "email", "account",
    "card", "cvv", "passport", "voter", "license", "licence", "gstin", "tan",
    "ifsc", "upi", "imei", "mac", "ip", "patient_id", "patientid", "mrn",
    "medical_record", "employee_id", "employeeid", "emp_id", "customer_id",
    "user_id", "userid", "id", "uuid", "ssn", "transaction", "txn", "policy",
    "fingerprint", "face", "device", "address", "street",
)

# Column names that are classic quasi-identifiers — always considered.
QUASI_IDENTIFIER_HINTS = (
    "age", "gender", "sex", "pincode", "pin_code", "zip", "zipcode", "postal",
    "blood", "blood_group", "bloodgroup", "city", "district", "state",
    "region", "country", "dob", "birth", "year", "marital", "education",
    "occupation", "department", "designation", "race", "ethnicity",
    "nationality", "religion", "income_band", "salary_band",
)

# A column whose distinct-value ratio is above this is treated as too unique to
# be a useful quasi-identifier (it behaves like a key); below the floor count it
# is effectively a constant and adds nothing.
MAX_CARDINALITY_RATIO = 0.5
MIN_DISTINCT_VALUES = 2
MAX_DISTINCT_VALUES = 200


def _normalize(column: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(column).strip().lower()).strip("_")


def is_direct_identifier_column(column: str) -> bool:
    """True when the column name looks like a direct identifier."""
    norm = _normalize(column)
    if norm in DIRECT_IDENTIFIER_HINTS:
        return True
    parts = set(norm.split("_"))
    return any(hint in parts for hint in DIRECT_IDENTIFIER_HINTS if "_" not in hint) or any(
        hint in norm for hint in DIRECT_IDENTIFIER_HINTS if "_" in hint
    )


def is_quasi_identifier_name(column: str) -> bool:
    """True when the column name is a classic quasi-identifier."""
    norm = _normalize(column)
    parts = set(norm.split("_"))
    return norm in QUASI_IDENTIFIER_HINTS or any(
        hint in parts or hint in norm for hint in QUASI_IDENTIFIER_HINTS
    )


def _looks_like_direct_identifier_values(series: pd.Series) -> bool:
    """True when most non-empty values match a high-signal PII pattern."""
    sample = series.dropna().astype(str).head(50)
    sample = sample[sample.str.strip() != ""]
    if sample.empty:
        return False

    for pii_type in ("AADHAAR", "PAN", "EMAIL", "PHONE", "CREDIT_CARD", "PASSPORT"):
        pattern = PATTERNS[pii_type]
        hits = sum(1 for v in sample if pattern.search(v))
        if hits / len(sample) > 0.6:
            return True
    return False


def detect_quasi_identifiers(
    df: pd.DataFrame, exclude: Sequence[str] = ()
) -> List[str]:
    """Pick the columns to treat as quasi-identifiers.

    A column qualifies when it is not a direct identifier and has low-to-moderate
    cardinality. Columns whose names are classic quasi-identifiers are kept even
    if their cardinality is on the high side (age and pincode both are), as long
    as they are not effectively unique per row.
    """
    if df.empty:
        return []

    excluded = {_normalize(c) for c in exclude}
    row_count = len(df)
    selected: List[str] = []

    for col in df.columns:
        if _normalize(col) in excluded:
            continue

        named_qi = is_quasi_identifier_name(col)
        if not named_qi and is_direct_identifier_column(col):
            continue

        series = df[col]
        distinct = int(series.astype("string").fillna("*").nunique())
        if distinct < MIN_DISTINCT_VALUES:
            continue
        if not named_qi and distinct > MAX_DISTINCT_VALUES:
            continue

        ratio = distinct / row_count
        if not named_qi:
            if ratio > MAX_CARDINALITY_RATIO:
                continue
            if _looks_like_direct_identifier_values(series):
                continue
        # A named quasi-identifier is kept no matter how unique it is. Dropping
        # it for being unique-per-row inverted the whole point: an age or
        # pincode that identifies every row is the *most* dangerous column in
        # the table, and silently excluding it made a fully re-identifiable
        # dataset report k=25 / target_met=True. High cardinality is what
        # generalization is for, not a reason to look away.

        selected.append(str(col))

    return selected


def excluded_for_cardinality(df: pd.DataFrame, exclude: Sequence[str] = ()) -> List[str]:
    """Columns skipped by auto-detection only because they were too unique.

    Auto-detection cannot tell a high-cardinality quasi-identifier from a
    record key, so it drops unnamed columns above the cardinality ceiling. That
    judgement can be wrong, and a wrongly-dropped column means the audit
    measures less than the whole risk — so the caller is told which columns
    were left out and can pass them explicitly.
    """
    if df.empty:
        return []

    excluded = {_normalize(c) for c in exclude}
    row_count = len(df)
    dropped: List[str] = []

    for col in df.columns:
        if _normalize(col) in excluded:
            continue
        if is_quasi_identifier_name(col) or is_direct_identifier_column(col):
            continue

        series = df[col]
        distinct = int(series.astype("string").fillna("*").nunique())
        if distinct < MIN_DISTINCT_VALUES:
            continue
        if _looks_like_direct_identifier_values(series):
            continue

        if distinct > MAX_DISTINCT_VALUES or distinct / row_count > MAX_CARDINALITY_RATIO:
            dropped.append(str(col))

    return dropped


# ── Likely record identifiers (advisory only) ────────────────────────────────
#
# A column that is unique on every row might be a primary key, or it might be a
# demographic that happens to be unique in this particular table. Those two
# need opposite treatment: a key should be dropped from the release entirely,
# while a demographic should be generalized until it stops identifying people.
#
# Telling them apart structurally is only partly possible, and guessing wrong in
# the "it's a key" direction is how a fully re-identifiable table came to be
# reported as safe. So everything here is ADVISORY: it never removes a column
# from the audit. The audit still measures and generalizes the column; the flag
# only tells a human that suppressing it outright may be the better fix.

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)
_HEX_HASH_RE = re.compile(r"^[0-9a-f]{16,}$", re.IGNORECASE)

#: Name fragments that denote a record handle rather than an attribute.
_ID_NAME_HINTS = (
    "id", "uuid", "guid", "key", "ref", "reference", "serial", "seq",
    "code", "no", "number", "index", "row", "record", "token", "slug",
)


def _all_match(series: pd.Series, pattern: re.Pattern) -> bool:
    values = series.dropna().astype(str)
    values = values[values.str.strip() != ""]
    if values.empty:
        return False
    return bool(values.str.fullmatch(pattern).all())


def _name_suggests_identifier(column: str) -> bool:
    parts = set(_normalize(column).split("_"))
    return bool(parts & set(_ID_NAME_HINTS))


def likely_identifier_columns(df: pd.DataFrame) -> List[Dict[str, str]]:
    """Columns that look like record handles, with the evidence for each.

    Only two signals are trusted:

    * **shape** — UUIDs and long hex digests are never demographics;
    * **name** — a unique-per-row column called ``patient_ref`` or ``row_id``.

    Sequential integers are deliberately NOT a signal. Age, year of birth and
    height are all perfectly sequential once sorted, so a sequential-run rule
    classifies them as keys and drops the most identifying columns in the
    table. That ambiguity is real and is left to the caller rather than
    guessed at.

    Returns ``[{"column": name, "signal": ..., "recommendation": ...}]``.
    """
    if df.empty:
        return []

    row_count = len(df)
    flagged: List[Dict[str, str]] = []

    for col in df.columns:
        series = df[col]
        distinct = int(series.astype("string").fillna("*").nunique())
        if row_count < 2 or distinct < row_count:
            continue  # not unique per row — not a candidate key

        if _all_match(series, _UUID_RE):
            signal = "every value is a UUID"
        elif _all_match(series, _HEX_HASH_RE):
            signal = "every value is a long hex digest"
        elif _name_suggests_identifier(col):
            signal = f"unique on every row and named like an identifier"
        else:
            continue

        flagged.append({
            "column": str(col),
            "signal": signal,
            "recommendation": "suppress this column entirely rather than generalizing it",
        })

    return flagged
