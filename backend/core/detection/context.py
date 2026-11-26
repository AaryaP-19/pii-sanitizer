"""Context-keyword boosting.

Strict patterns miss identifiers that are mistyped, truncated, or formatted in
a way no regex anticipated. But a value sitting immediately after a label like
"Aadhaar No:" or "A/C No." is identifying regardless of whether it matches the
canonical shape — the label is the evidence.

These findings are lower confidence than a checksum-validated match, so each
carries ``source="context"``. They are merged only where they do not overlap a
strict match, so a properly-validated Aadhaar is never downgraded.
"""

import re
from typing import Any, Dict, List

from core.placeholders import looks_like_placeholder

#: label keyword(s) -> the PII type a nearby value should be treated as
LABEL_TYPES: Dict[str, str] = {
    r"aadhaa?r(?:\s*(?:no|number|card|uid))?": "AADHAAR",
    r"uidai|\buid\b": "AADHAAR",
    r"pan(?:\s*(?:no|number|card))?|permanent\s+account\s+number": "PAN",
    r"a\s*/\s*c\s*(?:no|number)?|acct(?:\s*no)?|account\s*(?:no|number)": "BANK_ACCOUNT",
    r"d\.?o\.?b\.?|date\s+of\s+birth|birth\s*date|born\s+on": "DOB",
    r"mobile|phone|contact\s*(?:no|number)|tel(?:ephone)?\b|\bph\b": "PHONE",
    r"passport(?:\s*(?:no|number))?": "PASSPORT",
    r"pin\s*code|pincode|postal\s*code|zip\s*code": "PIN_CODE",
    r"ifsc(?:\s*code)?": "IFSC",
    r"gstin|gst\s*(?:no|number)": "GSTIN",
    r"salary|ctc|gross\s*pay|net\s*pay": "SALARY",
    r"voter\s*(?:id|no)?|epic\s*(?:no)?": "VOTER_ID",
    r"driving\s*licen[cs]e|\bdl\s*(?:no|number)": "DRIVING_LICENSE",
    r"mrn\b|medical\s*record(?:\s*(?:no|number))?": "MEDICAL_RECORD",
    r"patient\s*(?:id|no|number)": "PATIENT_ID",
    r"credit\s*card|debit\s*card|card\s*(?:no|number)": "CREDIT_CARD",
    r"cvv|cvc|security\s*code": "CVV",
    r"imei(?:\s*(?:no|number))?": "IMEI",
    r"policy\s*(?:no|number)": "INSURANCE_POLICY",
    r"employee\s*(?:id|code|no)|emp\s*(?:id|code)": "EMPLOYEE_ID",
    r"blood\s*(?:group|type)": "BLOOD_GROUP",
}

#: Types whose values are short words rather than identifiers, so the usual
#: "at least four alphanumerics, mostly digits" test does not apply.
SHORT_VALUE_TYPES = frozenset({"BLOOD_GROUP"})

#: separator between a label and its value
#: Separator between a label and its value. Horizontal whitespace only — a
#: label must not reach across a line break to claim the next line's value.
_SEPARATOR = r"[ \t:=\-–—#.]{0,6}"

#: the value itself: at least 4 characters of digits/letters, optionally
#: broken up by spaces, tabs, dashes, slashes or dots
#: The value itself. Horizontal whitespace only: using \s let a value run past
#: the end of its line and swallow the following label and its value too.
_VALUE = r"[A-Za-z0-9][A-Za-z0-9 \t\-/.]{2,24}[A-Za-z0-9]"

_COMPILED = [
    (re.compile(rf"(?:{label}){_SEPARATOR}({_VALUE})", re.IGNORECASE), pii_type)
    for label, pii_type in LABEL_TYPES.items()
]

def _looks_masked(value: str) -> bool:
    """True when the candidate is clearly already-masked output."""
    return looks_like_placeholder(value) or "[" in value or "]" in value


def _is_substantial(value: str) -> bool:
    """Require enough signal to be worth flagging."""
    compact = re.sub(r"[\s\-/.]", "", value)
    if len(compact) < 4:
        return False
    digits = sum(character.isdigit() for character in compact)
    # Either mostly numeric (an identifier) or a long alphanumeric code.
    return digits >= 4 or (len(compact) >= 6 and digits >= 2)


def detect_context_keywords(text: str, offset: int = 0) -> List[Dict[str, Any]]:
    """Find values that are identifying because of the label next to them.

    Returns findings shaped like the regex engine's, each tagged
    ``source="context"`` and ``confidence="low"``.
    """
    findings: List[Dict[str, Any]] = []
    claimed: List[tuple] = []

    for pattern, pii_type in _COMPILED:
        for match in pattern.finditer(text):
            value = match.group(1)
            if not value:
                continue

            start, end = match.start(1), match.end(1)

            # Trim trailing punctuation the value pattern may have swallowed.
            stripped = value.rstrip(" \t-/.")
            end -= len(value) - len(stripped)
            value = stripped
            if not value:
                continue

            if _looks_masked(value):
                continue
            if pii_type not in SHORT_VALUE_TYPES and not _is_substantial(value):
                continue

            if any(not (end <= low or start >= high) for low, high in claimed):
                continue

            findings.append({
                "type": pii_type,
                "value": value,
                "start": start + offset,
                "end": end + offset,
                "source": "context",
                "confidence": "low",
            })
            claimed.append((start, end))

    findings.sort(key=lambda f: f["start"])
    return findings


#: Patterns that are just "a run of digits" with no structural signature of
#: their own. They match almost any number, so an explicit label sitting beside
#: the value is better evidence of the type than the pattern that claimed it.
#: Everything else — checksum-validated, prefixed or delimited formats — always
#: beats context.
GENERIC_NUMERIC_TYPES = frozenset({"SALARY", "BANK_ACCOUNT", "PIN_CODE"})


def merge_context_findings(
    strict: List[Dict[str, Any]], context: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """Combine strict and context findings.

    Context findings are added where they do not overlap a strict match. Where
    they do overlap, the strict match wins — unless it came from one of the
    generic digit-run patterns, in which case the labelled interpretation
    replaces it. Relabelling matters because the purpose modules exempt by
    type: a policy number mislabelled SALARY would be left readable.
    """
    merged: List[Dict[str, Any]] = []
    superseded: set = set()

    for finding in context:
        start, end = finding["start"], finding["end"]
        for other in strict:
            if other["end"] <= start or other["start"] >= end:
                continue
            if other["type"] in GENERIC_NUMERIC_TYPES:
                superseded.add((other["start"], other["end"], other["type"]))

    kept_strict = [
        f for f in strict
        if (f["start"], f["end"], f["type"]) not in superseded
    ]
    merged.extend(kept_strict)
    spans = [(f["start"], f["end"]) for f in kept_strict]

    for finding in context:
        start, end = finding["start"], finding["end"]
        if any(not (end <= low or start >= high) for low, high in spans):
            continue
        merged.append(finding)
        spans.append((start, end))

    merged.sort(key=lambda f: f["start"])
    return merged
