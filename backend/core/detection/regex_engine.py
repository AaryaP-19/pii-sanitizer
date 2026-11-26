"""Regex PII detection engine.

Extracted verbatim from the original ``backend/detector.py``. The patterns,
priority order and per-type post-filters are unchanged — restructuring only.
"""

import re
from typing import List, Dict, Any

from .validators import validate

# ── Regex Patterns ────────────────────────────────────────────────────────────

PATTERNS = {
    # Broadened: any mix of spaces/tabs/dashes/dots between the three groups,
    # or none at all. Precision comes from the Verhoeff checksum in
    # validators.is_valid_aadhaar, not from the shape of the match.
    "AADHAAR": re.compile(
        r"\b[2-9]\d{3}[\s\-.]{0,3}\d{4}[\s\-.]{0,3}\d{4}\b"
    ),
    # Broadened: case-insensitive and tolerant of the separators OCR and PDF
    # text extraction leave behind. Re-checked by validators.is_valid_pan.
    "PAN": re.compile(
        r"\b[A-Za-z]{5}[\s\-]{0,2}[0-9]{4}[\s\-]{0,2}[A-Za-z]\b"
    ),
    # Broadened to accept the groupings real documents use (98765 43210,
    # 9876 543 210, (+91) 98765 43210). The digit count is enforced by
    # validators.is_valid_indian_phone, so the loose shape costs no precision.
    # Each optional separator must be followed by digits, so a match can never
    # end on whitespace and swallow the space after the number.
    "PHONE": re.compile(
        r"\b(?:\(?\+?\s?91\)?[\s\-]{0,2})?[6-9]\d{2,4}(?:[\s\-]?\d{2,5}){1,2}\b"
    ),
    "EMAIL": re.compile(
        r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
    ),
    "CREDIT_CARD": re.compile(
        r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|"
        r"3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12}|"
        r"\d{4}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{4})\b"
    ),
    "IP_ADDRESS": re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
    ),
    # Six contiguous digits, or the "400 001" grouping printed on addresses.
    # The spaced form is guarded: it must not sit next to another digit or a
    # mask character, otherwise the tail of one masked value and the head of
    # the next ("987****210 912****789") reads as a PIN code.
    "PIN_CODE": re.compile(
        r"\b[1-9][0-9]{5}\b"
        r"|(?<![\d*Xx])[1-9][0-9]{2}[ ][0-9]{3}(?![\d*Xx])"
    ),
    "BANK_ACCOUNT": re.compile(
        r"\b[0-9]{9,18}\b"
    ),
    # Day-first (15/08/1975, 15.08.1975, 15-08-1975) and ISO (1975-08-15).
    "DOB": re.compile(
        r"\b(?:0?[1-9]|[12]\d|3[01])[\/\-\.](?:0?[1-9]|1[0-2])[\/\-\.](?:19|20)\d{2}\b"
        r"|\b(?:19|20)\d{2}[\/\-\.](?:0?[1-9]|1[0-2])[\/\-\.](?:0?[1-9]|[12]\d|3[01])\b"
    ),
    "CVV": re.compile(
        r"\bCVV[:\s]*\d{3,4}\b|\b\d{3,4}(?=\s*(?:cvv|CVV|security code))\b",
        re.IGNORECASE,
    ),
    "VOTER_ID": re.compile(r'\b[A-Z]{3}[0-9]{7}\b'),
    "DRIVING_LICENSE": re.compile(r'\b[A-Z]{2}-?[0-9]{2}[0-9]{11}\b'),
    # Broadened: case-insensitive, separator-tolerant. Gated by the mod-36
    # GSTIN check digit in validators.is_valid_gstin, so widening the shape
    # costs no precision.
    "GSTIN": re.compile(
        r'\b[0-9]{2}[\s\-]{0,2}[A-Za-z]{5}[\s\-]{0,2}[0-9]{4}[\s\-]{0,2}'
        r'[A-Za-z][0-9A-Za-z][Zz][0-9A-Za-z]\b'
    ),
    "TAN": re.compile(r'\b[A-Z]{4}[0-9]{5}[A-Z]{1}\b'),
    # Tolerates the spaced/dashed forms printed on plates and RCs: MH 12 AB 1234.
    "VEHICLE_REG": re.compile(
        r'\b[A-Za-z]{2}[\s\-]?[0-9]{2}[\s\-]?[A-Za-z]{1,2}[\s\-]?[0-9]{4}\b'
    ),
    "CARD_EXPIRY": re.compile(r'\b(0[1-9]|1[0-2])\/([0-9]{2}|[0-9]{4})\b'),
    "SALARY": re.compile(r'Rs\.?\s?[0-9]{1,2},[0-9]{2},[0-9]{3}|Rs\.?\s?[0-9]{4,7}|\b[1-9][0-9]{5,6}\b'),
    "TRANSACTION_ID": re.compile(r'\bTXN[0-9A-Z]{10,20}\b'),
    "MAC_ADDRESS": re.compile(r'\b([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}\b'),
    "IMEI": re.compile(r'\b[0-9]{15}\b'),
    "GPS_COORDINATES": re.compile(r'\b-?[0-9]{1,3}\.[0-9]{4,8},\s*-?[0-9]{1,3}\.[0-9]{4,8}\b'),
    # The original ended in \b, which after "+" or "-" can only hold when a
    # word character follows — so "O+" at the end of a field never matched.
    # The trailing lookahead keeps "A-B testing" from reading as a blood group.
    # Written-out forms ("O positive") are left to context boosting, where the
    # "blood group" label supplies the evidence that prose like "Option A
    # positive" lacks.
    "BLOOD_GROUP": re.compile(
        r'\b(?:AB|A|B|O)\s?[+\-](?:ve\b)?(?![A-Za-z0-9])',
        re.IGNORECASE,
    ),
    "MEDICAL_RECORD": re.compile(r'\bMRN-[0-9]{4}-[0-9]{3,6}\b'),
    "PATIENT_ID": re.compile(r'\bPAT[0-9]{4,8}\b'),
    # Country code may be parenthesised and the number grouped: (+91) 98765 43210.
    # Digit count is enforced by validators.is_valid_indian_phone.
    "MOBILE_INTL": re.compile(
        r'\(?\+\s?91\)?[\s\-]{0,2}[6-9][0-9]{2,4}(?:[\s\-]?[0-9]{2,5}){1,2}\b'
    ),
    "PASSPORT": re.compile(r'\b[A-Z][0-9]{7}\b'),
    "UPI_ID": re.compile(r'\b[\w\.\-]+@(upi|okicici|oksbi|okhdfcbank|ybl|axl|kotak|paytm|okaxis)\b'),
    "IFSC": re.compile(r'\b[A-Z]{4}0[A-Z0-9]{6}\b'),
    "DEVICE_ID": re.compile(r'\b(android|ios)-[a-f0-9]{8,12}\b'),
    "FINGERPRINT": re.compile(r'\bfp_hash_[a-f0-9]{8,16}\b'),
    "FACE_TEMPLATE": re.compile(r'\bface_tmp_[a-f0-9]{8,16}\b'),
    "INSURANCE_POLICY": re.compile(r'\b(LIC|HDFC|ICICI|SBI|MAX|TATA|BAJAJ)-?[0-9]{6,12}\b'),
}


COLUMN_NAME_MAP = {
    "device id": "DEVICE_ID",
    "device_id": "DEVICE_ID",
    "fingerprint": "FINGERPRINT",
    "fingerprint hash": "FINGERPRINT",
    "fingerprint_hash": "FINGERPRINT",
    "face template": "FACE_TEMPLATE",
    "face_template": "FACE_TEMPLATE",
    "salary": "SALARY",
    "ctc": "SALARY",
    "annual salary": "SALARY",
}


# ── Detection Helpers ─────────────────────────────────────────────────────────

def _run_regex_on_text(text: str, offset: int = 0) -> List[Dict[str, Any]]:
    """Run regex patterns on text and return findings with adjusted positions."""
    findings = []
    matched_spans: List[tuple] = []

    # Ordered most-specific first. The first pattern to claim a span wins, so a
    # greedy generic pattern placed too early swallows everything beneath it.
    #
    # This matters beyond labelling: the purpose modules exempt types by name,
    # so a PIN code mislabelled SALARY was left readable for the hr/medical
    # purposes, and a date of birth mislabelled CARD_EXPIRY had only its first
    # five characters masked. Generic numeric runs (BANK_ACCOUNT, SALARY) must
    # therefore come last, after every pattern that describes a real format.
    priority_order = [
        # 1. Checksum- or structure-validated identifiers
        "GSTIN", "IFSC", "AADHAAR", "PAN", "TAN",
        "VOTER_ID", "DRIVING_LICENSE", "PASSPORT",
        # 2. Payment instruments
        "CREDIT_CARD", "CVV", "UPI_ID",
        # 3. Prefixed / delimited application identifiers
        "TRANSACTION_ID", "MEDICAL_RECORD", "PATIENT_ID", "INSURANCE_POLICY",
        "DEVICE_ID", "FINGERPRINT", "FACE_TEMPLATE", "VEHICLE_REG",
        # 4. Network and device
        "EMAIL", "MAC_ADDRESS", "IP_ADDRESS", "GPS_COORDINATES",
        # 5. Dates before CARD_EXPIRY: "01/01/1990" starts with a valid
        #    MM/YY, so CARD_EXPIRY would claim half of a date of birth.
        "DOB", "CARD_EXPIRY",
        # 6. Phone numbers before bare digit runs
        "MOBILE_INTL", "PHONE",
        # 7. Fixed-length numerics before variable-length ones
        "IMEI", "PIN_CODE",
        # 8. Generic numeric catch-alls, last
        "SALARY", "BANK_ACCOUNT",
        "BLOOD_GROUP",
    ]

    for pii_type in priority_order:
        pattern = PATTERNS[pii_type]
        for match in pattern.finditer(text):
            start, end = match.start(), match.end()

            overlap = any(
                not (end <= ms or start >= me)
                for ms, me in matched_spans
            )
            if overlap:
                continue

            # Broadened patterns are only trusted when their validator agrees.
            # This is what keeps the wider Aadhaar/PAN/GSTIN shapes precise:
            # the regex proposes, the checksum disposes.
            if not validate(pii_type, match.group()):
                continue

            if pii_type == "BANK_ACCOUNT":
                value = match.group()
                if len(re.sub(r"\s", "", value)) == 6:
                    continue
                if re.sub(r"\s", "", value) in [
                    f["value"].replace(" ", "") for f in findings if f["type"] == "AADHAAR"
                ]:
                    continue

            if pii_type == "SALARY":
                value = match.group()
                val_str = re.sub(r"[^\d]", "", value)
                if not val_str:
                    continue
                try:
                    val_int = int(val_str)
                    if not (10000 <= val_int <= 99999999):
                        continue
                except ValueError:
                    continue

            findings.append({
                "type": pii_type,
                "value": match.group(),
                "start": start + offset,
                "end": end + offset,
            })
            matched_spans.append((start, end))

    return findings


def detect_regex(text: str) -> List[Dict[str, Any]]:
    """
    Run all regex patterns against text (and joined version for multiline PII).
    Returns deduplicated list of PII findings.
    """
    # ACCURACY FIX 3: run on both original and joined text
    joined_text = text.replace('\n', ' ')

    findings_original = _run_regex_on_text(text)
    findings_joined = _run_regex_on_text(joined_text)

    # Merge: add joined findings only if their value isn't already found.
    # The key strips ALL whitespace, not just spaces: a match that spans a line
    # break contains a newline character, so a space-only strip let the same
    # value through twice and produced two identical spans for one piece of PII.
    def _norm(value: str) -> str:
        return "".join(value.split())

    existing_values = {(_norm(f["value"]), f["type"]) for f in findings_original}
    for jf in findings_joined:
        key = (_norm(jf["value"]), jf["type"])
        if key not in existing_values:
            findings_original.append({
                "type": jf["type"],
                "value": jf["value"],
                "start": jf["start"],
                "end": jf["end"],
            })
            existing_values.add(key)

    # Context boosting: values that are identifying because of the label beside
    # them, even when no strict pattern matched. Added only where they do not
    # overlap a validated match.
    from .context import detect_context_keywords, merge_context_findings

    findings_original.sort(key=lambda x: x["start"])
    findings_original = merge_context_findings(
        findings_original, detect_context_keywords(text)
    )
    return findings_original



def detect_all(text: str) -> List[Dict[str, Any]]:
    """
    Combined PII detection: regex only (per cell/chunk).
    Gemini detections are merged at the file level via detect_all_for_file().
    Deduplicates overlapping findings.
    """
    return detect_regex(text)



def get_pii_summary(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    """Return a dict of {pii_type: count} from findings list."""
    summary: Dict[str, int] = {}
    for f in findings:
        summary[f["type"]] = summary.get(f["type"], 0) + 1
    return summary
