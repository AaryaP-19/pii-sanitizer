"""PII risk scoring.

Weights and scoring logic extracted verbatim from the original
``backend/detector.py``.
"""

from typing import List, Dict, Any

# ── Risk Score Weights ────────────────────────────────────────────────────────

RISK_WEIGHTS = {
    "AADHAAR":      25,
    "PAN":          20,
    "BANK_ACCOUNT": 20,
    "CREDIT_CARD":  20,
    "PHONE":        10,
    "EMAIL":        10,
    "DOB":           8,
    "PIN_CODE":      5,
    "ADDRESS":       3,
    "NAME":          2,
    "VOTER_ID": 18,
    "DRIVING_LICENSE": 18,
    "GSTIN": 12,
    "VEHICLE_REG": 10,
    "CVV": 25,
    "SALARY": 8,
    "MAC_ADDRESS": 10,
    "IMEI": 15,
    "GPS_COORDINATES": 12,
    "BLOOD_GROUP": 5,
    "MEDICAL_RECORD": 15,
    "PATIENT_ID": 12,
    "MOBILE_INTL": 10,
    "PASSPORT": 20,
    "UPI_ID": 10,
    "IFSC": 5,
    "TRANSACTION_ID": 8,
    "TAN": 12,
    "CARD_EXPIRY": 10,
    "DEVICE_ID": 8,
    "FINGERPRINT": 15,
    "FACE_TEMPLATE": 15,
    "INSURANCE_POLICY": 10,
}


def calculate_risk_score(pii_list: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Calculate a risk score (0-100) and level from a list of PII findings.
    Returns: {"score": int, "level": str}
    """
    total = 0
    for finding in pii_list:
        pii_type = finding.get("type", "")
        total += RISK_WEIGHTS.get(pii_type, 2)

    score = min(100, total)

    if score <= 30:
        level = "LOW"
    elif score <= 60:
        level = "MEDIUM"
    elif score <= 85:
        level = "HIGH"
    else:
        level = "CRITICAL"

    return {"score": score, "level": level}

