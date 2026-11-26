"""Generate the synthetic PII corpus and its ground-truth manifest.

Run:  venv/Scripts/python tests/fixtures/build_corpus.py

ON THE DUMMY VALUES
-------------------
Aadhaar numbers here are from the 9999-prefix range UIDAI uses for its
authentication sandbox (999999990019 and friends appear in UIDAI's own AUA/KUA
test documentation). They are Verhoeff-valid, so detection exercises the real
checksum path, while the 9999 prefix keeps them inside the published test
space rather than the issued range.

There is NO official dummy registry for PAN, GSTIN, voter ID, passport or
driving licence. Those values are therefore built from obviously-synthetic
patterns — repeated letters (AAAAA0000A), the literal word TEST, or sequential
runs — that no real allottee would hold. GSTIN check digits are computed so the
validator path is exercised.

No value in this corpus belongs to a real person.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from core.detection.validators import gstin_check_digit, verhoeff_check_digit  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
CORPUS_DIR = os.path.join(HERE, "pii_corpus")
MANIFEST = os.path.join(HERE, "corpus_manifest.json")


def aadhaar(payload11: str) -> str:
    return payload11 + str(verhoeff_check_digit(payload11))


def gstin(first14: str) -> str:
    return first14 + gstin_check_digit(first14)


A1 = aadhaar("99999999001")   # 999999990019 — UIDAI sandbox value
A2 = aadhaar("99994105705")
A3 = aadhaar("99997165884")
A4 = aadhaar("99993311940")
A5 = aadhaar("99990000123")

G1 = gstin("27AAAAA0000A1Z")
G2 = gstin("29ZZZZZ9999Z1Z")

#: Each document: filename, body, and the PII planted in it.
#: "variant" documents the awkward real-world shape being exercised.
DOCUMENTS = [
    (
        "01_clean_identity.txt",
        f"""Employee Identity Record
Name: Test Subject One
Aadhaar: {A1}
PAN: AAAAA0000A
Date of Birth: 01/01/1990
Email: subject.one@example.invalid
Mobile: 9876543210
""",
        [
            ("AADHAAR", A1, "canonical, no separators"),
            ("PAN", "AAAAA0000A", "canonical"),
            ("DOB", "01/01/1990", "canonical slash format"),
            ("EMAIL", "subject.one@example.invalid", "canonical"),
            ("PHONE", "9876543210", "canonical 10-digit"),
        ],
    ),
    (
        "02_spaced_aadhaar.txt",
        f"""Verification Slip
UID number {A1[:4]} {A1[4:8]} {A1[8:]} was confirmed.
Secondary UID {A2[:4]} {A2[4:8]} {A2[8:]} pending.
""",
        [
            ("AADHAAR", f"{A1[:4]} {A1[4:8]} {A1[8:]}", "space-separated groups"),
            ("AADHAAR", f"{A2[:4]} {A2[4:8]} {A2[8:]}", "space-separated groups"),
        ],
    ),
    (
        "03_dashed_and_tabbed.txt",
        f"""OCR EXPORT — spacing is unreliable
Aadhaar:\t{A3[:4]}-{A3[4:8]}-{A3[8:]}
PAN :  BBBBB1111B
GSTIN:  {G1}
""",
        [
            ("AADHAAR", f"{A3[:4]}-{A3[4:8]}-{A3[8:]}", "dash-separated after OCR"),
            ("PAN", "BBBBB1111B", "extra spaces around the label"),
            ("GSTIN", G1, "canonical with computed check digit"),
        ],
    ),
    (
        "04_split_across_lines.txt",
        f"""Scanned form, wrapped mid-value
Aadhaar number: {A4[:4]} {A4[4:8]}
{A4[8:]} (continued from previous line)
Contact: 9123456789
""",
        [
            ("AADHAAR", None, "value split across a line break"),
            ("PHONE", "9123456789", "canonical"),
        ],
    ),
    (
        "05_lowercase_pan.txt",
        """Tax correspondence
pan: ccccc2222c
permanent account number ddddd3333d held on file
""",
        [
            ("PAN", "ccccc2222c", "lower-case"),
            ("PAN", "ddddd3333d", "lower-case after a long label"),
        ],
    ),
    (
        "06_banking.txt",
        """Remittance Advice
A/C No. 000123456789
IFSC Code: HDFC0001234
UPI: testsubject@okicici
Transaction: TXN0000000000123
""",
        [
            ("BANK_ACCOUNT", "000123456789", "leading zeros"),
            ("IFSC", "HDFC0001234", "canonical"),
            ("UPI_ID", "testsubject@okicici", "canonical"),
            ("TRANSACTION_ID", "TXN0000000000123", "canonical"),
        ],
    ),
    (
        "07_cards.txt",
        """Payment Instrument
Card Number: 4111111111111111
Expiry: 12/29
CVV: 123
""",
        [
            ("CREDIT_CARD", "4111111111111111", "test Visa number"),
            ("CARD_EXPIRY", "12/29", "canonical"),
            ("CVV", "CVV: 123", "labelled CVV"),
        ],
    ),
    (
        "08_card_spaced.txt",
        """Statement
Card 4111 1111 1111 1111 charged on 01/02/2024.
""",
        [
            ("CREDIT_CARD", "4111 1111 1111 1111", "space-grouped card number"),
            ("DOB", "01/02/2024", "date in slash format"),
        ],
    ),
    (
        "09_medical.txt",
        """Clinical Summary
Patient ID: PAT12345
Medical Record: MRN-2024-5678
Blood Group: O+ve
Date of Birth: 15/08/1975
""",
        [
            ("PATIENT_ID", "PAT12345", "canonical"),
            ("MEDICAL_RECORD", "MRN-2024-5678", "canonical"),
            ("BLOOD_GROUP", "O+", "followed by 've' suffix"),
            ("DOB", "15/08/1975", "canonical"),
        ],
    ),
    (
        "10_government_ids.txt",
        """Identity Documents Presented
Voter ID: ABC1234567
Driving Licence: DL-0120110012345
Passport: Z1234567
""",
        [
            ("VOTER_ID", "ABC1234567", "canonical EPIC format"),
            ("DRIVING_LICENSE", "DL-0120110012345", "dashed DL"),
            ("PASSPORT", "Z1234567", "canonical"),
        ],
    ),
    (
        "11_employment.txt",
        """Payroll Record
Employee ID: EMP-2024-0098
Designation: Analyst
Salary: Rs. 8,50,000
TAN: AAAA12345A
""",
        [
            ("EMPLOYEE_ID", "EMP-2024-0098", "context-only, no strict pattern"),
            ("SALARY", "Rs. 8,50,000", "Indian digit grouping"),
            ("TAN", "AAAA12345A", "canonical"),
        ],
    ),
    (
        "12_device_and_network.txt",
        """Device Audit
IP Address: 192.168.10.45
MAC: 00:1A:2B:3C:4D:5E
IMEI: 490154203237518
Device ID: android-a1b2c3d4e5
""",
        [
            ("IP_ADDRESS", "192.168.10.45", "canonical"),
            ("MAC_ADDRESS", "00:1A:2B:3C:4D:5E", "canonical"),
            ("IMEI", "490154203237518", "canonical 15-digit"),
            ("DEVICE_ID", "android-a1b2c3d4e5", "canonical"),
        ],
    ),
    (
        "13_biometric.txt",
        """Biometric Template Store
Fingerprint: fp_hash_0011223344
Face Template: face_tmp_aabbccddee
GPS: 28.6139, 77.2090
""",
        [
            ("FINGERPRINT", "fp_hash_0011223344", "canonical"),
            ("FACE_TEMPLATE", "face_tmp_aabbccddee", "canonical"),
            ("GPS_COORDINATES", "28.6139, 77.2090", "comma-separated pair"),
        ],
    ),
    (
        "14_insurance_vehicle.txt",
        """Motor Policy
Policy: LIC-123456789
Vehicle Registration: MH12AB1234
PIN Code: 400001
""",
        [
            ("INSURANCE_POLICY", "LIC-123456789", "canonical"),
            ("VEHICLE_REG", "MH12AB1234", "canonical"),
            ("PIN_CODE", "400001", "canonical 6-digit"),
        ],
    ),
    (
        "15_dense_adjacent.txt",
        f"""Bulk Extract (values deliberately adjacent)
{A5} AAAAA0000A 9876543210 subject@example.invalid
9123456789 9988776655 testsubject@okaxis
""",
        [
            ("AADHAAR", A5, "immediately followed by another identifier"),
            ("PAN", "AAAAA0000A", "adjacent to an Aadhaar"),
            ("PHONE", "9876543210", "three phones in a row"),
            ("EMAIL", "subject@example.invalid", "adjacent to a phone"),
            ("PHONE", "9123456789", "second phone"),
            ("PHONE", "9988776655", "third phone"),
            ("UPI_ID", "testsubject@okaxis", "adjacent to phones"),
        ],
    ),
    (
        "16_international.txt",
        """Overseas Contact Sheet
Mobile: +91 9876501234
Alternate: +91-9876501235
Email: overseas.subject@example.invalid
""",
        [
            ("MOBILE_INTL", "+91 9876501234", "country code with a space"),
            ("MOBILE_INTL", "+91-9876501235", "country code with a dash"),
            ("EMAIL", "overseas.subject@example.invalid", "canonical"),
        ],
    ),
    (
        "17_context_only.txt",
        """Intake Notes (values do not match any strict pattern)
Aadhaar No: 1234 5678 9012
A/C No. 44556677
DOB: 14-Feb-1990
Policy Number 998877
""",
        [
            ("AADHAAR", "1234 5678 9012", "invalid checksum, label-only evidence"),
            ("BANK_ACCOUNT", "44556677", "short account, label-only evidence"),
            ("DOB", "14-Feb-1990", "alphabetic month, label-only evidence"),
            ("INSURANCE_POLICY", "998877", "label-only evidence"),
        ],
    ),
    (
        "18_messy_mixed.txt",
        f"""FAX COVER — poor quality scan
UIDAI  :  {A2[:4]}  {A2[4:8]}  {A2[8:]}
GSTIN  :  {G2}
Ph     :  +919876543210
Blood  :  AB-ve
Pin    :  110001
""",
        [
            ("AADHAAR", None, "double spaces between groups"),
            ("GSTIN", G2, "padded label"),
            ("MOBILE_INTL", "+919876543210", "no separator after country code"),
            ("BLOOD_GROUP", "AB-", "negative group with 've' suffix"),
            ("PIN_CODE", "110001", "padded label"),
        ],
    ),
    (
        "19_awkward_grouping.txt",
        """Printed Form — values grouped the way the form prints them
Mobile: 9876 543 210
Alt Mobile: (+91) 98765 43211
Address: 14 Station Road, Mumbai - 400 001
Vehicle: MH 12 AB 1234
""",
        [
            ("PHONE", "9876 543 210", "phone split into 4+3+3 groups"),
            ("MOBILE_INTL", "(+91) 98765 43211", "parenthesised country code"),
            ("PIN_CODE", "400 001", "pincode with an inner space"),
            ("VEHICLE_REG", "MH 12 AB 1234", "spaced registration"),
        ],
    ),
    (
        "20_iso_dates.txt",
        """System Export (ISO-8601 dates)
Date of Birth: 1975-08-15
Record created 2024-01-09
Email: export.subject@example.invalid
""",
        [
            ("DOB", "1975-08-15", "ISO date format"),
            ("DOB", "2024-01-09", "ISO date, unlabelled"),
            ("EMAIL", "export.subject@example.invalid", "canonical"),
        ],
    ),
]


def main() -> int:
    os.makedirs(CORPUS_DIR, exist_ok=True)
    manifest = []

    for filename, body, planted in DOCUMENTS:
        path = os.path.join(CORPUS_DIR, filename)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(body)

        manifest.append({
            "file": filename,
            "planted": [
                {"type": pii_type, "value": value, "variant": variant}
                for pii_type, value, variant in planted
            ],
        })

    with open(MANIFEST, "w", encoding="utf-8") as handle:
        json.dump(
            {
                "note": (
                    "Synthetic PII corpus. Aadhaar values come from UIDAI's "
                    "9999-prefix sandbox test range; PAN/GSTIN/ID values are "
                    "obviously-synthetic patterns. No real person's data."
                ),
                "documents": manifest,
            },
            handle,
            indent=2,
        )

    total = sum(len(doc["planted"]) for doc in manifest)
    print(f"wrote {len(manifest)} documents, {total} planted PII instances")
    print(f"  corpus:   {CORPUS_DIR}")
    print(f"  manifest: {MANIFEST}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
