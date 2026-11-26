"""The six purpose-based masking modules.

Each module declares which PII types it is allowed to keep in the clear
(``exempt_types`` — unchanged from the original ``EXEMPT_BY_PURPOSE`` map in
``backend/masker.py``) and the minimum k-anonymity it will accept for tabular
releases (``min_k_target``, used by the residual-risk audit).
"""

from dataclasses import dataclass, field
from typing import Dict, List


@dataclass(frozen=True)
class PurposeModule:
    """A masking purpose: who the sanitized output is being released to."""

    id: str
    label: str
    description: str
    exempt_types: List[str] = field(default_factory=list)
    min_k_target: int = 5


PURPOSE_MODULES: Dict[str, PurposeModule] = {
    "general": PurposeModule(
        id="general",
        label="General",
        description="Default profile — masks all detected PII.",
        exempt_types=[
            "DEPARTMENT",
            "DESIGNATION",
            "EMPLOYEE_ID",
        ],
        min_k_target=10,
    ),
    "medical": PurposeModule(
        id="medical",
        label="Medical Staff",
        description="Clinical use — keeps name and health identifiers readable.",
        exempt_types=[
            "NAME",
            "BLOOD_GROUP",
            "MEDICAL_RECORD",
            "PATIENT_ID",
            "DIAGNOSIS",
            "SALARY",
        ],
        min_k_target=5,
    ),
    "hr": PurposeModule(
        id="hr",
        label="HR Department",
        description="Internal HR use — keeps name, salary and employment fields.",
        exempt_types=[
            "NAME",
            "SALARY",
            "DEPARTMENT",
            "EMPLOYEE_ID",
            "DESIGNATION",
        ],
        min_k_target=5,
    ),
    "legal": PurposeModule(
        id="legal",
        label="Legal Team",
        description="Legal/compliance use — keeps identity fields needed for a case.",
        exempt_types=[
            "NAME",
            "ADDRESS",
            "DOB",
            "PASSPORT",
        ],
        min_k_target=3,
    ),
    "vendor": PurposeModule(
        id="vendor",
        label="Vendor / Third Party",
        description="External release — strictest masking and strictest k target.",
        exempt_types=[
            "PHONE",
        ],
        min_k_target=20,
    ),
    "research": PurposeModule(
        id="research",
        label="Research",
        description="De-identified analytics — keeps medical and coarse location.",
        exempt_types=[
            "BLOOD_GROUP",
            "MEDICAL_RECORD",
            "DIAGNOSIS",
            "GPS_COORDINATES",
            "AGE",
        ],
        min_k_target=5,
    ),
}

# Backwards-compatible view used by the masking strategies and the file
# processors. Derived from PURPOSE_MODULES so there is one source of truth.
EXEMPT_BY_PURPOSE: Dict[str, List[str]] = {
    pid: list(module.exempt_types) for pid, module in PURPOSE_MODULES.items()
}

VALID_PURPOSES = tuple(PURPOSE_MODULES.keys())


def get_purpose(purpose: str) -> PurposeModule:
    """Look up a purpose module, raising ValueError for an unknown id."""
    try:
        return PURPOSE_MODULES[purpose]
    except KeyError:
        raise ValueError(
            f"Unknown purpose module '{purpose}'. "
            f"Valid modules: {', '.join(VALID_PURPOSES)}"
        ) from None


def min_k_for_purpose(purpose: str) -> int:
    """Minimum acceptable k-anonymity for a purpose module."""
    return get_purpose(purpose).min_k_target
