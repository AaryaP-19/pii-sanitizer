"""Purpose-aware masking: redact, partial mask and tokenize."""

from core.masking.purposes import (
    EXEMPT_BY_PURPOSE,
    PURPOSE_MODULES,
    VALID_PURPOSES,
    PurposeModule,
    get_purpose,
    min_k_for_purpose,
)
from core.masking.strategies import (
    apply_masking,
    mask,
    mask_findings,
    redact,
    tokenize,
)

__all__ = [
    "apply_masking",
    "redact",
    "mask",
    "mask_findings",
    "tokenize",
    "EXEMPT_BY_PURPOSE",
    "PURPOSE_MODULES",
    "VALID_PURPOSES",
    "PurposeModule",
    "get_purpose",
    "min_k_for_purpose",
]
