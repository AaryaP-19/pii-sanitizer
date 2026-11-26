"""Recognising the sanitizer's own output.

Masked values are deliberately shaped like the thing they replace — a masked
PAN is ``XXXXX1234X``, which has exactly the structure of a PAN. Once the
patterns were broadened, the placeholders started matching them.

Both the verification pass and context boosting need to tell "this is PII" from
"this is something we already masked", so the test lives in one place.
"""

import re

#: Bracketed markers emitted by redact() and the per-type maskers.
REDACTION_MARKERS = (
    "[REDACTED]",
    "[SALARY REDACTED]",
    "[LOCATION REDACTED]",
    "[NAME REDACTED]",
    "[ADDRESS REDACTED]",
)

#: A run of mask characters. Real identifiers do not contain XXX or ***.
_MASK_RUN = re.compile(r"X{3,}|x{3,}|\*{2,}|#{3,}")

_MARKER_WORDS = re.compile(r"redacted|token_\d+", re.IGNORECASE)


def looks_like_placeholder(value: str) -> bool:
    """True when ``value`` is masked output rather than surviving PII.

    Deliberately conservative in one direction: a real identifier containing
    three consecutive X's would be ignored, which is vanishingly rare, whereas
    treating every placeholder as a leak would make verification useless.
    """
    if not value:
        return False
    return bool(_MASK_RUN.search(value) or _MARKER_WORDS.search(value))
