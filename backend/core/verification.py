"""Post-masking verification: re-run detection on the masked output.

Masking is only trustworthy if the result actually contains no PII. This
re-runs the full detection engine over the masked text and reports anything
still matching. A leak means the sanitization failed — it is surfaced, not
silently returned.

Leaks are reported as entity types, counts and positions. The leaked values
themselves are never included in the report or the logs.
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from core.detection.regex_engine import detect_regex
from core.masking.purposes import EXEMPT_BY_PURPOSE
from core.placeholders import REDACTION_MARKERS, looks_like_placeholder

logger = logging.getLogger(__name__)

#: Placeholders the masking modes emit. A detector hit inside one of these is
#: an artefact of the replacement text, not surviving PII.
MASK_ARTEFACT_MARKERS = REDACTION_MARKERS


@dataclass
class Leak:
    """One PII match that survived masking. Carries no value."""

    type: str
    start: int
    end: int
    length: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": self.type,
            "start": self.start,
            "end": self.end,
            "length": self.length,
        }


@dataclass
class VerificationResult:
    """The outcome of re-scanning masked output."""

    clean: bool
    leaks: List[Leak] = field(default_factory=list)
    exempt_retained: Dict[str, int] = field(default_factory=dict)
    purpose: str = "general"
    checked_chars: int = 0

    @property
    def leak_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for leak in self.leaks:
            counts[leak.type] = counts.get(leak.type, 0) + 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "clean": self.clean,
            "leak_count": len(self.leaks),
            "leak_counts": self.leak_counts,
            "leak_types": sorted(self.leak_counts),
            # Positions and types only — never the leaked values.
            "leaks": [leak.to_dict() for leak in self.leaks],
            "exempt_retained": dict(self.exempt_retained),
            "purpose": self.purpose,
            "checked_chars": self.checked_chars,
        }


class SanitizationLeakError(RuntimeError):
    """Raised when masked output still contains detectable PII."""

    def __init__(self, result: VerificationResult):
        self.result = result
        counts = ", ".join(f"{k}×{v}" for k, v in sorted(result.leak_counts.items()))
        super().__init__(
            f"Sanitization failed verification: {len(result.leaks)} PII match(es) "
            f"still present in the masked output ({counts})."
        )


def _artefact_ranges(text: str) -> List[tuple]:
    """Character ranges occupied by the masking placeholders themselves."""
    ranges: List[tuple] = []
    for marker in MASK_ARTEFACT_MARKERS:
        start = text.find(marker)
        while start != -1:
            ranges.append((start, start + len(marker)))
            start = text.find(marker, start + 1)
    return ranges


def _inside_any(start: int, end: int, ranges: Sequence[tuple]) -> bool:
    return any(start >= low and end <= high for low, high in ranges)


def verify_masked_text(
    masked_text: str,
    purpose: str = "general",
    ignore_types: Optional[Sequence[str]] = None,
) -> VerificationResult:
    """Re-scan masked text and report any PII that survived.

    Types the purpose module deliberately exempts are reported separately as
    ``exempt_retained`` rather than as leaks — keeping them readable is the
    documented behaviour of that module, not a failure.
    """
    exempt = set(EXEMPT_BY_PURPOSE.get(purpose, []))
    if ignore_types:
        exempt.update(ignore_types)

    artefacts = _artefact_ranges(masked_text)
    leaks: List[Leak] = []
    exempt_retained: Dict[str, int] = {}

    for finding in detect_regex(masked_text):
        pii_type = finding["type"]
        start, end = finding["start"], finding["end"]

        if _inside_any(start, end, artefacts):
            continue  # matched the placeholder text, not real data

        # A masked value keeps the shape of what it replaced (a masked PAN is
        # XXXXX1234X), so the broadened patterns match it. That is the
        # sanitizer's own output, not a leak.
        if looks_like_placeholder(masked_text[start:end]):
            continue

        if pii_type in exempt:
            exempt_retained[pii_type] = exempt_retained.get(pii_type, 0) + 1
            continue

        leaks.append(Leak(type=pii_type, start=start, end=end, length=end - start))

    result = VerificationResult(
        clean=not leaks,
        leaks=leaks,
        exempt_retained=exempt_retained,
        purpose=purpose,
        checked_chars=len(masked_text),
    )

    if leaks:
        logger.error(
            "[Verify] sanitization FAILED for purpose=%s: %d leak(s) remain (%s)",
            purpose,
            len(leaks),
            result.leak_counts,
        )
    else:
        logger.debug(
            "[Verify] masked output clean for purpose=%s (%d chars)",
            purpose,
            len(masked_text),
        )

    return result


def assert_masked(masked_text: str, purpose: str = "general") -> VerificationResult:
    """Verify, raising :class:`SanitizationLeakError` on any leak."""
    result = verify_masked_text(masked_text, purpose)
    if not result.clean:
        raise SanitizationLeakError(result)
    return result
