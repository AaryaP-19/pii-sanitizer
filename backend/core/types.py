"""Plain result types returned by the core package.

These are dataclasses, not pydantic models — nothing in ``core`` depends on a
web framework. The API layer converts them to response schemas.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class Finding:
    """A single detected PII item and where it sits in the source text."""

    type: str
    value: str
    start: int
    end: int

    def to_dict(self) -> Dict[str, Any]:
        return {"type": self.type, "value": self.value, "start": self.start, "end": self.end}


@dataclass
class RiskScore:
    """Overall PII risk for one sanitize run."""

    score: int
    level: str

    def to_dict(self) -> Dict[str, Any]:
        return {"score": self.score, "level": self.level}


@dataclass
class SanitizeResult:
    """The outcome of a sanitize call, for text or for a file."""

    sanitized_text: str
    original_text: str
    pii_count: int
    entity_counts: Dict[str, int] = field(default_factory=dict)
    risk: RiskScore = field(default_factory=lambda: RiskScore(0, "LOW"))
    purpose: str = "general"
    mode: str = "redact"
    file_type: str = "TEXT"
    sanitized_path: Optional[str] = None
    status: str = "done"
    error: Optional[str] = None
    #: Post-masking verification: did a re-scan of the output find leftover PII?
    verification: Optional[Dict[str, Any]] = None

    @property
    def entity_types(self) -> List[str]:
        return sorted(self.entity_counts.keys())

    @property
    def detected_count(self) -> int:
        """How many PII items the detectors found.

        This differs from ``pii_count``, which counts what was actually
        rewritten: a purpose module that exempts a type leaves those findings
        in the clear, so they are detected but not masked. The risk score is
        derived from what was detected, so both numbers are reported to keep
        the two consistent on screen.
        """
        return sum(self.entity_counts.values())

    def to_dict(self, include_text: bool = True) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "pii_count": self.pii_count,
            "detected_count": self.detected_count,
            "exempt_count": max(0, self.detected_count - self.pii_count),
            "entity_counts": dict(self.entity_counts),
            "entity_types": self.entity_types,
            "risk_score": self.risk.score,
            "risk_level": self.risk.level,
            "purpose": self.purpose,
            "mode": self.mode,
            "file_type": self.file_type,
            "status": self.status,
        }
        if include_text:
            out["sanitized_text"] = self.sanitized_text
        if self.sanitized_path:
            out["sanitized_path"] = self.sanitized_path
        if self.error:
            out["error"] = self.error
        if self.verification is not None:
            out["verification"] = self.verification
            out["verified_clean"] = self.verification.get("clean", False)
        return out
