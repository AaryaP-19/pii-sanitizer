"""Safe application of replacement spans to a string.

Every masking mode ultimately does the same thing: take a list of findings,
each with ``start``/``end`` offsets into the *original* text, and swap those
ranges for something else. Doing that naively corrupts output:

* applying replacements left-to-right shifts every later offset
* applying them right-to-left is safe only while the spans are disjoint —
  overlapping or duplicated spans still corrupt each other
* an offset past the end of the string silently appends instead of replacing,
  which leaves the PII in the output while still counting it as masked

So all offsets are resolved against the original string first (validated,
deduplicated and de-overlapped), and the output is then built by walking the
chosen spans in order and copying the untouched segments between them. The
original string is never re-scanned or partially modified.
"""

import logging
from typing import Any, Callable, Dict, List, Sequence, Tuple

logger = logging.getLogger(__name__)


class SpanConflict(dict):
    """A finding that could not be applied, kept for diagnostics."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def resolve_spans(
    text: str,
    findings: Sequence[Dict[str, Any]],
    exempt: Sequence[str] = (),
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Pick the set of spans that can be applied to ``text`` without conflict.

    Returns ``(chosen, dropped)``. Spans are dropped when they are malformed,
    fall outside the string, no longer match the text at their offsets (stale
    offsets from a different revision of the string), or overlap a span that
    has already been chosen.

    Conflicts are resolved deterministically: earliest start wins, and for the
    same start the longest span wins, so the widest interpretation of a value
    is the one that gets masked.
    """
    exempt_types = set(exempt)
    length = len(text)
    candidates: List[Dict[str, Any]] = []
    dropped: List[Dict[str, Any]] = []

    for finding in findings:
        start = finding.get("start")
        end = finding.get("end")

        if not _is_int(start) or not _is_int(end):
            dropped.append({**finding, "drop_reason": "non-integer offsets"})
            continue
        if start < 0 or end > length or start >= end:
            dropped.append({**finding, "drop_reason": "offsets outside the text"})
            continue
        if finding.get("type") in exempt_types:
            # Not a conflict — the purpose module deliberately keeps this type.
            continue

        value = finding.get("value")
        if isinstance(value, str) and value and text[start:end] != value:
            dropped.append({**finding, "drop_reason": "offsets no longer match the value"})
            continue

        candidates.append(finding)

    # Earliest first; on a tie the longer span wins.
    candidates.sort(key=lambda f: (f["start"], -(f["end"] - f["start"])))

    chosen: List[Dict[str, Any]] = []
    cursor = 0
    for finding in candidates:
        if finding["start"] < cursor:
            dropped.append({**finding, "drop_reason": "overlaps an earlier span"})
            continue
        chosen.append(finding)
        cursor = finding["end"]

    return chosen, dropped


def apply_spans(
    text: str,
    findings: Sequence[Dict[str, Any]],
    replacement_for: Callable[[Dict[str, Any]], str],
    exempt: Sequence[str] = (),
) -> Tuple[str, int, List[Dict[str, Any]]]:
    """Replace each resolved span, building the result from the original text.

    ``replacement_for`` is called once per applied span and returns the text to
    put in its place. Returns ``(result, applied_count, dropped_findings)``.
    """
    chosen, dropped = resolve_spans(text, findings, exempt)

    pieces: List[str] = []
    cursor = 0
    for finding in chosen:
        pieces.append(text[cursor:finding["start"]])
        pieces.append(replacement_for(finding))
        cursor = finding["end"]
    pieces.append(text[cursor:])

    if dropped:
        reasons: Dict[str, int] = {}
        for item in dropped:
            reason = item.get("drop_reason", "unknown")
            reasons[reason] = reasons.get(reason, 0) + 1
        # Types and counts only — never the matched values.
        logger.debug("[Masking] %d finding(s) not applied: %s", len(dropped), reasons)

    return "".join(pieces), len(chosen), dropped
