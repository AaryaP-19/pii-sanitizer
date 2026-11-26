"""Recall measurement against the synthetic PII corpus.

Importable by the pytest suite and runnable directly for a readable report:

    venv/Scripts/python tests/recall.py

A planted instance counts as caught when the detector reports a finding of the
right type whose span covers the planted value. Where the manifest records a
value of ``None`` (the value is split across a line break, so there is no
single literal to search for), a finding of the right type anywhere in the
document counts.
"""

import json
import os
import sys
from collections import defaultdict
from typing import Any, Dict, List, Tuple

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from core.detection.regex_engine import detect_regex  # noqa: E402

FIXTURES_DIR = os.path.join(BACKEND_DIR, "tests", "fixtures")
CORPUS_DIR = os.path.join(FIXTURES_DIR, "pii_corpus")
MANIFEST_PATH = os.path.join(FIXTURES_DIR, "corpus_manifest.json")


def load_manifest() -> List[Dict[str, Any]]:
    with open(MANIFEST_PATH, encoding="utf-8") as handle:
        return json.load(handle)["documents"]


def _normalize(value: str) -> str:
    """Compare values ignoring whitespace and separators."""
    return "".join(ch for ch in (value or "").lower() if ch.isalnum())


def _covers(finding: Dict[str, Any], planted_value: str, text: str) -> bool:
    """True when the finding's span covers the planted value in ``text``."""
    found = _normalize(finding.get("value", ""))
    wanted = _normalize(planted_value)
    if not wanted:
        return False
    if wanted in found or found in wanted:
        return True

    # Fall back to position: does the finding's span overlap where the value sits?
    index = text.find(planted_value)
    if index == -1:
        return False
    start, end = finding["start"], finding["end"]
    return not (end <= index or start >= index + len(planted_value))


def evaluate() -> Tuple[Dict[str, Dict[str, int]], List[Dict[str, Any]]]:
    """Run detection over the corpus.

    Returns ``(per_type_stats, misses)`` where stats map a PII type to
    ``{"planted": n, "caught": n}``.
    """
    stats: Dict[str, Dict[str, int]] = defaultdict(lambda: {"planted": 0, "caught": 0})
    misses: List[Dict[str, Any]] = []

    for document in load_manifest():
        path = os.path.join(CORPUS_DIR, document["file"])
        with open(path, encoding="utf-8") as handle:
            text = handle.read()

        findings = detect_regex(text)
        by_type: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for finding in findings:
            by_type[finding["type"]].append(finding)

        consumed: set = set()

        for planted in document["planted"]:
            pii_type = planted["type"]
            value = planted["value"]
            stats[pii_type]["planted"] += 1

            candidates = by_type.get(pii_type, [])
            hit = None
            for finding in candidates:
                key = (finding["start"], finding["end"])
                if key in consumed:
                    continue
                if value is None or _covers(finding, value, text):
                    hit = finding
                    break

            if hit is not None:
                consumed.add((hit["start"], hit["end"]))
                stats[pii_type]["caught"] += 1
            else:
                misses.append({
                    "file": document["file"],
                    "type": pii_type,
                    "variant": planted["variant"],
                    "detected_types_in_doc": sorted(by_type),
                })

    return dict(stats), misses


def recall_report() -> Dict[str, Any]:
    stats, misses = evaluate()
    planted = sum(s["planted"] for s in stats.values())
    caught = sum(s["caught"] for s in stats.values())

    per_type = {
        pii_type: {
            **counts,
            "recall": counts["caught"] / counts["planted"] if counts["planted"] else 0.0,
        }
        for pii_type, counts in stats.items()
    }
    return {
        "planted": planted,
        "caught": caught,
        "overall_recall": caught / planted if planted else 0.0,
        "per_type": per_type,
        "misses": misses,
    }


def main() -> int:
    report = recall_report()

    print("=" * 66)
    print("PII DETECTION RECALL — synthetic corpus")
    print("=" * 66)
    print(f"planted: {report['planted']}   caught: {report['caught']}   "
          f"overall recall: {report['overall_recall']:.1%}")
    print()

    rows = sorted(
        report["per_type"].items(),
        key=lambda kv: (kv[1]["recall"], kv[0]),
    )
    print(f"{'TYPE':<20} {'CAUGHT':>7} {'PLANTED':>8} {'RECALL':>8}")
    print("-" * 46)
    for pii_type, counts in rows:
        print(f"{pii_type:<20} {counts['caught']:>7} {counts['planted']:>8} "
              f"{counts['recall']:>7.0%}")

    if report["misses"]:
        print()
        print("MISSED INSTANCES")
        print("-" * 66)
        for miss in report["misses"]:
            print(f"  {miss['file']:<28} {miss['type']:<18} {miss['variant']}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
