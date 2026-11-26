"""Gemini-backed contextual PII detection (names, addresses).

Extracted verbatim from the original ``backend/detector.py``. One API call per
file, cached by content hash; silently falls back to regex-only on any error.
"""

import re
import os
import json
from typing import List, Dict, Any

from .regex_engine import detect_regex

# ── Gemini API — ONE call per file, shared cache ──────────────────────────────

# Module-level cache: text_hash → findings list
# This prevents calling Gemini multiple times for the same content
_gemini_cache: Dict[str, List[Dict[str, Any]]] = {}


def detect_with_gemini_once(full_text: str) -> List[Dict[str, Any]]:
    """
    Make a SINGLE Gemini API call for the entire file text.
    Called once per file upload — NOT per cell/chunk.
    Falls back to [] silently on any error.
    """
    api_key = os.getenv("GEMINI_API_KEY", "")
    if not api_key or api_key in ("your_key_here", ""):
        print("[Detector] No Gemini API key — using regex only.")
        return []

    # Cache key: hash of first 8000 chars
    import hashlib
    cache_key = hashlib.md5(full_text[:8000].encode("utf-8", errors="replace")).hexdigest()
    if cache_key in _gemini_cache:
        print("[Detector] Gemini cache hit — skipping API call.")
        return _gemini_cache[cache_key]

    try:
        import google.generativeai as genai

        genai.configure(api_key=api_key)
        model = genai.GenerativeModel("gemini-1.5-flash")

        truncated = full_text[:6000] if len(full_text) > 6000 else full_text

        prompt = f"""You are a PII detection assistant. Analyze the following text and identify Personally Identifiable Information (PII) NOT already covered by: email, phone, Aadhaar, PAN, credit card, IP address, PIN code.

Specifically look for:
1. Full person names (e.g., "Rahul Sharma", "Priya Patel")
2. Physical addresses (e.g., "21 MG Road, Ahmedabad 380001")

Return a JSON array only. Format:
[
  {{"type": "NAME", "value": "Rahul Sharma"}},
  {{"type": "ADDRESS", "value": "21 MG Road, Ahmedabad 380001"}}
]

If nothing found, return: []

Text:
\"\"\"
{truncated}
\"\"\"

Return ONLY the JSON array, no explanation."""

        print("[Detector] Making ONE Gemini API call for full file text...")
        response = model.generate_content(prompt)
        response_text = response.text.strip()
        print(f"[Detector] Gemini response length: {len(response_text)} chars")

        # Strip markdown code fences if present
        if response_text.startswith("```"):
            response_text = re.sub(r"^```[a-z]*\n?", "", response_text)
            response_text = re.sub(r"\n?```$", "", response_text).strip()

        if response_text.startswith("["):
            findings_raw = json.loads(response_text)
        else:
            match = re.search(r"\[.*\]", response_text, re.DOTALL)
            findings_raw = json.loads(match.group()) if match else []

        print(f"[Detector] Gemini found {len(findings_raw)} contextual PII items")
        _gemini_cache[cache_key] = findings_raw
        return findings_raw

    except Exception as e:
        print(f"[Detector] Gemini unavailable, using regex only. Reason: {e}")
        return []


def detect_with_gemini(text: str) -> List[Dict[str, Any]]:
    """
    Thin wrapper kept for per-chunk calls (e.g., cell-level masking).
    Does NOT call the API — returns [] to avoid draining credits.
    Use detect_with_gemini_once(full_text) before processing.
    """
    return []


def _locate_in_text(text: str, findings_raw: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Turn raw Gemini findings (type+value) into span-located findings
    by searching the text for each value string.
    """
    located = []
    for item in findings_raw:
        pii_type = item.get("type", "UNKNOWN").upper()
        pii_value = item.get("value", "")
        if not pii_value:
            continue
        start = 0
        while True:
            idx = text.find(pii_value, start)
            if idx == -1:
                break
            located.append({
                "type": pii_type,
                "value": pii_value,
                "start": idx,
                "end": idx + len(pii_value),
            })
            start = idx + 1
    return located




def detect_all_for_file(full_text: str) -> List[Dict[str, Any]]:
    """
    Full detection for an entire file:
    1. Regex on the full text
    2. ONE Gemini API call for contextual PII (names, addresses)
    3. Merge and deduplicate
    Returns sorted list of all unique PII findings.
    """
    regex_findings = detect_regex(full_text)
    regex_spans = [(f["start"], f["end"]) for f in regex_findings]

    # Single Gemini call for the whole file
    gemini_raw = detect_with_gemini_once(full_text)
    gemini_findings = _locate_in_text(full_text, gemini_raw)

    # Merge — skip Gemini findings that overlap with regex findings
    for cf in gemini_findings:
        overlap = any(
            not (cf["end"] <= rs or cf["start"] >= re_end)
            for rs, re_end in regex_spans
        )
        if not overlap:
            regex_findings.append(cf)

    regex_findings.sort(key=lambda x: x["start"])
    return regex_findings
