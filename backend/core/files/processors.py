"""File-format processors: PDF, DOCX, CSV, XLSX, JSON, SQL and plain text.

Extracted verbatim from the original ``backend/file_processor.py``; only the
import paths and the configurable storage root differ. No web-framework
imports live here.
"""

import os
import io
import csv
import json
import shutil
import logging
import tempfile
import time
from typing import Tuple, List, Dict, Any

import fitz  # PyMuPDF
from docx import Document
import pandas as pd

from core.detection.regex_engine import detect_all, get_pii_summary
from core.detection.ai_detector import detect_all_for_file
from core.masking.strategies import apply_masking

logger = logging.getLogger(__name__)

# ── Directory setup ───────────────────────────────────────────────────────────

BASE_DIR = os.environ.get(
    "PII_STORAGE_DIR",
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
)
ORIGINALS_DIR = os.path.join(BASE_DIR, "uploads", "originals")
SANITIZED_DIR = os.path.join(BASE_DIR, "uploads", "sanitized")

os.makedirs(ORIGINALS_DIR, exist_ok=True)
os.makedirs(SANITIZED_DIR, exist_ok=True)


# ── Internal helpers ──────────────────────────────────────────────────────────

def _safe_filename(filename: str) -> str:
    """Strip unsafe characters from a filename."""
    return "".join(c for c in filename if c.isalnum() or c in "._- ").strip()


def _sanitized_name(original_name: str) -> str:
    """Build sanitized output filename by inserting _sanitized before extension."""
    base, ext = os.path.splitext(original_name)
    return f"{base}_sanitized{ext}"


def _dedup_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Deduplicate findings by (value, type) key."""
    seen = set()
    result = []
    for f in findings:
        key = (f["value"], f["type"])
        if key not in seen:
            seen.add(key)
            result.append(f)
    return result


# ── PDF Processing ────────────────────────────────────────────────────────────

def process_pdf(
    original_path: str, sanitized_path: str, mode: str = "redact", purpose: str = "general"
) -> Tuple[int, Dict[str, int], str, str]:
    """
    Extract text from PDF block-by-block, detect + mask PII.
    Runs detection on full joined text AND each block individually.
    Saves masked PDF at sanitized_path.
    Returns (pii_count, pii_summary, original_text, sanitized_text).
    """
    doc = fitz.open(original_path)
    all_original_text = []
    all_sanitized_text = []
    total_count = 0
    total_summary: Dict[str, int] = {}

    for page in doc:
        # Extract blocks for better accuracy
        blocks = page.get_text("blocks")  # returns list of (x0,y0,x1,y1,text,block_no,block_type)
        block_texts = [b[4] for b in blocks if b[6] == 0]  # type 0 = text

        # Join all blocks for full-page detection
        page_text = "\n".join(block_texts)
        all_original_text.append(page_text)

        # Run detection on full joined text
        full_findings = detect_all(page_text)

        # Also detect per-block and merge
        per_block_findings = []
        for bt in block_texts:
            per_block_findings.extend(detect_all(bt))

        # Merge and deduplicate
        all_findings = _dedup_findings(full_findings + per_block_findings)

        masked_text, count = apply_masking(page_text, full_findings, mode, purpose)
        all_sanitized_text.append(masked_text)
        total_count += count

        for k, v in get_pii_summary(all_findings).items():
            total_summary[k] = total_summary.get(k, 0) + v

    doc.close()

    # Build sanitized PDF
    new_doc = fitz.open()
    for masked_text in all_sanitized_text:
        page = new_doc.new_page()
        page.insert_text(
            (50, 50),
            masked_text,
            fontsize=10,
            fontname="helv",
        )

    new_doc.save(sanitized_path)
    new_doc.close()

    original_combined = "\n\n[PAGE BREAK]\n\n".join(all_original_text)
    sanitized_combined = "\n\n[PAGE BREAK]\n\n".join(all_sanitized_text)
    return total_count, total_summary, original_combined, sanitized_combined


# ── DOCX Processing ───────────────────────────────────────────────────────────

def process_docx(
    original_path: str, sanitized_path: str, mode: str = "redact", purpose: str = "general"
) -> Tuple[int, Dict[str, int], str, str]:
    """
    Process DOCX file: mask PII in paragraphs and ALL table cells.
    Returns (pii_count, pii_summary, original_text, sanitized_text).
    """
    doc = Document(original_path)
    all_original: List[str] = []
    all_sanitized: List[str] = []
    total_count = 0
    total_summary: Dict[str, int] = {}

    def process_paragraph(para):
        nonlocal total_count
        original_text = para.text
        if not original_text.strip():
            return original_text, original_text

        findings = detect_all(original_text)
        if not findings:
            return original_text, original_text

        masked_text, count = apply_masking(original_text, findings, mode, purpose)
        total_count += count

        for k, v in get_pii_summary(findings).items():
            total_summary[k] = total_summary.get(k, 0) + v

        # Clear existing runs and set masked text
        for run in para.runs:
            run.text = ""
        if para.runs:
            para.runs[0].text = masked_text
        else:
            para.add_run(masked_text)

        return original_text, masked_text

    # Process paragraphs
    for para in doc.paragraphs:
        orig, san = process_paragraph(para)
        if orig.strip():
            all_original.append(orig)
            all_sanitized.append(san)

    # ACCURACY FIX 2: Process ALL table cells
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                # Collect cell text for context
                cell_full_text = cell.text
                if not cell_full_text.strip():
                    continue

                # Run exact detection on full cell text first for things like Salary that span runs
                cell_findings = detect_all(cell_full_text)
                if cell_findings:
                    for k, v in get_pii_summary(cell_findings).items():
                        total_summary[k] = total_summary.get(k, 0) + v
                        
                # Process each paragraph within cell to apply masking at Run level
                for para in cell.paragraphs:
                    orig, san = process_paragraph(para)
                    if orig.strip():
                        all_original.append(orig)
                        all_sanitized.append(san)

    doc.save(sanitized_path)

    return (
        total_count,
        total_summary,
        "\n".join(all_original),
        "\n".join(all_sanitized),
    )


# ── CSV Processing ────────────────────────────────────────────────────────────

def process_csv(
    original_path: str, sanitized_path: str, mode: str = "redact", purpose: str = "general"
) -> Tuple[int, Dict[str, int], str, str]:
    """
    Process CSV: map column names and mask PII.
    """
    from core.detection.regex_engine import COLUMN_NAME_MAP
    from core.masking.strategies import mask

    df = pd.read_csv(original_path, dtype=str, keep_default_na=False)
    original_text = df.to_csv(index=False)
    total_count = 0
    total_summary: Dict[str, int] = {}

    def get_mask_fn(col_name: str):
        mapped_type = COLUMN_NAME_MAP.get(col_name.lower(), None)
        def mask_cell(cell_value: str) -> str:
            nonlocal total_count
            if not isinstance(cell_value, str) or not cell_value.strip():
                return cell_value
            
            val = cell_value
            if mapped_type:
                # Direct scalar mask
                orig_val = val
                val = mask(val, mapped_type, purpose)
                if val != orig_val:
                    total_count += 1
                    total_summary[mapped_type] = total_summary.get(mapped_type, 0) + 1

            # Fallback regex sweep for mixed values
            findings = detect_all(val)
            if findings:
                val, count = apply_masking(val, findings, mode, purpose)
                total_count += count
                for k, v in get_pii_summary(findings).items():
                    total_summary[k] = total_summary.get(k, 0) + v
            return val
        return mask_cell

    for col in df.columns:
        df[col] = df[col].map(get_mask_fn(col))

    df.to_csv(sanitized_path, index=False)
    sanitized_text = df.to_csv(index=False)
    return total_count, total_summary, original_text, sanitized_text



# ── SQL / TXT Processing ──────────────────────────────────────────────────────

def process_sql(
    original_path: str, sanitized_path: str, mode: str = "redact", purpose: str = "general"
) -> Tuple[int, Dict[str, int], str, str]:
    import re
    from core.detection.ai_detector import detect_with_gemini_once
    
    with open(original_path, "r", encoding="utf-8", errors="replace") as f:
        original_text = f.read()

    total_count = 0
    total_summary: Dict[str, int] = {}
    
    # Step 1: Extract ALL quoted values inside INSERT ... VALUES (...)
    # Look for VALUES (...) and then extract 'strings' 
    values_pattern = r"VALUES\s*\((.+?)\);"
    string_pattern = r"'([^']*)'"

    all_extracted_strings = set()
    matches = re.finditer(values_pattern, original_text, re.IGNORECASE)
    for match in matches:
        full_values_str = match.group(1)
        # Find all quoted strings within the VALUES block
        for string_match in re.finditer(string_pattern, full_values_str):
            clean_val = string_match.group(1).strip()
            if len(clean_val) > 2: # Ignore very short strings
                all_extracted_strings.add(clean_val)

    # Step 2: Single Gemini Call for Names and Addresses
    gemini_names = set()
    gemini_addresses = set()
    
    if all_extracted_strings:
        try:
            # We join them into a list format for Gemini to analyze contextually
            combined_text_for_api = "Analyze these database string values:\n" + "\n".join(list(all_extracted_strings))
            raw_findings = detect_with_gemini_once(combined_text_for_api)
            for f in raw_findings:
                if f.get("type") == "NAME" and f.get("value") in all_extracted_strings:
                    gemini_names.add(f["value"])
                elif f.get("type") == "ADDRESS" and f.get("value") in all_extracted_strings:
                    gemini_addresses.add(f["value"])
        except Exception as e:
            logger.warning(f"[FileProcessor] Gemini SQL entity extraction failed: {e}")
            # Fallback regexes
            name_fallback = re.compile(r"^[A-Z][a-z]+ [A-Z][a-z]+$")
            address_fallback = re.compile(r"(Road|Street|Nagar|Colony|Lane|Avenue)", re.IGNORECASE)
            for val in all_extracted_strings:
                if name_fallback.match(val):
                    gemini_names.add(val)
                if address_fallback.search(val):
                    gemini_addresses.add(val)

    # Convert sets to sorted lists to process longer strings first to avoid sub-string replacement issues
    gemini_names = sorted(list(gemini_names), key=len, reverse=True)
    gemini_addresses = sorted(list(gemini_addresses), key=len, reverse=True)

    working_text = original_text

    # Helper function to check purpose exemption before replacing
    from core.masking.purposes import EXEMPT_BY_PURPOSE
    exempt_types = EXEMPT_BY_PURPOSE.get(purpose, [])

    # Step 3: Find and replace Names
    if "NAME" not in exempt_types:
        for name in gemini_names:
            if f"'{name}'" in working_text:
                c = working_text.count(f"'{name}'")
                working_text = working_text.replace(f"'{name}'", "'[NAME REDACTED]'")
                total_count += c
                total_summary["NAME"] = total_summary.get("NAME", 0) + c

    # Find and replace Addresses
    if "ADDRESS" not in exempt_types:
        for address in gemini_addresses:
            if f"'{address}'" in working_text:
                c = working_text.count(f"'{address}'")
                working_text = working_text.replace(f"'{address}'", "'[ADDRESS REDACTED]'")
                total_count += c
                total_summary["ADDRESS"] = total_summary.get("ADDRESS", 0) + c

    # Step 4: Run regex on each line for remaining PII (CVV, Phone, Email, etc.)
    final_lines = []
    lines = working_text.splitlines()
    for line in lines:
        line_masked = line
        line_findings = detect_all(line_masked)
        
        # Filter out NAME and ADDRESS findings since we already handled them explicitly via Gemini
        filtered_findings = [f for f in line_findings if f["type"] not in ("NAME", "ADDRESS")]
        
        if filtered_findings:
            line_masked, l_count = apply_masking(line_masked, filtered_findings, mode, purpose)
            total_count += l_count
            for k, v in get_pii_summary(filtered_findings).items():
                total_summary[k] = total_summary.get(k, 0) + v
        
        final_lines.append(line_masked)

    sanitized_text = "\n".join(final_lines)
    with open(sanitized_path, "w", encoding="utf-8") as f:
        f.write(sanitized_text)

    return total_count, total_summary, original_text, sanitized_text


def process_text(
    original_path: str, sanitized_path: str, mode: str = "redact", purpose: str = "general"
) -> Tuple[int, Dict[str, int], str, str]:
    """
    Process plain text / SQL files by masking all PII in the raw text.
    Processes the ENTIRE text block at once, not line-by-line.
    Returns (pii_count, pii_summary, original_text, sanitized_text).
    """
    with open(original_path, "r", encoding="utf-8", errors="replace") as f:
        original_text = f.read()

    findings = detect_all(original_text)
    sanitized_text, total_count = apply_masking(original_text, findings, mode, purpose)
    summary = get_pii_summary(findings)

    with open(sanitized_path, "w", encoding="utf-8") as f:
        f.write(sanitized_text)

    return total_count, summary, original_text, sanitized_text


# ── JSON Processing ───────────────────────────────────────────────────────────

def _walk_and_mask_json(obj: Any, mask_fn) -> Tuple[Any, int, Dict[str, int]]:
    """
    Recursively walk JSON structure, applying mask_fn to all string leaves.
    Returns (masked_obj, total_pii_count, summary).
    """
    total_count = 0
    total_summary: Dict[str, int] = {}

    if isinstance(obj, str):
        findings = detect_all(obj)
        if findings:
            masked, count = mask_fn(obj, findings)
            total_count += count
            for k, v in get_pii_summary(findings).items():
                total_summary[k] = total_summary.get(k, 0) + v
            return masked, total_count, total_summary
        return obj, 0, {}

    elif isinstance(obj, dict):
        result = {}
        for key, value in obj.items():
            masked_val, c, s = _walk_and_mask_json(value, mask_fn)
            result[key] = masked_val
            total_count += c
            for k, v in s.items():
                total_summary[k] = total_summary.get(k, 0) + v
        return result, total_count, total_summary

    elif isinstance(obj, list):
        result = []
        for item in obj:
            masked_item, c, s = _walk_and_mask_json(item, mask_fn)
            result.append(masked_item)
            total_count += c
            for k, v in s.items():
                total_summary[k] = total_summary.get(k, 0) + v
        return result, total_count, total_summary

    else:
        # Numbers, booleans, None — pass through unchanged
        return obj, 0, {}


def process_json(
    original_path: str, sanitized_path: str, mode: str = "redact", purpose: str = "general"
) -> Tuple[int, Dict[str, int], str, str]:
    """
    Process JSON by recursively walking all string values.
    Preserves JSON structure completely.
    Returns (pii_count, pii_summary, original_text, sanitized_text).
    """
    with open(original_path, "r", encoding="utf-8", errors="replace") as f:
        original_text = f.read()

    try:
        data = json.loads(original_text)
    except json.JSONDecodeError:
        # Fall back to plain text processing if not valid JSON
        logger.warning("[FileProcessor] Invalid JSON — falling back to text processing.")
        return process_text(original_path, sanitized_path, mode, purpose)

    def mask_fn(text: str, findings):
        masked, count = apply_masking(text, findings, mode, purpose)
        return masked, count

    masked_data, total_count, summary = _walk_and_mask_json(data, mask_fn)
    sanitized_text = json.dumps(masked_data, ensure_ascii=False, indent=2)

    with open(sanitized_path, "w", encoding="utf-8") as f:
        f.write(sanitized_text)

    return total_count, summary, original_text, sanitized_text


# ── Excel Processing ──────────────────────────────────────────────────────────

def process_excel(
    original_path: str, sanitized_path: str, mode: str = "redact", purpose: str = "general"
) -> Tuple[int, Dict[str, int], str, str]:
    """
    Process Excel (.xlsx/.xls): scan and mask PII in every cell of every sheet.
    Uses .map() (not applymap). Saves sanitized XLSX.
    Returns (pii_count, pii_summary, original_text, sanitized_text).
    """
    from core.detection.regex_engine import COLUMN_NAME_MAP
    from core.masking.strategies import mask

    try:
        sheets: Dict[str, pd.DataFrame] = pd.read_excel(
            original_path, sheet_name=None, dtype=str
        )
    except Exception as e:
        raise RuntimeError(f"Failed to read Excel file: {e}") from e

    original_parts: List[str] = []
    for sheet_name, df in sheets.items():
        original_parts.append(f"=== Sheet: {sheet_name} ===\n{df.fillna('').to_csv(index=False)}")
    full_text = "\n\n".join(original_parts)

    gemini_names = []
    try:
        from core.detection.ai_detector import detect_with_gemini_once
        raw_findings = detect_with_gemini_once(full_text)
        for f in raw_findings:
            if f.get("type") == "NAME" and f.get("value"):
                gemini_names.append(f["value"])
    except Exception:
        pass

    total_count = 0
    total_summary: Dict[str, int] = {}
    sanitized_parts: List[str] = []

    def get_mask_fn(col_name: str):
        mapped_type = COLUMN_NAME_MAP.get(str(col_name).lower(), None)
        
        def mask_cell(cell_value) -> str:
            nonlocal total_count
            if not isinstance(cell_value, str) or not cell_value.strip():
                return cell_value if isinstance(cell_value, str) else str(cell_value) if cell_value is not None else ""
            
            val = cell_value
            if mapped_type:
                orig_val = val
                val = mask(val, mapped_type, purpose)
                if val != orig_val:
                    total_count += 1
                    total_summary[mapped_type] = total_summary.get(mapped_type, 0) + 1

            for name in gemini_names:
                if name in val:
                    c = val.count(name)
                    val = val.replace(name, "[NAME REDACTED]")
                    total_count += c
                    total_summary["NAME"] = total_summary.get("NAME", 0) + c
                    
            findings = detect_all(val)
            for f in findings:
                if f["type"] == "NAME" and f["value"] in val:
                    val = val.replace(f["value"], "[NAME REDACTED]")
                    total_count += 1
                    total_summary["NAME"] = total_summary.get("NAME", 0) + 1
            
            new_findings = detect_all(val)
            if not new_findings:
                return val
                
            final_val, count = apply_masking(val, new_findings, mode, purpose)
            total_count += count
            for k, v in get_pii_summary(new_findings).items():
                total_summary[k] = total_summary.get(k, 0) + v
            return final_val
            
        return mask_cell

    sanitized_sheets: Dict[str, pd.DataFrame] = {}

    for sheet_name, df in sheets.items():
        df_filled = df.fillna("")
        for col in df_filled.columns:
            df_filled[col] = df_filled[col].map(get_mask_fn(col))
        sanitized_parts.append(f"=== Sheet: {sheet_name} ===\n{df_filled.to_csv(index=False)}")
        sanitized_sheets[sheet_name] = df_filled

    # Save sanitized Excel
    with pd.ExcelWriter(sanitized_path, engine="openpyxl") as writer:
        for sheet_name, df_san in sanitized_sheets.items():
            df_san.to_excel(writer, sheet_name=sheet_name, index=False)

    return total_count, total_summary, "\n\n".join(original_parts), "\n\n".join(sanitized_parts)


# ── Main Dispatcher ───────────────────────────────────────────────────────────

def _read_raw_text(path: str, ext: str) -> str:
    """Quick raw-text extraction for Gemini pre-warm. Returns up to 6000 chars."""
    try:
        if ext == ".pdf":
            doc = fitz.open(path)
            text = " ".join(page.get_text() for page in doc)
            doc.close()
            return text[:6000]
        elif ext in (".docx", ".doc"):
            doc = Document(path)
            return "\n".join(p.text for p in doc.paragraphs)[:6000]
        elif ext in (".xlsx", ".xls"):
            sheets = pd.read_excel(path, sheet_name=None, dtype=str)
            parts = [df.fillna("").to_csv(index=False) for df in sheets.values()]
            return "\n".join(parts)[:6000]
        else:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                return f.read(6000)
    except Exception:
        return ""


class EmptyFileError(ValueError):
    """The uploaded file has no content to sanitize."""


def process_file(
    original_path: str,
    original_filename: str,
    mode: str = "redact",
    purpose: str = "general",
) -> Dict[str, Any]:
    """
    Main entry point. Detect file type, process, save sanitized version.
    Makes ONE Gemini API call up-front per file to warm the cache —
    all per-cell/chunk calls are regex-only after that.
    Returns dict with: sanitized_path, pii_count, pii_types (str),
                       original_text, sanitized_text, file_type
    """
    # An empty upload is a bad request, not a processing failure — catch it here
    # so callers get a clear reason instead of a parser error from deep inside
    # pandas ("No columns to parse from file").
    try:
        if os.path.getsize(original_path) == 0:
            raise EmptyFileError(
                f"'{original_filename}' is empty (0 bytes). Upload a file with content."
            )
    except OSError:
        pass

    ext = os.path.splitext(original_filename)[1].lower()
    sanitized_filename = _sanitized_name(original_filename)
    sanitized_path = os.path.join(SANITIZED_DIR, sanitized_filename)

    # Avoid overwrite collisions by adding timestamp suffix
    if os.path.exists(sanitized_path):
        ts = int(time.time())
        base, file_ext = os.path.splitext(sanitized_filename)
        sanitized_path = os.path.join(SANITIZED_DIR, f"{base}_{ts}{file_ext}")
        sanitized_filename = os.path.basename(sanitized_path)

    try:
        # ── ONE Gemini call to warm cache ───────────────────────────────────
        try:
            raw = _read_raw_text(original_path, ext)
            if raw.strip():
                print(f"[FileProcessor] Pre-warming Gemini cache ({len(raw)} chars)")
                detect_all_for_file(raw)   # fills _gemini_cache
        except Exception as _pre_e:
            print(f"[FileProcessor] Pre-warm skipped: {_pre_e}")

        # ── Dispatch to format handlers ───────────────────────────────────
        if ext == ".pdf":
            count, summary, orig_text, san_text = process_pdf(original_path, sanitized_path, mode, purpose)
            file_type = "PDF"

        elif ext in (".docx", ".doc"):
            count, summary, orig_text, san_text = process_docx(original_path, sanitized_path, mode, purpose)
            file_type = "DOCX"

        elif ext == ".csv":
            count, summary, orig_text, san_text = process_csv(original_path, sanitized_path, mode, purpose)
            file_type = "CSV"

        elif ext == ".json":
            count, summary, orig_text, san_text = process_json(original_path, sanitized_path, mode, purpose)
            file_type = "JSON"

        elif ext in (".xlsx", ".xls"):
            count, summary, orig_text, san_text = process_excel(original_path, sanitized_path, mode, purpose)
            file_type = "EXCEL"

        elif ext == ".sql":
            count, summary, orig_text, san_text = process_sql(original_path, sanitized_path, mode, purpose)
            file_type = "SQL"

        else:
            # TXT, and everything else
            count, summary, orig_text, san_text = process_text(original_path, sanitized_path, mode, purpose)
            file_type = ext.lstrip(".").upper() or "TXT"

        pii_types_str = ", ".join(f"{k}({v})" for k, v in summary.items())

        return {
            "sanitized_path": sanitized_path,
            "pii_count": count,
            "pii_types": pii_types_str,
            "pii_summary": summary,
            "original_text": orig_text[:5000],
            "sanitized_text": san_text[:5000],
            "file_type": file_type,
            "status": "done",
        }

    except pd.errors.EmptyDataError as e:
        # A file the parser found nothing in — a bad upload, not a server fault.
        raise EmptyFileError(
            f"'{original_filename}' contains no readable rows or columns."
        ) from e

    except Exception as e:
        import traceback
        traceback.print_exc()
        logger.error(f"[FileProcessor] Error processing {original_filename}: {e}", exc_info=True)
        return {
            "sanitized_path": None,
            "pii_count": 0,
            "pii_types": "",
            "pii_summary": {},
            "original_text": "",
            "sanitized_text": "",
            "file_type": ext.lstrip(".").upper() or "UNKNOWN",
            "status": "error",
            "error": str(e),
        }
