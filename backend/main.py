import os
import shutil
import logging
from typing import Optional
from pathlib import Path

from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, Form, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from dotenv import load_dotenv

# Load .env
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), ".env"))

import database
import auth
import file_processor
from detector import detect_all, calculate_risk_score

# The v1 API — the same routers api.app serves standalone.
from api import store as api_store
from api.bootstrap import ensure_internal_key
from api.routers import (
    audit_log as v1_audit_log,
    jobs as v1_jobs,
    keys as v1_keys,
    modules as v1_modules,
    residual_risk as v1_residual_risk,
    sanitize as v1_sanitize,
)

# ── Logging ───────────────────────────────────────────────────────────────────

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

# ── App setup ─────────────────────────────────────────────────────────────────

app = FastAPI(
    title="PII Sanitizer API",
    description=(
        "HackaMined 2026 - PII Detection & Masking System.\n\n"
        "The `/api/v1` routes are the API-first surface (API-key auth, purpose "
        "scoping, rate limiting, jobs, audit log and the residual-risk audit). "
        "The unprefixed routes are the bundled app's own session-authenticated "
        "endpoints for login and the file library."
    ),
    version="3.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── v1 API routers ────────────────────────────────────────────────────────────

app.include_router(v1_sanitize.router)
app.include_router(v1_residual_risk.router)
app.include_router(v1_jobs.router)
app.include_router(v1_modules.router)
app.include_router(v1_audit_log.router)
app.include_router(v1_keys.router)


# Initialize DB on startup
@app.on_event("startup")
def startup_event():
    database.init_db()
    api_store.init_db()
    os.makedirs(file_processor.ORIGINALS_DIR, exist_ok=True)
    os.makedirs(file_processor.SANITIZED_DIR, exist_ok=True)

    if os.environ.get("PII_SKIP_BOOTSTRAP") != "1":
        raw, record = ensure_internal_key()
        logger.info(
            "[Startup] internal frontend key ready: %s (%s)",
            record.key_id,
            record.key_prefix,
        )
        if raw:
            logger.info(
                "[Startup] wrote the raw key to backend/.internal_api_key and "
                "frontend/.env.local — restart the React dev server to pick it up."
            )

    logger.info("[Startup] PII Sanitizer API ready — v1 docs at /docs")


# ── Pydantic models ───────────────────────────────────────────────────────────

class LoginRequest(BaseModel):
    username: str
    password: str


class ChatMessageRequest(BaseModel):
    message: str


# ── Health ────────────────────────────────────────────────────────────────────

@app.get("/health", tags=["System"])
def health():
    return {"status": "ok", "service": "PII Sanitizer API v2"}


# ── Auth ──────────────────────────────────────────────────────────────────────

@app.post("/auth/login", tags=["Auth"])
def login(request: LoginRequest):
    """Authenticate and receive a JWT token."""
    return auth.authenticate_user(request.username, request.password)


@app.get("/auth/me", tags=["Auth"])
def me(current_user: dict = Depends(auth.get_current_user)):
    """Return current user info."""
    return {
        "user_id": current_user["id"],
        "username": current_user["username"],
        "role": current_user["role"],
    }


# ── File Upload ───────────────────────────────────────────────────────────────

ACCEPTED_EXTENSIONS = {
    ".pdf", ".docx", ".doc", ".csv", ".sql", ".txt", ".json",
    ".xlsx", ".xls",
}

@app.post("/files/upload", tags=["Files"])
async def upload_file(
    file: UploadFile = File(...),
    masking_mode: str = Form("redact"),
    masking_purpose: str = Form("general"),
    current_user: dict = Depends(auth.require_admin),
):
    """
    Admin only: Upload a file for PII detection and masking.
    masking_mode: redact | mask | tokenize
    masking_purpose: general | medical | hr | legal | vendor | research
    Accepted: PDF, DOCX, CSV, SQL, TXT, JSON, XLSX, XLS
    """
    if masking_mode not in ("redact", "mask", "tokenize"):
        raise HTTPException(status_code=400, detail="Invalid masking_mode.")

    original_filename = file.filename or "upload"
    ext = os.path.splitext(original_filename)[1].lower()

    if ext in (".png", ".jpg", ".jpeg"):
        return JSONResponse(status_code=400, content={"error": "Image files are not supported"})

    if ext not in ACCEPTED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file type '{ext}'. Accepted: {', '.join(sorted(ACCEPTED_EXTENSIONS))}",
        )

    safe_name = file_processor._safe_filename(original_filename)

    # Save original
    import time
    ts = int(time.time())
    stored_original_name = f"{ts}_{safe_name}"
    original_path = os.path.join(file_processor.ORIGINALS_DIR, stored_original_name)

    with open(original_path, "wb") as f_out:
        shutil.copyfileobj(file.file, f_out)

    logger.info(f"[Upload] {current_user['username']} uploaded {original_filename}")

    # Process file (detect + mask PII)
    try:
        result = file_processor.process_file(original_path, original_filename, masking_mode, masking_purpose)
    except Exception as exc:
        import traceback
        traceback.print_exc()
        logger.error(f"[Upload] Unhandled error processing {original_filename}: {exc}")
        if os.path.exists(original_path):
            os.remove(original_path)
        raise HTTPException(status_code=500, detail=f"File processing error: {exc}")

    if result["status"] == "error":
        if os.path.exists(original_path):
            os.remove(original_path)
        raise HTTPException(status_code=500, detail=f"Processing failed: {result.get('error', 'Unknown error')}")

    # Calculate risk score from PII summary
    pii_list_for_risk = []
    for pii_type, count in result["pii_summary"].items():
        for _ in range(count):
            pii_list_for_risk.append({"type": pii_type})
    risk = calculate_risk_score(pii_list_for_risk)

    # Insert file record
    file_id = database.insert_file(
        original_filename=original_filename,
        original_path=original_path,
        sanitized_path=result["sanitized_path"],
        uploaded_by=current_user["id"],
        uploaded_by_username=current_user["username"],
        pii_count=result["pii_count"],
        pii_types=result["pii_types"],
        masking_mode=masking_mode,
        file_type=result["file_type"],
        status=result["status"],
        risk_score=risk["score"],
        risk_level=risk["level"],
        masking_purpose=masking_purpose,
    )

    # Audit log
    database.log_audit(
        user_id=current_user["id"],
        username=current_user["username"],
        action="UPLOAD",
        filename=original_filename,
        details=f"Detected {result['pii_count']} PII items. Mode={masking_mode}. Purpose={masking_purpose}. Risk={risk['level']}({risk['score']}). Types: {result['pii_types']}",
    )

    return {
        "message": "File processed successfully",
        "file_id": file_id,
        "pii_count": result["pii_count"],
        "pii_types": result["pii_summary"],
        "file_type": result["file_type"],
        "original_preview": result["original_text"],
        "sanitized_preview": result["sanitized_text"],
        "masking_mode": masking_mode,
        "masking_purpose": masking_purpose,
        "risk_score": risk["score"],
        "risk_level": risk["level"],
    }


# ── File List ─────────────────────────────────────────────────────────────────

@app.get("/files/list", tags=["Files"])
def list_files(current_user: dict = Depends(auth.get_current_user)):
    """
    List uploaded files.
    Admin: sees all details including original path.
    Standard user: sees sanitized info only.
    """
    files = database.get_all_files()
    result = []

    for f in files:
        entry = {
            "id": f["id"],
            "original_filename": f["original_filename"],
            "file_type": f["file_type"],
            "pii_count": f["pii_count"],
            "pii_types": f["pii_types"],
            "masking_mode": f["masking_mode"],
            "uploaded_by": f["uploaded_by_username"],
            "upload_time": f["upload_time"],
            "status": f["status"],
            "risk_score": f.get("risk_score", 0),
            "risk_level": f.get("risk_level", "LOW"),
            "masking_purpose": f.get("masking_purpose", "general"),
        }
        if current_user["role"] == "admin":
            entry["has_original"] = bool(f["original_path"])
        result.append(entry)

    database.log_audit(
        user_id=current_user["id"],
        username=current_user["username"],
        action="VIEW_FILE_LIST",
        details=f"Listed {len(result)} files",
    )
    return result


# ── Download Sanitized ────────────────────────────────────────────────────────

@app.get("/files/download/{file_id}", tags=["Files"])
def download_sanitized(
    file_id: int,
    current_user: dict = Depends(auth.get_current_user),
):
    """Download the sanitized (PII-free) version of a file."""
    file_record = database.get_file_by_id(file_id)
    if not file_record:
        raise HTTPException(status_code=404, detail="File not found.")

    sanitized_path = file_record.get("sanitized_path")
    if not sanitized_path or not os.path.exists(sanitized_path):
        raise HTTPException(status_code=404, detail="Sanitized file not found.")

    database.log_audit(
        user_id=current_user["id"],
        username=current_user["username"],
        action="DOWNLOAD_SANITIZED",
        filename=file_record["original_filename"],
        details=f"Downloaded sanitized version of file_id={file_id}",
    )

    return FileResponse(
        path=sanitized_path,
        filename=f"sanitized_{file_record['original_filename']}",
        media_type="application/octet-stream",
    )


# ── Download/View Original (Admin only) ──────────────────────────────────────

@app.get("/files/original/{file_id}", tags=["Files"])
def download_original(
    file_id: int,
    current_user: dict = Depends(auth.require_admin),
):
    """Admin only: Download the original (un-sanitized) file."""
    file_record = database.get_file_by_id(file_id)
    if not file_record:
        raise HTTPException(status_code=404, detail="File not found.")

    original_path = file_record.get("original_path")
    if not original_path or not os.path.exists(original_path):
        raise HTTPException(status_code=404, detail="Original file not found.")

    database.log_audit(
        user_id=current_user["id"],
        username=current_user["username"],
        action="DOWNLOAD_ORIGINAL",
        filename=file_record["original_filename"],
        details=f"Admin downloaded original file_id={file_id}",
    )

    return FileResponse(
        path=original_path,
        filename=f"original_{file_record['original_filename']}",
        media_type="application/octet-stream",
    )


# ── Text Preview (for side-by-side viewer) ───────────────────────────────────

@app.get("/files/preview/{file_id}", tags=["Files"])
def preview_original_text(
    file_id: int,
    current_user: dict = Depends(auth.require_admin),
):
    """Admin only: Get original file text content for the side-by-side viewer."""
    file_record = database.get_file_by_id(file_id)
    if not file_record:
        raise HTTPException(status_code=404, detail="File not found.")

    original_path = file_record.get("original_path")
    if not original_path or not os.path.exists(original_path):
        raise HTTPException(status_code=404, detail="Original file not found on disk.")

    try:
        text = _extract_text_for_preview(original_path, file_record["file_type"])
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Could not read file: {e}")

    return {"text": text[:8000], "file_type": file_record["file_type"]}


@app.get("/files/sanitized-preview/{file_id}", tags=["Files"])
def preview_sanitized_text(
    file_id: int,
    current_user: dict = Depends(auth.get_current_user),
):
    """Get sanitized file text content for preview."""
    file_record = database.get_file_by_id(file_id)
    if not file_record:
        raise HTTPException(status_code=404, detail="File not found.")

    sanitized_path = file_record.get("sanitized_path")
    if not sanitized_path or not os.path.exists(sanitized_path):
        raise HTTPException(status_code=404, detail="Sanitized file not found.")

    try:
        text = _extract_text_for_preview(sanitized_path, file_record["file_type"])
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Could not read file: {e}")

    database.log_audit(
        user_id=current_user["id"],
        username=current_user["username"],
        action="VIEW_SANITIZED",
        filename=file_record["original_filename"],
        details=f"Viewed sanitized preview of file_id={file_id}",
    )

    return {"text": text[:8000], "file_type": file_record["file_type"]}


# ── Heatmap Endpoint ──────────────────────────────────────────────────────────

@app.get("/files/heatmap/{file_id}", tags=["Files"])
def get_pii_heatmap(
    file_id: int,
    current_user: dict = Depends(auth.get_current_user),
):
    """
    Return PII density heatmap data for a file.
    Splits original text into 150-char chunks, counts PII per chunk.
    Returns: [{chunk_index, text, pii_count, level}]
    Levels: 0=none, 1-2=low, 3-4=medium, 5+=high
    """
    file_record = database.get_file_by_id(file_id)
    if not file_record:
        raise HTTPException(status_code=404, detail="File not found.")

    original_path = file_record.get("original_path")
    if not original_path or not os.path.exists(original_path):
        raise HTTPException(status_code=404, detail="Original file not available for heatmap.")

    try:
        text = _extract_text_for_preview(original_path, file_record["file_type"])
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Could not read file: {e}")

    CHUNK_SIZE = 150
    chunks = []
    for i in range(0, len(text), CHUNK_SIZE):
        chunk_text = text[i: i + CHUNK_SIZE]
        findings = detect_all(chunk_text)
        pii_count = len(findings)

        if pii_count == 0:
            level = "none"
        elif pii_count <= 2:
            level = "low"
        elif pii_count <= 4:
            level = "medium"
        else:
            level = "high"

        chunks.append({
            "chunk_index": i // CHUNK_SIZE,
            "text": chunk_text,
            "pii_count": pii_count,
            "level": level,
        })

    return {"file_id": file_id, "chunks": chunks, "total_chunks": len(chunks)}


def _extract_text_for_preview(path: str, file_type: str) -> str:
    """Extract raw text from a file for preview, based on type."""
    ft = file_type.upper()
    if ft == "PDF":
        import fitz as _fitz
        doc = _fitz.open(path)
        text = "\n\n".join(page.get_text() for page in doc)
        doc.close()
        return text
    elif ft == "DOCX":
        from docx import Document as _Doc
        doc = _Doc(path)
        return "\n".join(p.text for p in doc.paragraphs)
    elif ft == "EXCEL":
        sheets = __import__("pandas").read_excel(path, sheet_name=None, dtype=str)
        parts = []
        for name, df in sheets.items():
            parts.append(f"=== Sheet: {name} ===\n{df.fillna('').to_csv(index=False)}")
        return "\n\n".join(parts)
    else:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()


# ── AI Chat Assistant ──────────────────────────────────────────────────────────

def _rule_based_response(msg: str, files: list, audit_logs: list, user: dict) -> str:
    """
    Smart rule-based fallback when Gemini is unavailable.
    Answers common questions using real DB data.
    """
    q = msg.lower().strip()
    total_files = len(files)
    total_pii = sum(f.get("pii_count", 0) for f in files)

    # Sort helpers
    by_risk  = sorted(files, key=lambda f: f.get("risk_score", 0), reverse=True)
    by_pii   = sorted(files, key=lambda f: f.get("pii_count", 0), reverse=True)
    critical = [f for f in files if f.get("risk_level") == "CRITICAL"]
    high     = [f for f in files if f.get("risk_level") == "HIGH"]

    # -- highest risk / most dangerous ----------------------------------------
    if any(k in q for k in ["highest risk", "most dangerous", "riskiest", "critical", "top risk"]):
        if not files:
            return "No files have been uploaded yet."
        top = by_risk[0]
        return (
            f"**{top['original_filename']}** has the highest risk — "
            f"{top.get('risk_level','?')} (score {top.get('risk_score','?')}) "
            f"with {top['pii_count']} PII items detected ({top.get('pii_types','')})."
        )

    # -- lowest risk / least dangerous ----------------------------------------
    if any(k in q for k in ["lowest risk", "least risk", "safest", "least dangerous"]):
        if not files:
            return "No files have been uploaded yet."
        bottom = by_risk[-1]
        return (
            f"**{bottom['original_filename']}** has the lowest risk — "
            f"{bottom.get('risk_level','?')} (score {bottom.get('risk_score','?')}) "
            f"with {bottom['pii_count']} PII items detected."
        )

    # -- how many files --------------------------------------------------------
    if any(k in q for k in ["how many files", "total files", "number of files", "files uploaded"]):
        today = __import__("datetime").date.today().isoformat()
        today_files = [f for f in files if (f.get("upload_time") or "").startswith(today)]
        return (
            f"There are **{total_files}** total files in the system "
            f"({len(today_files)} uploaded today), "
            f"with a combined **{total_pii}** PII items detected."
        )

    # -- most PII --------------------------------------------------------------
    if any(k in q for k in ["most pii", "most sensitive", "highest pii"]):
        if not files:
            return "No files uploaded yet."
        top = by_pii[0]
        return (
            f"**{top['original_filename']}** has the most PII — "
            f"**{top['pii_count']}** items ({top.get('pii_types','')})."
        )

    # -- safe to share ---------------------------------------------------------
    if any(k in q for k in ["safe to share", "can i share", "external", "send externally"]):
        # Check if a specific filename is mentioned
        matched = next((f for f in files if f["original_filename"].lower() in q), None)
        if matched:
            level = matched.get("risk_level", "UNKNOWN")
            if level in ("HIGH", "CRITICAL"):
                return (
                    f"⚠️ **{matched['original_filename']}** is **NOT safe** to share externally — "
                    f"it has {matched['pii_count']} PII items ({matched.get('pii_types','')}) "
                    f"and a {level} risk level. Use the sanitized version."
                )
            else:
                return (
                    f"✅ The sanitized version of **{matched['original_filename']}** "
                    f"is safe to share ({level} risk, {matched['pii_count']} PII removed)."
                )
        return (
            "Always share the **sanitized version** of files — never the original. "
            "Files with CRITICAL or HIGH risk scores contain sensitive PII like Aadhaar, PAN, or bank accounts."
        )

    # -- what is PII -----------------------------------------------------------
    if any(k in q for k in ["what is pii", "what's pii", "define pii", "pii mean"]):
        return (
            "**PII** (Personally Identifiable Information) is any data that can identify a person — "
            "examples include Aadhaar numbers, PAN cards, phone numbers, email addresses, "
            "bank account numbers, credit card numbers, and dates of birth."
        )

    # -- masking mode ----------------------------------------------------------
    if any(k in q for k in ["mask", "redact", "tokenize", "masking mode", "which mode"]):
        return (
            "**Redact** completely removes PII (best for external sharing). "
            "**Mask** hides sensitive parts but preserves format (e.g. XXXX XXXX 5678) — good for internal use. "
            "**Tokenize** replaces PII with reversible tokens for data pipelines."
        )

    # -- risk score explanation ------------------------------------------------
    if any(k in q for k in ["risk score", "risk level", "what is risk"]):
        return (
            "Risk scores are calculated from PII weights: Aadhaar/PAN/Bank (20-25 pts each), "
            "Phone/Email (10 pts each), DOB (8 pts), PIN (5 pts). "
            "LOW ≤30 · MEDIUM ≤60 · HIGH ≤85 · CRITICAL >85."
        )

    # -- audit / recent activity -----------------------------------------------
    if any(k in q for k in ["recent activity", "audit", "who uploaded", "last upload", "latest"]):
        if not audit_logs:
            return "No audit activity recorded yet."
        recent = audit_logs[:3]
        lines = [f"• {a.get('username')} — {a.get('action')} on {a.get('filename')} ({(a.get('timestamp') or '')[:16]})"
                 for a in recent]
        return "Recent activity:\n" + "\n".join(lines)

    # -- summary / overview ---------------------------------------------------
    if any(k in q for k in ["summary", "overview", "status", "how are we doing", "report"]):
        crit_count = len(critical)
        high_count = len(high)
        return (
            f"📊 **System Summary**: {total_files} files processed, {total_pii} PII items detected. "
            f"{crit_count} CRITICAL and {high_count} HIGH risk files require attention. "
            f"All originals are stored securely; only sanitized versions are shared with standard users."
        )

    # -- hello / greet ---------------------------------------------------------
    if any(k in q for k in ["hi", "hello", "hey", "help", "what can you"]):
        return (
            "Hi! I'm your PII Security Assistant 🛡️ I can answer questions like:\n"
            "• *Which file has the highest risk?*\n"
            "• *How many files were uploaded today?*\n"
            "• *What is the difference between redact and mask?*\n"
            "• *Is it safe to share [filename] externally?*"
        )

    # -- generic fallback ------------------------------------------------------
    if total_files > 0:
        top = by_risk[0]
        return (
            f"I currently track **{total_files} files** with **{total_pii} total PII items**. "
            f"The highest risk file is **{top['original_filename']}** "
            f"({top.get('risk_level','?')} risk, score {top.get('risk_score','?')}). "
            f"Ask me about specific files, risk scores, or masking modes!"
        )
    return (
        "No files have been uploaded yet. Once files are processed, "
        "I can answer questions about risk, PII counts, and data safety."
    )


@app.post("/chat/message", tags=["Chat"])
def chat_message(
    body: ChatMessageRequest,
    current_user: dict = Depends(auth.get_current_user),
):
    """
    PII Security Assistant.
    Tries Gemini first; falls back to smart rule-based answers using real DB data.
    """
    # ── Fetch DB context ──────────────────────────────────────────────────────
    try:
        all_files = database.get_all_files()
    except Exception:
        all_files = []

    try:
        audit_logs = database.get_audit_logs(limit=20)
    except Exception:
        audit_logs = []

    # ── Try Gemini first ─────────────────────────────────────────────────────
    api_key = os.getenv("GEMINI_API_KEY", "")
    if api_key and api_key not in ("your_key_here", ""):
        try:
            import google.generativeai as genai

            # ── 1. Fetch ALL files and build explicit context ──────────────
            context = "FILES IN SYSTEM:\n"
            for file in all_files:
                context += f"- {file['original_filename']}: "
                context += f"PII count={file['pii_count']}, "
                context += f"risk_score={file.get('risk_score', 0)}, "
                context += f"risk_level={file.get('risk_level', 'UNKNOWN')}, "
                context += f"masking_purpose={file.get('masking_purpose', 'general')}, "
                context += f"uploaded_by={file.get('uploaded_by_username', file.get('uploaded_by'))}, "
                context += f"upload_time={(file.get('upload_time') or '')[:10]}\n"

            # ── 2. Add today's date ──────────────────────────────────────────
            from datetime import datetime
            context += f"\nToday's date: {datetime.now().strftime('%d %B %Y')}\n"

            # ── 3. Add audit and user context ────────────────────────────────
            audit_lines = [
                f"- {a.get('username')} did {a.get('action')} on {a.get('filename')}"
                for a in audit_logs[:8]
            ]
            context += "\nRECENT AUDIT:\n" + ("\n".join(audit_lines) or "None")
            context += f"\n\nCURRENT USER: {current_user['username']} (role={current_user['role']})"

            # ── 4. Print context for debugging ───────────────────────────────
            print("\n" + "="*50)
            print("[Chatbot Debug Context]:\n" + context)
            print("="*50 + "\n")

            full_prompt = (
                "You are a PII Security Assistant for a data sanitization platform. "
                "Answer based on the real data below. Be concise (≤3 sentences). "
                "Focus on data security and privacy. If asked about the lowest/least or highest risk, compare the 'risk_score' values.\n\n"
                + context
                + f"\n\nUser question: {body.message}"
            )
            genai.configure(api_key=api_key)
            model = genai.GenerativeModel("gemini-1.5-flash")
            response = model.generate_content(full_prompt)
            return {"response": response.text.strip()}

        except Exception as e:
            logger.warning(f"[Chat] Gemini unavailable ({type(e).__name__}), using rule-based fallback.")

    # ── Smart rule-based fallback (works without any AI credits) ─────────────
    response = _rule_based_response(body.message, all_files, audit_logs, current_user)
    return {"response": response}


# ── Audit Logs (Admin only) ───────────────────────────────────────────────────

@app.get("/audit/logs", tags=["Audit"])
def get_audit_logs(
    limit: int = 100,
    current_user: dict = Depends(auth.require_admin),
):
    """Admin only: Get audit log entries."""
    logs = database.get_audit_logs(limit=limit)
    return logs


# ── User management (Admin only) ─────────────────────────────────────────────

@app.get("/admin/users", tags=["Admin"])
def list_users(current_user: dict = Depends(auth.require_admin)):
    return database.get_all_users()


@app.delete("/admin/clear-all", tags=["Admin"])
async def clear_all_data(current_user: dict = Depends(auth.require_admin)):
    try:
        # Delete all files from disk
        import shutil
        import file_processor
        uploads_dir = file_processor.ORIGINALS_DIR
        sanitized_dir = file_processor.SANITIZED_DIR
        if os.path.exists(uploads_dir):
            shutil.rmtree(uploads_dir)
            os.makedirs(uploads_dir, exist_ok=True)
        if os.path.exists(sanitized_dir):
            shutil.rmtree(sanitized_dir)
            os.makedirs(sanitized_dir, exist_ok=True)
        
        # Clear database tables
        db = database.get_db()
        db.execute("DELETE FROM files")
        db.execute("DELETE FROM audit_logs")
        db.commit()
        
        return {"message": "All data cleared successfully"}
    except Exception as e:
        logger.error(f"Error clearing data: {e}")
        raise HTTPException(status_code=500, detail=str(e))
