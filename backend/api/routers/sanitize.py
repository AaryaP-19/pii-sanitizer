"""POST /api/v1/sanitize/text and /api/v1/sanitize/file."""

import logging
import os
import shutil
import tempfile
import uuid
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status

from core.files.processors import EmptyFileError
from core.k_anonymity import UnsupportedTabularFormat, audit_file
from core.k_anonymity.diversity import DEFAULT_L_TARGET, SensitiveColumnMissing
from core.k_anonymity.tabular import SUPPORTED_EXTENSIONS
from core.sanitizer import VALID_MODES, sanitize, sanitize_file

from .. import audit as audit_log
from .. import library, store
from ..deps import ApiKeyContext, verify_api_key
from ..schemas import RiskSummary, SanitizeResponse, SanitizeTextRequest

logger = logging.getLogger("pii.api.sanitize")

router = APIRouter(prefix="/api/v1/sanitize", tags=["Sanitize"])

ACCEPTED_EXTENSIONS = {
    ".pdf", ".docx", ".doc", ".csv", ".sql", ".txt", ".json", ".xlsx", ".xls",
}

#: Uploads are processed in memory, so cap them rather than letting a huge file
#: take the process down. Override with PII_MAX_UPLOAD_MB.
MAX_UPLOAD_BYTES = int(os.environ.get("PII_MAX_UPLOAD_MB", "25")) * 1024 * 1024


def _save_upload(upload: UploadFile, destination: str) -> int:
    """Stream an upload to disk, refusing anything over the size cap.

    Copying in chunks means an oversized file is rejected partway rather than
    after the whole thing is already in memory.
    """
    written = 0
    with open(destination, "wb") as handle:
        while True:
            chunk = upload.file.read(1024 * 1024)
            if not chunk:
                break
            written += len(chunk)
            if written > MAX_UPLOAD_BYTES:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail=(
                        f"File is larger than the "
                        f"{MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit."
                    ),
                )
            handle.write(chunk)
    return written


def _validate_mode(mode: str) -> str:
    if mode not in VALID_MODES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid mode '{mode}'. Valid modes: {', '.join(VALID_MODES)}",
        )
    return mode


@router.post(
    "/text",
    response_model=SanitizeResponse,
    summary="Detect and mask PII in a block of text",
)
def sanitize_text(
    request: SanitizeTextRequest,
    context: ApiKeyContext = Depends(verify_api_key),
) -> SanitizeResponse:
    """Run the regex + contextual detectors over text and mask what they find.

    The key's ``allowed_modules`` are enforced by ``verify_api_key``.
    """
    _validate_mode(request.mode)
    context.require_module(request.purpose)

    job_id = "job_" + uuid.uuid4().hex[:16]
    store.insert_job(
        job_id, context.key_id, context.org_id, "sanitize_text",
        purpose=request.purpose, mode=request.mode,
    )

    try:
        result = sanitize(request.text, purpose=request.purpose, mode=request.mode)
    except ValueError as exc:
        store.fail_job(job_id, str(exc))
        audit_log.record_event(
            action="SANITIZE_TEXT", endpoint="/api/v1/sanitize/text",
            key_id=context.key_id, org_id=context.org_id,
            purpose_module=request.purpose, mode=request.mode, job_id=job_id,
            status_code=400, outcome="invalid_request",
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except Exception as exc:
        logger.exception("[Sanitize] text job %s failed", job_id)
        store.fail_job(job_id, str(exc))
        audit_log.record_event(
            action="SANITIZE_TEXT", endpoint="/api/v1/sanitize/text",
            key_id=context.key_id, org_id=context.org_id,
            purpose_module=request.purpose, mode=request.mode, job_id=job_id,
            status_code=500, outcome="error",
        )
        raise HTTPException(status_code=500, detail="Sanitization failed.")

    # The job record keeps counts and scores only, never the text itself.
    store.complete_job(job_id, result.to_dict(include_text=False))
    audit_log.record_event(
        action="SANITIZE_TEXT", endpoint="/api/v1/sanitize/text",
        key_id=context.key_id, org_id=context.org_id,
        purpose_module=request.purpose, mode=request.mode, job_id=job_id,
        entity_counts=result.entity_counts,
        risk_score=result.risk.score, risk_level=result.risk.level,
        detail={"chars": len(request.text)},
    )

    return SanitizeResponse(
        job_id=job_id,
        status=result.status,
        purpose=result.purpose,
        mode=result.mode,
        file_type=result.file_type,
        pii_count=result.pii_count,
        detected_count=result.detected_count,
        exempt_count=max(0, result.detected_count - result.pii_count),
        entity_types=result.entity_types,
        entity_counts=result.entity_counts,
        risk=RiskSummary(score=result.risk.score, level=result.risk.level),
        sanitized_text=result.sanitized_text if request.return_text else None,
    )


@router.post(
    "/file",
    response_model=SanitizeResponse,
    summary="Detect and mask PII in an uploaded file",
)
async def sanitize_file_endpoint(
    file: UploadFile = File(..., description="PDF, DOCX, CSV, SQL, TXT, JSON, XLSX or XLS"),
    purpose: str = Form("general"),
    mode: str = Form("redact"),
    run_residual_risk: bool = Form(
        False, description="Also run the k-anonymity audit (tabular files only)."
    ),
    k_target: int = Form(0, description="Target k; 0 uses the purpose module's minimum."),
    sensitive_column: Optional[str] = Form(
        None,
        description=(
            "Optional column holding the sensitive attribute (e.g. diagnosis). "
            "When given, the residual-risk check also measures l-diversity."
        ),
    ),
    l_target: int = Form(
        DEFAULT_L_TARGET, description="Minimum distinct sensitive values per group."
    ),
    library_username: str = Form(
        "",
        description=(
            "Optional: also index the result in the bundled app's file library "
            "under this user, so it shows up in the dashboard listing."
        ),
    ),
    context: ApiKeyContext = Depends(verify_api_key),
) -> SanitizeResponse:
    """Mask an uploaded file and, optionally, audit the residual re-identification risk.

    The purpose module is checked here rather than in the dependency because a
    multipart body is only readable once the form has been parsed.
    """
    _validate_mode(mode)
    context.require_module(purpose)

    original_filename = file.filename or "upload"
    ext = os.path.splitext(original_filename)[1].lower()
    if ext not in ACCEPTED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Unsupported file type '{ext}'. "
                f"Accepted: {', '.join(sorted(ACCEPTED_EXTENSIONS))}"
            ),
        )

    job_id = "job_" + uuid.uuid4().hex[:16]
    store.insert_job(
        job_id, context.key_id, context.org_id, "sanitize_file",
        purpose=purpose, mode=mode,
    )

    tmp_dir = tempfile.mkdtemp(prefix="pii_api_")
    tmp_path = os.path.join(tmp_dir, os.path.basename(original_filename))

    try:
        written = _save_upload(file, tmp_path)
        if written == 0:
            raise EmptyFileError(
                f"'{original_filename}' is empty (0 bytes). Upload a file with content."
            )

        result = sanitize_file(
            tmp_path, original_filename, purpose=purpose, mode=mode
        )
        if result.status == "error":
            raise RuntimeError(result.error or "processing failed")

        if library_username.strip():
            retained = library.keep_original(tmp_path, original_filename)
            library.register(
                username=library_username.strip(),
                original_path=retained or tmp_path,
                original_filename=original_filename,
                sanitized_path=result.sanitized_path,
                pii_count=result.pii_count,
                pii_types=", ".join(
                    f"{k}({v})" for k, v in result.entity_counts.items()
                ),
                mode=mode,
                purpose=purpose,
                file_type=result.file_type,
                risk_score=result.risk.score,
                risk_level=result.risk.level,
            )

        residual = None
        if run_residual_risk and result.sanitized_path:
            residual = _residual_report(
                result.sanitized_path, purpose, k_target,
                sensitive_column=sensitive_column, l_target=l_target,
            )

        payload = result.to_dict(include_text=False)
        if residual:
            payload["residual_risk"] = residual
        store.complete_job(job_id, payload)

        audit_log.record_event(
            action="SANITIZE_FILE", endpoint="/api/v1/sanitize/file",
            key_id=context.key_id, org_id=context.org_id,
            purpose_module=purpose, mode=mode, job_id=job_id,
            entity_counts=result.entity_counts,
            risk_score=result.risk.score, risk_level=result.risk.level,
            k_before=residual["before"]["k"] if residual else None,
            k_after=residual["after"]["k"] if residual else None,
            k_target=residual["k_target"] if residual else None,
            rows_flagged=residual["before"]["rows_below_target"] if residual else None,
            detail={"file_type": result.file_type},
        )

        sanitized_name = (
            os.path.basename(result.sanitized_path) if result.sanitized_path else None
        )
        return SanitizeResponse(
            job_id=job_id,
            status=result.status,
            purpose=result.purpose,
            mode=result.mode,
            file_type=result.file_type,
            pii_count=result.pii_count,
            detected_count=result.detected_count,
            exempt_count=max(0, result.detected_count - result.pii_count),
            entity_types=result.entity_types,
            entity_counts=result.entity_counts,
            risk=RiskSummary(score=result.risk.score, level=result.risk.level),
            sanitized_text=result.sanitized_text,
            sanitized_filename=sanitized_name,
            download_path=result.sanitized_path,
            residual_risk=residual,
        )

    except HTTPException:
        store.fail_job(job_id, "rejected")
        raise
    except (EmptyFileError, UnsupportedTabularFormat, ValueError) as exc:
        # The upload itself was unusable — tell the caller what to fix.
        store.fail_job(job_id, str(exc))
        audit_log.record_event(
            action="SANITIZE_FILE", endpoint="/api/v1/sanitize/file",
            key_id=context.key_id, org_id=context.org_id,
            purpose_module=purpose, mode=mode, job_id=job_id,
            status_code=400, outcome="invalid_request",
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except Exception as exc:
        logger.exception("[Sanitize] file job %s failed", job_id)
        store.fail_job(job_id, str(exc))
        audit_log.record_event(
            action="SANITIZE_FILE", endpoint="/api/v1/sanitize/file",
            key_id=context.key_id, org_id=context.org_id,
            purpose_module=purpose, mode=mode, job_id=job_id,
            status_code=500, outcome="error",
        )
        raise HTTPException(status_code=500, detail=f"File processing failed: {exc}")
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _residual_report(
    sanitized_path: str,
    purpose: str,
    k_target: int,
    sensitive_column: Optional[str] = None,
    l_target: int = DEFAULT_L_TARGET,
):
    """Run the residual-risk audit on the masked output, if it is tabular.

    Same core call the dedicated /audit/residual-risk endpoint makes, so both
    entry points produce the same report for the same inputs. Naming a
    sensitive column additionally checks l-diversity.
    """
    ext = os.path.splitext(sanitized_path)[1].lower()
    if ext not in SUPPORTED_EXTENSIONS:
        return None

    from core.masking.purposes import min_k_for_purpose

    target = k_target if k_target and k_target > 0 else min_k_for_purpose(purpose)
    column = (sensitive_column or "").strip() or None
    missing_column = False

    try:
        report = audit_file(
            sanitized_path,
            k_target=target,
            sensitive_column=column,
            l_target=l_target,
        )
    except SensitiveColumnMissing as exc:
        # Masking already succeeded and the output is on disk — failing the
        # whole request would throw that away. Fall back to the k-only audit
        # and say plainly that diversity was not checked, so the absent
        # diversity panel is explained rather than silently missing.
        logger.info("[Sanitize] diversity skipped: %s", exc)
        missing_column = True
        try:
            report = audit_file(sanitized_path, k_target=target)
        except (UnsupportedTabularFormat, ValueError) as inner:
            logger.info("[Sanitize] residual-risk skipped: %s", inner)
            return None
    except (UnsupportedTabularFormat, ValueError) as exc:
        logger.info("[Sanitize] residual-risk skipped: %s", exc)
        return None

    payload = report.to_dict()
    payload["module_min_k"] = min_k_for_purpose(purpose)
    # Matches the audit endpoint exactly: meeting the module's k floor is not
    # enough if the audit could not reach its own target.
    payload["meets_module_threshold"] = (
        report.final_k >= payload["module_min_k"] and report.target_met
    )
    if missing_column:
        payload["notes"] = list(payload.get("notes", [])) + [
            f"Sensitive column '{column}' is not present in the masked output, "
            "so l-diversity was not checked. Only k-anonymity is reported."
        ]
    return payload
