"""POST /api/v1/audit/residual-risk.

Runs the k-anonymity module on an already-masked table and returns the
before/after report, checked against the calling key's purpose-module minimum k.

Accepts either an uploaded masked file (multipart) or rows inline (JSON).
"""

import logging
import os
import shutil
import tempfile
import uuid
from typing import List, Optional

import pandas as pd
from pydantic import Field
from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Request,
    UploadFile,
    status,
)

from core.k_anonymity import UnsupportedTabularFormat, audit_dataframe, audit_file
from core.k_anonymity.diversity import DEFAULT_L_TARGET, SensitiveColumnMissing
from core.masking.purposes import min_k_for_purpose

from .. import audit as audit_log
from .. import store
from .sanitize import _save_upload
from ..deps import ApiKeyContext, verify_api_key
from ..schemas import ResidualRiskRequest, ResidualRiskResponse


class ResidualRiskRequestWithDiversity(ResidualRiskRequest):
    """Inline-rows request, plus the optional l-diversity parameters.

    Declared here rather than in api/schemas.py so the shared schema module is
    left alone; the fields are additive and the endpoint stays backward
    compatible when they are omitted.
    """

    sensitive_column: Optional[str] = Field(
        None,
        description=(
            "Column holding the sensitive attribute (e.g. diagnosis). When "
            "given, the audit also checks l-diversity. Never guessed."
        ),
    )
    l_target: int = Field(
        DEFAULT_L_TARGET,
        ge=1,
        description="Minimum distinct sensitive values required per group.",
    )

logger = logging.getLogger("pii.api.residual_risk")

router = APIRouter(prefix="/api/v1/audit", tags=["Residual Risk"])


def _parse_quasi_identifiers(raw: Optional[str]) -> Optional[List[str]]:
    """Accept a comma-separated form field for the quasi-identifier columns."""
    if not raw or not raw.strip():
        return None
    columns = [c.strip() for c in raw.split(",") if c.strip()]
    return columns or None


def _respond(
    context: ApiKeyContext,
    purpose: str,
    report,
    job_id: str,
    source: str,
) -> ResidualRiskResponse:
    """Score the report against the key's module threshold, audit it, return it."""
    module_min_k = min_k_for_purpose(purpose)
    meets = report.final_k >= module_min_k and report.target_met

    payload = report.to_dict()
    payload["module_min_k"] = module_min_k
    payload["meets_module_threshold"] = meets

    store.complete_job(job_id, _job_summary(payload))
    audit_log.record_event(
        action="RESIDUAL_RISK",
        endpoint="/api/v1/audit/residual-risk",
        key_id=context.key_id,
        org_id=context.org_id,
        purpose_module=purpose,
        job_id=job_id,
        k_before=report.original_k,
        k_after=report.final_k,
        k_target=report.k_target,
        rows_flagged=len(report.original_risky_rows),
        outcome="ok" if meets else "below_module_threshold",
        # Column names and counts only — no row contents, no cell values.
        detail={
            "source": source,
            "row_count": report.row_count,
            "quasi_identifiers": report.quasi_identifiers,
            "columns_generalized": payload["columns_generalized"],
            "module_min_k": module_min_k,
            "suppressed_rows": report.suppressed_rows,
            "utility_loss": payload["utility_loss"],
        },
    )

    return ResidualRiskResponse(
        job_id=job_id,
        purpose=purpose,
        k_target=report.k_target,
        module_min_k=module_min_k,
        meets_module_threshold=meets,
        report=payload,
    )


def _job_summary(payload: dict) -> dict:
    """Keep the job record to aggregate numbers — no flagged-row detail."""
    return {
        "filename": payload["filename"],
        "row_count": payload["row_count"],
        "quasi_identifiers": payload["quasi_identifiers"],
        "k_target": payload["k_target"],
        "original_k": payload["before"]["k"],
        "final_k": payload["after"]["k"],
        "rows_below_target_before": payload["before"]["rows_below_target"],
        "rows_below_target_after": payload["after"]["rows_below_target"],
        "columns_generalized": payload["columns_generalized"],
        "utility_loss": payload["utility_loss"],
        "suppressed_rows": payload["suppressed_rows"],
        "module_min_k": payload["module_min_k"],
        "meets_module_threshold": payload["meets_module_threshold"],
        "target_met": payload["target_met"],
    }


@router.post(
    "/residual-risk",
    response_model=ResidualRiskResponse,
    summary="Measure and reduce residual re-identification risk on masked tabular data",
)
async def residual_risk(
    request: Request,
    file: Optional[UploadFile] = File(
        None, description="An already-masked CSV, XLSX or SQL export."
    ),
    purpose: str = Form("general"),
    quasi_identifiers: Optional[str] = Form(
        None, description="Comma-separated quasi-identifier columns; auto-detected when omitted."
    ),
    k_target: int = Form(0, description="Target k; 0 uses the purpose module's minimum."),
    generalize: bool = Form(True),
    sensitive_column: Optional[str] = Form(
        None,
        description=(
            "Column holding the sensitive attribute (e.g. diagnosis). When "
            "given, the audit also checks l-diversity."
        ),
    ),
    l_target: int = Form(
        DEFAULT_L_TARGET, description="Minimum distinct sensitive values per group."
    ),
    context: ApiKeyContext = Depends(verify_api_key),
) -> ResidualRiskResponse:
    """Audit an already-masked table: how identifiable are its rows still?

    Masking is not re-run and is not modified — this reads the masked output
    and reports the equivalence-class picture before and after generalization.
    """
    content_type = request.headers.get("content-type", "")
    if content_type.startswith("application/json"):
        return await _residual_risk_json(request, context)

    context.require_module(purpose)
    if file is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide a masked file, or send JSON rows to audit inline.",
        )

    target = k_target if k_target and k_target > 0 else min_k_for_purpose(purpose)
    filename = file.filename or "upload.csv"

    job_id = "job_" + uuid.uuid4().hex[:16]
    store.insert_job(
        job_id, context.key_id, context.org_id, "residual_risk", purpose=purpose
    )

    tmp_dir = tempfile.mkdtemp(prefix="pii_krisk_")
    tmp_path = os.path.join(tmp_dir, os.path.basename(filename))
    try:
        if _save_upload(file, tmp_path) == 0:
            raise ValueError(
                f"'{filename}' is empty (0 bytes). Upload a masked file with rows."
            )

        report = audit_file(
            tmp_path,
            quasi_identifiers=_parse_quasi_identifiers(quasi_identifiers),
            k_target=target,
            filename=filename,
            generalize=generalize,
            sensitive_column=(sensitive_column or None),
            l_target=l_target,
        )
    except (UnsupportedTabularFormat, SensitiveColumnMissing, ValueError) as exc:
        store.fail_job(job_id, str(exc))
        audit_log.record_event(
            action="RESIDUAL_RISK", endpoint="/api/v1/audit/residual-risk",
            key_id=context.key_id, org_id=context.org_id, purpose_module=purpose,
            job_id=job_id, status_code=400, outcome="invalid_request",
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except Exception as exc:
        logger.exception("[ResidualRisk] job %s failed", job_id)
        store.fail_job(job_id, str(exc))
        raise HTTPException(status_code=500, detail=f"Residual-risk audit failed: {exc}")
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    return _respond(context, purpose, report, job_id, source="file")


async def _residual_risk_json(
    request: Request, context: ApiKeyContext
) -> ResidualRiskResponse:
    """Inline-rows variant of the residual-risk audit."""
    try:
        payload = ResidualRiskRequestWithDiversity.model_validate(await request.json())
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid residual-risk request: {exc}",
        )

    context.require_module(payload.purpose)
    if not payload.rows:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="No rows to audit."
        )

    target = payload.k_target or min_k_for_purpose(payload.purpose)
    job_id = "job_" + uuid.uuid4().hex[:16]
    store.insert_job(
        job_id, context.key_id, context.org_id, "residual_risk", purpose=payload.purpose
    )

    try:
        frame = pd.DataFrame(payload.rows).astype("string").fillna("")
        report = audit_dataframe(
            frame,
            quasi_identifiers=payload.quasi_identifiers,
            k_target=target,
            filename=payload.filename,
            generalize=payload.generalize,
            sensitive_column=payload.sensitive_column,
            l_target=payload.l_target,
        )
    except ValueError as exc:
        store.fail_job(job_id, str(exc))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except Exception as exc:
        logger.exception("[ResidualRisk] inline job %s failed", job_id)
        store.fail_job(job_id, str(exc))
        raise HTTPException(status_code=500, detail=f"Residual-risk audit failed: {exc}")

    return _respond(context, payload.purpose, report, job_id, source="inline")
