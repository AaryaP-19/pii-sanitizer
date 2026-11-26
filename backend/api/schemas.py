"""Request and response models for the v1 API."""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from core.k_anonymity.audit import DEFAULT_K_TARGET


class SanitizeTextRequest(BaseModel):
    text: str = Field(..., description="The text to sanitize.", min_length=1)
    purpose: str = Field("general", description="Purpose module: general | medical | hr | legal | vendor | research")
    mode: str = Field("redact", description="Masking mode: redact | mask | tokenize")
    return_text: bool = Field(True, description="Include the sanitized text in the response.")


class RiskSummary(BaseModel):
    score: int
    level: str


class SanitizeResponse(BaseModel):
    job_id: str
    status: str
    purpose: str
    mode: str
    file_type: str
    pii_count: int = Field(..., description="Items actually masked or redacted.")
    detected_count: int = Field(0, description="Items the detectors found, including purpose-exempt ones.")
    exempt_count: int = Field(0, description="Detected items left readable by this purpose module.")
    entity_types: List[str]
    entity_counts: Dict[str, int]
    risk: RiskSummary
    sanitized_text: Optional[str] = None
    sanitized_filename: Optional[str] = None
    download_path: Optional[str] = None
    residual_risk: Optional[Dict[str, Any]] = Field(
        None, description="k-anonymity report, present for tabular files when requested."
    )


class ResidualRiskRequest(BaseModel):
    """JSON form of a residual-risk request (rows supplied inline)."""

    purpose: str = Field("general", description="Purpose module the data is being released for.")
    rows: List[Dict[str, Any]] = Field(..., description="Already-masked rows to audit.")
    quasi_identifiers: Optional[List[str]] = Field(
        None, description="Quasi-identifier columns; auto-detected when omitted."
    )
    k_target: Optional[int] = Field(
        None,
        ge=1,
        description=(
            "Target k. Defaults to the calling key's purpose-module minimum "
            f"(falls back to {DEFAULT_K_TARGET})."
        ),
    )
    generalize: bool = Field(True, description="Run the generalization loop.")
    filename: str = Field("inline-dataset", description="Label for the report.")


class ResidualRiskResponse(BaseModel):
    job_id: str
    purpose: str
    k_target: int
    module_min_k: int
    meets_module_threshold: bool
    report: Dict[str, Any]


class PurposeModuleInfo(BaseModel):
    id: str
    label: str
    description: str
    exempt_types: List[str]
    min_k_target: int
    allowed_for_key: bool


class ModulesResponse(BaseModel):
    modes: List[str]
    modules: List[PurposeModuleInfo]
    key_allowed_modules: List[str]


class JobResponse(BaseModel):
    job_id: str
    job_type: str
    status: str
    purpose: Optional[str] = None
    mode: Optional[str] = None
    created_at: str
    completed_at: Optional[str] = None
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


class AuditLogEntry(BaseModel):
    event_id: str
    timestamp: str
    key_id: Optional[str] = None
    org_id: Optional[str] = None
    action: str
    endpoint: str
    purpose_module: Optional[str] = None
    mode: Optional[str] = None
    job_id: Optional[str] = None
    status_code: Optional[int] = None
    entity_types: Optional[List[str]] = None
    entity_counts: Optional[Dict[str, int]] = None
    entity_total: int = 0
    risk_score: Optional[int] = None
    risk_level: Optional[str] = None
    k_before: Optional[int] = None
    k_after: Optional[int] = None
    k_target: Optional[int] = None
    rows_flagged: Optional[int] = None
    outcome: Optional[str] = None


class AuditLogResponse(BaseModel):
    count: int
    events: List[AuditLogEntry]


class KeyRotateRequest(BaseModel):
    label: Optional[str] = Field(None, description="Label for the replacement key.")
    key_id: Optional[str] = Field(
        None,
        description=(
            "Key to rotate. Defaults to the calling key; may name another key "
            "in the same organisation."
        ),
    )


class KeyInfo(BaseModel):
    key_id: str
    key_prefix: str
    environment: str
    org_id: str
    label: str
    allowed_modules: List[str]
    rate_limit_tier: str
    rate_limit_per_minute: int
    status: str
    created_at: str
    revoked_at: Optional[str] = None
    last_used_at: Optional[str] = None


class KeyRotateResponse(BaseModel):
    message: str
    api_key: str = Field(..., description="The new raw key. Shown once — store it now.")
    new_key: KeyInfo
    revoked_key: KeyInfo
