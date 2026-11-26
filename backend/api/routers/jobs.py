"""GET /api/v1/jobs/{job_id}."""

from fastapi import APIRouter, Depends, HTTPException, status

from .. import store
from ..deps import ApiKeyContext, verify_api_key
from ..schemas import JobResponse

router = APIRouter(prefix="/api/v1/jobs", tags=["Jobs"])


@router.get(
    "/{job_id}",
    response_model=JobResponse,
    summary="Fetch the status and summary of a sanitize or audit job",
)
def get_job(
    job_id: str,
    context: ApiKeyContext = Depends(verify_api_key),
) -> JobResponse:
    """Return one job. Jobs are scoped to the organisation that created them."""
    job = store.get_job(job_id)
    if not job or job["org_id"] != context.org_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"No such job: {job_id}"
        )

    return JobResponse(
        job_id=job["job_id"],
        job_type=job["job_type"],
        status=job["status"],
        purpose=job.get("purpose"),
        mode=job.get("mode"),
        created_at=job["created_at"],
        completed_at=job.get("completed_at"),
        result=job.get("result"),
        error=job.get("error"),
    )
