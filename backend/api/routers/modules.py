"""GET /api/v1/modules — the purpose modules and which ones this key may call."""

from fastapi import APIRouter, Depends

from core.masking.purposes import PURPOSE_MODULES
from core.sanitizer import VALID_MODES

from ..deps import ApiKeyContext, verify_api_key
from ..schemas import ModulesResponse, PurposeModuleInfo

router = APIRouter(prefix="/api/v1", tags=["Modules"])


@router.get(
    "/modules",
    response_model=ModulesResponse,
    summary="List the purpose modules, their k targets and this key's scope",
)
def list_modules(context: ApiKeyContext = Depends(verify_api_key)) -> ModulesResponse:
    """Every purpose module, flagged with whether the calling key may use it."""
    modules = [
        PurposeModuleInfo(
            id=module.id,
            label=module.label,
            description=module.description,
            exempt_types=list(module.exempt_types),
            min_k_target=module.min_k_target,
            allowed_for_key=context.record.allows(module.id),
        )
        for module in PURPOSE_MODULES.values()
    ]
    return ModulesResponse(
        modes=list(VALID_MODES),
        modules=modules,
        key_allowed_modules=list(context.allowed_modules),
    )
