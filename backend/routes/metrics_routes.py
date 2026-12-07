
from fastapi import APIRouter, Depends

from backend.authen.dependencies import get_current_user
from backend.services import metrics_service, analysis_service


router = APIRouter(prefix="/metrics", tags=["Model Metrics"])


@router.get("/{session_id}")
def get_metrics(
    session_id: int,
    current_user: dict = Depends(get_current_user)
):
    session = analysis_service.get_analysis(session_id)

    if session["user_id"] != int(current_user["sub"]):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Access denied.")

    return metrics_service.get_evaluation_metrics(session_id)
