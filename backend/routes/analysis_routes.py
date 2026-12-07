
from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from backend.authen.dependencies import get_current_user
from backend.services import analysis_service


router = APIRouter(prefix="/analysis", tags=["Analysis"])


class AnalysisRequest(BaseModel):
    dataset_name: str = Field(min_length=1, max_length=255)
    dataset_path: str | None = None


class AnalysisStatusRequest(BaseModel):
    status: str


@router.post("/start", status_code=201)
def start_analysis(
    request: AnalysisRequest,
    current_user: dict = Depends(get_current_user)
):
    return analysis_service.start_analysis(
        user_id=int(current_user["sub"]),
        dataset_name=request.dataset_name,
        dataset_path=request.dataset_path
    )


@router.get("/my-sessions")
def get_my_sessions(
    current_user: dict = Depends(get_current_user)
):
    return analysis_service.get_user_analyses(
        user_id=int(current_user["sub"])
    )


@router.get("/{session_id}")
def get_analysis(
    session_id: int,
    current_user: dict = Depends(get_current_user)
):
    session = analysis_service.get_analysis(session_id)

    if session["user_id"] != int(current_user["sub"]):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Access denied.")

    return session


@router.patch("/{session_id}/status")
def update_analysis_status(
    session_id: int,
    request: AnalysisStatusRequest,
    current_user: dict = Depends(get_current_user)
):
    session = analysis_service.get_analysis(session_id)

    if session["user_id"] != int(current_user["sub"]):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Access denied.")

    return analysis_service.change_analysis_status(
        session_id, request.status
    )
