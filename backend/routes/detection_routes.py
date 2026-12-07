
from fastapi import APIRouter, Depends
from backend.authen.dependencies import get_current_user
from backend.services import detection_service, analysis_service


router = APIRouter(prefix="/detections", tags=["Detections"])


@router.get("/session/{session_id}")
def get_session_detections(
    session_id: int,
    current_user: dict = Depends(get_current_user)
):
    session = analysis_service.get_analysis(session_id)

    if session["user_id"] != int(current_user["sub"]):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Access denied.")

    return detection_service.get_session_detection_results(session_id)


@router.get("/{detection_id}")
def get_detection(
    detection_id: int,
    current_user: dict = Depends(get_current_user)
):
    result = detection_service.get_detection(detection_id)

    session = analysis_service.get_analysis(result["session_id"])

    if session["user_id"] != int(current_user["sub"]):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Access denied.")

    return result
