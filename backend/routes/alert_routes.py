
from fastapi import APIRouter, Depends
from pydantic import BaseModel

from backend.authen.dependencies import get_current_user
from backend.services import alert_service


router = APIRouter(prefix="/alerts", tags=["Security Alerts"])


class AlertStatusRequest(BaseModel):
    status: str


@router.get("/")
def get_alerts(
    current_user: dict = Depends(get_current_user)
):
    return alert_service.get_alerts()


@router.get("/{alert_id}")
def get_alert(
    alert_id: int,
    current_user: dict = Depends(get_current_user)
):
    return alert_service.get_alert(alert_id)


@router.patch("/{alert_id}/status")
def update_alert(
    alert_id: int,
    request: AlertStatusRequest,
    current_user: dict = Depends(get_current_user)
):
    return alert_service.change_alert_status(
        alert_id,
        request.status,
        acknowledged_by=int(current_user["sub"])
        if request.status == "acknowledged" else None
    )
