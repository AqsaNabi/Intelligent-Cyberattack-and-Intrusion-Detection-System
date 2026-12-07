
from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from backend.authen.dependencies import get_current_user
from backend.services import incident_service


router = APIRouter(prefix="/incidents", tags=["Incidents"])


class IncidentRequest(BaseModel):
    alert_id: int
    incident_title: str = Field(min_length=1, max_length=255)
    investigation_notes: str | None = None


class IncidentStatusRequest(BaseModel):
    status: str
    investigation_notes: str | None = None


@router.post("/", status_code=201)
def create_incident(
    request: IncidentRequest,
    current_user: dict = Depends(get_current_user)
):
    return incident_service.create_incident(
        alert_id=request.alert_id,
        incident_title=request.incident_title,
        assigned_to=int(current_user["sub"]),
        investigation_notes=request.investigation_notes
    )


@router.get("/")
def get_incidents(
    current_user: dict = Depends(get_current_user)
):
    return incident_service.get_incidents()


@router.get("/{incident_id}")
def get_incident(
    incident_id: int,
    current_user: dict = Depends(get_current_user)
):
    return incident_service.get_incident(incident_id)


@router.patch("/{incident_id}/status")
def update_incident(
    incident_id: int,
    request: IncidentStatusRequest,
    current_user: dict = Depends(get_current_user)
):
    return incident_service.change_incident_status(
        incident_id,
        request.status,
        request.investigation_notes
    )
