
from fastapi import HTTPException

from backend.repository import incident_repository, alert_repository


VALID_STATUSES = {"open", "investigating", "resolved", "closed"}


def create_incident(
    alert_id,
    incident_title,
    assigned_to=None,
    investigation_notes=None
):
    alert = alert_repository.get_alert_by_id(alert_id)

    if not alert:
        raise HTTPException(
            status_code=404,
            detail="Security alert not found."
        )

    if not incident_title or not incident_title.strip():
        raise HTTPException(
            status_code=400,
            detail="Incident title is required."
        )

    return incident_repository.create_incident(
        alert_id=alert_id,
        incident_title=incident_title.strip(),
        assigned_to=assigned_to,
        investigation_notes=investigation_notes
    )


def get_incident(incident_id):
    incident = incident_repository.get_incident_by_id(incident_id)

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found."
        )

    return incident


def get_incidents(limit=100, offset=0):
    return incident_repository.get_all_incidents(limit, offset)


def change_incident_status(
    incident_id, new_status, investigation_notes=None
):
    if new_status not in VALID_STATUSES:
        raise HTTPException(
            status_code=400,
            detail="Invalid incident status."
        )

    get_incident(incident_id)

    return incident_repository.update_incident_status(
        incident_id, new_status, investigation_notes
    )
