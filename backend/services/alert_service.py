
from fastapi import HTTPException

from backend.repository import alert_repository, detection_repository


VALID_SEVERITIES = {"low", "medium", "high", "critical"}
VALID_STATUSES = {"new", "acknowledged", "investigating", "resolved"}


def create_security_alert(
    detection_result_id,
    title,
    description=None,
    attack_type=None,
    severity="medium"
):
    detection = detection_repository.get_detection_by_id(
        detection_result_id
    )

    if not detection:
        raise HTTPException(
            status_code=404,
            detail="Detection result not found."
        )

    if severity not in VALID_SEVERITIES:
        raise HTTPException(
            status_code=400,
            detail="Invalid alert severity."
        )

    return alert_repository.create_alert(
        detection_result_id,
        title,
        description,
        attack_type,
        severity
    )


def get_alert(alert_id):
    alert = alert_repository.get_alert_by_id(alert_id)

    if not alert:
        raise HTTPException(
            status_code=404,
            detail="Alert not found."
        )

    return alert


def get_alerts(limit=100, offset=0):
    return alert_repository.get_all_alerts(limit, offset)


def change_alert_status(alert_id, new_status, acknowledged_by=None):
    if new_status not in VALID_STATUSES:
        raise HTTPException(
            status_code=400,
            detail="Invalid alert status."
        )

    get_alert(alert_id)

    return alert_repository.update_alert_status(
        alert_id, new_status, acknowledged_by
    )
