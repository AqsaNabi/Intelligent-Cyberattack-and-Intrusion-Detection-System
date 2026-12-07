
from fastapi import HTTPException

from backend.repository import detection_repository, traffic_repository


VALID_SEVERITIES = {"low", "medium", "high", "critical"}


def save_detection(
    session_id,
    predicted_label,
    source_row_number=None,
    confidence_score=None,
    anomaly_score=None,
    severity=None,
    record_features=None
):
    session = traffic_repository.get_analysis_session(session_id)

    if not session:
        raise HTTPException(
            status_code=404,
            detail="Analysis session not found."
        )

    if confidence_score is not None and not 0 <= confidence_score <= 1:
        raise HTTPException(
            status_code=400,
            detail="Confidence score must be between 0 and 1."
        )

    if severity is not None and severity not in VALID_SEVERITIES:
        raise HTTPException(
            status_code=400,
            detail="Invalid severity level."
        )

    return detection_repository.create_detection_result(
        session_id=session_id,
        predicted_label=predicted_label,
        source_row_number=source_row_number,
        confidence_score=confidence_score,
        anomaly_score=anomaly_score,
        severity=severity,
        record_features=record_features
    )


def get_detection(detection_id):
    result = detection_repository.get_detection_by_id(detection_id)

    if not result:
        raise HTTPException(
            status_code=404,
            detail="Detection result not found."
        )

    return result


def get_session_detection_results(session_id, limit=100, offset=0):
    session = traffic_repository.get_analysis_session(session_id)

    if not session:
        raise HTTPException(
            status_code=404,
            detail="Analysis session not found."
        )

    return detection_repository.get_session_detections(
        session_id, limit, offset
    )


def get_detection_statistics(session_id):
    return detection_repository.get_detection_summary(session_id)
