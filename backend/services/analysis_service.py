
from fastapi import HTTPException

from backend.repository import traffic_repository


VALID_STATUSES = {"pending", "processing", "completed", "failed"}


def start_analysis(user_id, dataset_name, dataset_path=None):
    if not dataset_name or not dataset_name.strip():
        raise HTTPException(
            status_code=400,
            detail="Dataset name is required."
        )

    return traffic_repository.create_analysis_session(
        user_id=user_id,
        dataset_name=dataset_name.strip(),
        dataset_path=dataset_path
    )


def get_analysis(session_id):
    session = traffic_repository.get_analysis_session(session_id)

    if not session:
        raise HTTPException(
            status_code=404,
            detail="Analysis session not found."
        )

    return session


def get_user_analyses(user_id, limit=50, offset=0):
    return traffic_repository.get_user_sessions(
        user_id=user_id,
        limit=limit,
        offset=offset
    )


def change_analysis_status(session_id, new_status):
    if new_status not in VALID_STATUSES:
        raise HTTPException(
            status_code=400,
            detail="Invalid analysis status."
        )

    get_analysis(session_id)

    return traffic_repository.update_session_status(
        session_id, new_status
    )


def update_analysis_counts(
    session_id, total_records, normal_records, suspicious_records
):
    if min(total_records, normal_records, suspicious_records) < 0:
        raise HTTPException(
            status_code=400,
            detail="Record counts cannot be negative."
        )

    if normal_records + suspicious_records > total_records:
        raise HTTPException(
            status_code=400,
            detail="Normal and suspicious counts cannot exceed total records."
        )

    get_analysis(session_id)

    return traffic_repository.update_session_counts(
        session_id,
        total_records,
        normal_records,
        suspicious_records
    )
