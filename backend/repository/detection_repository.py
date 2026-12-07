
import json

from psycopg2.extras import Json
from backend.database.connection import get_db_connection


def create_detection_result(
    session_id,
    predicted_label,
    source_row_number=None,
    confidence_score=None,
    anomaly_score=None,
    severity=None,
    record_features=None
):
    query = """
        INSERT INTO detection_results (
            session_id,
            source_row_number,
            predicted_label,
            confidence_score,
            anomaly_score,
            severity,
            record_features
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        RETURNING *;
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                query,
                (
                    session_id,
                    source_row_number,
                    predicted_label,
                    confidence_score,
                    anomaly_score,
                    severity,
                    Json(record_features) if record_features is not None else None
                )
            )
            result = cursor.fetchone()
        conn.commit()
        return result
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_detection_by_id(detection_id):
    query = """
        SELECT *
        FROM detection_results
        WHERE id = %s;
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(query, (detection_id,))
            return cursor.fetchone()
    finally:
        conn.close()


def get_session_detections(session_id, limit=100, offset=0):
    query = """
        SELECT *
        FROM detection_results
        WHERE session_id = %s
        ORDER BY detected_at DESC
        LIMIT %s OFFSET %s;
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(query, (session_id, limit, offset))
            return cursor.fetchall()
    finally:
        conn.close()


def get_detection_summary(session_id):
    query = """
        SELECT
            predicted_label,
            COUNT(*) AS total_detections
        FROM detection_results
        WHERE session_id = %s
        GROUP BY predicted_label
        ORDER BY total_detections DESC;
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(query, (session_id,))
            return cursor.fetchall()
    finally:
        conn.close()
