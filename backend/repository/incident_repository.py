
from backend.database.connection import get_db_connection


def create_incident(
    alert_id,
    incident_title,
    assigned_to=None,
    investigation_notes=None
):
    query = """
        INSERT INTO incidents (
            alert_id,
            assigned_to,
            incident_title,
            investigation_notes
        )
        VALUES (%s, %s, %s, %s)
        RETURNING *;
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                query,
                (alert_id, assigned_to, incident_title, investigation_notes)
            )
            incident = cursor.fetchone()
        conn.commit()
        return incident
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_incident_by_id(incident_id):
    query = """
        SELECT *
        FROM incidents
        WHERE id = %s;
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(query, (incident_id,))
            return cursor.fetchone()
    finally:
        conn.close()


def get_all_incidents(limit=100, offset=0):
    query = """
        SELECT *
        FROM incidents
        ORDER BY created_at DESC
        LIMIT %s OFFSET %s;
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(query, (limit, offset))
            return cursor.fetchall()
    finally:
        conn.close()


def update_incident_status(
    incident_id,
    new_status,
    investigation_notes=None
):
    query = """
        UPDATE incidents
        SET status = %s,
            investigation_notes = COALESCE(%s, investigation_notes),
            resolved_at = CASE
                WHEN %s IN ('resolved', 'closed')
                THEN CURRENT_TIMESTAMP
                ELSE resolved_at
            END,
            updated_at = CURRENT_TIMESTAMP
        WHERE id = %s
        RETURNING *;
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                query,
                (new_status, investigation_notes, new_status, incident_id)
            )
            incident = cursor.fetchone()
        conn.commit()
        return incident
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
