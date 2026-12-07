
from backend.database.connection import get_db_connection


def create_alert(
    detection_result_id,
    title,
    description,
    attack_type,
    severity
):
    query = """
        INSERT INTO security_alerts (
            detection_result_id,
            title,
            description,
            attack_type,
            severity
        )
        VALUES (%s, %s, %s, %s, %s)
        RETURNING *;
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                query,
                (detection_result_id, title, description,
                 attack_type, severity)
            )
            alert = cursor.fetchone()
        conn.commit()
        return alert
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_alert_by_id(alert_id):
    query = """
        SELECT *
        FROM security_alerts
        WHERE id = %s;
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(query, (alert_id,))
            return cursor.fetchone()
    finally:
        conn.close()


def get_all_alerts(limit=100, offset=0):
    query = """
        SELECT *
        FROM security_alerts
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


def update_alert_status(alert_id, new_status, acknowledged_by=None):
    query = """
        UPDATE security_alerts
        SET status = %s,
            acknowledged_by = CASE
                WHEN %s = 'acknowledged' THEN %s
                ELSE acknowledged_by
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
                (new_status, new_status, acknowledged_by, alert_id)
            )
            alert = cursor.fetchone()
        conn.commit()
        return alert
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
