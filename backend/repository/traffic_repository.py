
from backend.database.connection import get_db_connection


def create_analysis_session(user_id, dataset_name, dataset_path=None):
    query = """
        INSERT INTO analysis_sessions (
            user_id, dataset_name, dataset_path
        )
        VALUES (%s, %s, %s)
        RETURNING *;
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                query, (user_id, dataset_name, dataset_path)
            )
            session = cursor.fetchone()
        conn.commit()
        return session
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_analysis_session(session_id):
    query = """
        SELECT *
        FROM analysis_sessions
        WHERE id = %s;
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(query, (session_id,))
            return cursor.fetchone()
    finally:
        conn.close()


def get_user_sessions(user_id, limit=50, offset=0):
    query = """
        SELECT *
        FROM analysis_sessions
        WHERE user_id = %s
        ORDER BY created_at DESC
        LIMIT %s OFFSET %s;
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(query, (user_id, limit, offset))
            return cursor.fetchall()
    finally:
        conn.close()


def update_session_status(session_id, status):
    query = """
        UPDATE analysis_sessions
        SET status = %s,
            completed_at = CASE
                WHEN %s IN ('completed', 'failed')
                THEN CURRENT_TIMESTAMP
                ELSE completed_at
            END
        WHERE id = %s
        RETURNING *;
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(query, (status, status, session_id))
            session = cursor.fetchone()
        conn.commit()
        return session
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def update_session_counts(
    session_id, total_records, normal_records, suspicious_records
):
    query = """
        UPDATE analysis_sessions
        SET total_records = %s,
            normal_records = %s,
            suspicious_records = %s
        WHERE id = %s
        RETURNING *;
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                query,
                (total_records, normal_records, suspicious_records, session_id)
            )
            session = cursor.fetchone()
        conn.commit()
        return session
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
