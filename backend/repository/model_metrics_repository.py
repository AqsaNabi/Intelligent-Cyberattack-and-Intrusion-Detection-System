
from psycopg2.extras import Json
from backend.database.connection import get_db_connection


def save_model_metrics(
    model_name,
    session_id=None,
    accuracy=None,
    precision_score=None,
    recall_score=None,
    f1_score=None,
    false_positive_rate=None,
    training_time_seconds=None,
    prediction_time_seconds=None,
    confusion_matrix=None
):
    query = """
        INSERT INTO model_metrics (
            session_id,
            model_name,
            accuracy,
            precision_score,
            recall_score,
            f1_score,
            false_positive_rate,
            training_time_seconds,
            prediction_time_seconds,
            confusion_matrix
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING *;
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                query,
                (
                    session_id,
                    model_name,
                    accuracy,
                    precision_score,
                    recall_score,
                    f1_score,
                    false_positive_rate,
                    training_time_seconds,
                    prediction_time_seconds,
                    Json(confusion_matrix)
                    if confusion_matrix is not None else None
                )
            )
            metrics = cursor.fetchone()
        conn.commit()
        return metrics
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_model_metrics(session_id):
    query = """
        SELECT *
        FROM model_metrics
        WHERE session_id = %s
        ORDER BY evaluated_at DESC;
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(query, (session_id,))
            return cursor.fetchall()
    finally:
        conn.close()
