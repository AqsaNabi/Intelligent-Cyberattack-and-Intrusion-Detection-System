
from backend.database.connection import get_db_connection


def create_user(full_name, email, hashed_password, role="user"):
    query = """
        INSERT INTO users (full_name, email, password_hash, role)
        VALUES (%s, %s, %s, %s)
        RETURNING id, full_name, email, role, is_active, created_at;
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                query, (full_name, email, hashed_password, role)
            )
            user = cursor.fetchone()
        conn.commit()
        return user
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_user_by_email(email):
    query = """
        SELECT *
        FROM users
        WHERE email = %s;
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(query, (email,))
            return cursor.fetchone()
    finally:
        conn.close()


def get_user_by_id(user_id):
    query = """
        SELECT id, full_name, email, role, is_active, created_at
        FROM users
        WHERE id = %s;
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(query, (user_id,))
            return cursor.fetchone()
    finally:
        conn.close()


def email_exists(email):
    query = """
        SELECT EXISTS (
            SELECT 1 FROM users WHERE email = %s
        ) AS email_exists;
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(query, (email,))
            result = cursor.fetchone()
            return result["email_exists"]
    finally:
        conn.close()
