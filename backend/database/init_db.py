
from pathlib import Path

from backend.database.connection import get_db_connection


# Locate schema.sql in the current database folder
SCHEMA_FILE = Path(__file__).resolve().parent / "schema.sql"


def initialize_database():
    """
    Read schema.sql and create the required database tables.
    Existing tables are preserved because the schema uses
    CREATE TABLE IF NOT EXISTS.
    """

    if not SCHEMA_FILE.exists():
        raise FileNotFoundError(
            f"Database schema file not found: {SCHEMA_FILE}"
        )

    connection = None

    try:
        connection = get_db_connection()

        with connection:
            with connection.cursor() as cursor:

                schema_sql = SCHEMA_FILE.read_text(
                    encoding="utf-8"
                )

                cursor.execute(schema_sql)

        print("Database initialized successfully!")
        print("All required tables and indexes are ready.")

    except Exception as error:
        print(f"Database initialization failed: {error}")
        raise

    finally:
        if connection:
            connection.close()


if __name__ == "__main__":
    initialize_database()
