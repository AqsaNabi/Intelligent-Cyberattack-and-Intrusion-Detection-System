
import os
from pathlib import Path

import psycopg2
from dotenv import load_dotenv
from psycopg2.extras import RealDictCursor


# Project root directory
BASE_DIR = Path(__file__).resolve().parents[2]

# Load environment variables from the root .env file
load_dotenv(BASE_DIR / ".env")


DATABASE_URL = os.getenv("DATABASE_URL")


def get_db_connection():
    """
    Create and return a PostgreSQL database connection.

    RealDictCursor returns query results as dictionaries,
    making database records easier to use in Python.
    """

    if not DATABASE_URL:
        raise RuntimeError(
            "DATABASE_URL is missing from environment variables."
        )

    try:
        connection = psycopg2.connect(
            DATABASE_URL,
            cursor_factory=RealDictCursor,
            sslmode="require",
            connect_timeout=10
        )

        return connection

    except psycopg2.Error as error:
        raise RuntimeError(
            f"Database connection failed: {error}"
        ) from error
