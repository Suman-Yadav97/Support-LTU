
import sqlite3

from sqlalchemy import event
from sqlalchemy.engine import Engine
from flask_sqlalchemy import SQLAlchemy


# Initialise Flask extensions without binding them
# to a specific Flask application yet.
db = SQLAlchemy()


@event.listens_for(Engine, "connect")
def enable_sqlite_foreign_keys(dbapi_connection, connection_record):
    """
    Enable foreign-key enforcement for every SQLite connection.

    SQLite does not enforce declared foreign keys by default.
    This connection-level setting ensures that invalid references
    are rejected by the database rather than relying only on
    application-level validation.

    The SQLite type check prevents this listener from attempting
    to execute SQLite-specific commands on other database engines.
    """
    if isinstance(dbapi_connection, sqlite3.Connection):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()
