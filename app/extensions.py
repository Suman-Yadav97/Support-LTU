import sqlite3

from sqlalchemy import event
from sqlalchemy.engine import Engine
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager
from flask_session import Session
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_migrate import Migrate


# Initialise Flask extensions without binding them
# to a specific Flask application yet.
db = SQLAlchemy()

# Manage authenticated user sessions and login requirements.
login_manager = LoginManager()

# Provide server-side session management.
server_session = Session()

# Protect form submissions against Cross-Site Request Forgery (CSRF).
csrf = CSRFProtect()

# Apply request rate limits to protect authentication endpoints.
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=[],
    storage_uri="memory://",
)

# Manage version-controlled database schema migrations.
migrate = Migrate()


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
