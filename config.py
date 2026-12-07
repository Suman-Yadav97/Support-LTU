
import os

from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv
from cachelib import FileSystemCache


BASE_DIR = Path(__file__).resolve().parent

# Load local development settings without overriding existing
# environment variables supplied by the operating system.
load_dotenv(BASE_DIR / ".env")


class Config:
    # Flask session and application signing secret.
    SECRET_KEY = os.getenv("SECRET_KEY")

    # Separate secrets for email encryption and account lookup.
    EMAIL_ENCRYPTION_KEY = os.getenv("EMAIL_ENCRYPTION_KEY")
    EMAIL_LOOKUP_HMAC_KEY = os.getenv("EMAIL_LOOKUP_HMAC_KEY")
    EMAIL_ENCRYPTION_KEY_VERSION = os.getenv(
        "EMAIL_ENCRYPTION_KEY_VERSION",
        "v1",
    )

    # SQLite stores structured and confidential application data.
    SQLALCHEMY_DATABASE_URI = (
        f"sqlite:///{BASE_DIR / 'instance' / 'support_ltu.db'}"
    )

    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Store server-side sessions in the project's instance directory.
    SESSION_TYPE = "cachelib"
    SESSION_CACHELIB = FileSystemCache(
        cache_dir=str(BASE_DIR / "instance" / "flask_session"),
        threshold=500,
    )
    SESSION_PERMANENT = False

    # Protect the browser session cookie.
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"

    # HTTPS deployments must set SESSION_COOKIE_SECURE=true.
    # Local HTTP development keeps this disabled.
    SESSION_COOKIE_SECURE = (
        os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true"
    )

    # Initial session lifetime. Role-specific idle and absolute
    # timeouts will be enforced in the authentication workflow.
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)
