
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

    # SMTP settings for invitation and account-security emails.
    MAIL_SERVER = os.getenv("MAIL_SERVER")
    MAIL_PORT = int(os.getenv("MAIL_PORT", "587"))
    MAIL_USERNAME = os.getenv("MAIL_USERNAME")
    MAIL_PASSWORD = os.getenv("MAIL_PASSWORD")
    MAIL_USE_TLS = os.getenv("MAIL_USE_TLS", "true").lower() == "true"
    MAIL_DEFAULT_SENDER = os.getenv("MAIL_DEFAULT_SENDER")

    # A separate key protects low-entropy OTP values against
    # offline guessing if the database is exposed.
    OTP_PEPPER = os.getenv("OTP_PEPPER")

    # The privacy notice version recorded at account activation.
    PRIVACY_NOTICE_VERSION = os.getenv(
        "PRIVACY_NOTICE_VERSION",
        "1.0",
    )

    # Separate secrets for email encryption and account lookup.
    EMAIL_ENCRYPTION_KEY = os.getenv("EMAIL_ENCRYPTION_KEY")
    EMAIL_LOOKUP_HMAC_KEY = os.getenv("EMAIL_LOOKUP_HMAC_KEY")
    EMAIL_ENCRYPTION_KEY_VERSION = os.getenv(
        "EMAIL_ENCRYPTION_KEY_VERSION",
        "v1",
    )

    # Dedicated encryption key for TOTP secrets.
    # This must remain separate from the email encryption key.
    MFA_ENCRYPTION_KEY = os.getenv("MFA_ENCRYPTION_KEY")
    # Retain v1 as the legacy default so existing v1 ciphertext remains usable.
    MFA_ENCRYPTION_KEY_VERSION = os.getenv(
        "MFA_ENCRYPTION_KEY_VERSION",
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
