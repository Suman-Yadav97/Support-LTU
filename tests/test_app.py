
import base64

from app import create_app
from app.extensions import db


def _create_test_app():
    # The factory validates MFA configuration at startup; keep test keys
    # distinct so this fixture exercises normal startup without sharing keys.
    return create_app({
        "SECRET_KEY": "test-secret-key",
        "MFA_ENCRYPTION_KEY": base64.b64encode(b"M" * 32).decode(),
        "MFA_ENCRYPTION_KEY_VERSION": "test-v1",
    })


def test_app_is_created():
    app = _create_test_app()

    assert app is not None
    assert app.name == "app"


def test_secret_key_is_configured():
    app = _create_test_app()

    assert app.config["SECRET_KEY"]


def test_database_is_configured():
    app = _create_test_app()

    assert app.config["SQLALCHEMY_DATABASE_URI"].startswith("sqlite:///")

    with app.app_context():
        assert db.engine.url.drivername == "sqlite"
