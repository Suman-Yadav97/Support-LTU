
from app import create_app
from app.extensions import db


def test_app_is_created():
    app = create_app()

    assert app is not None
    assert app.name == "app"


def test_secret_key_is_configured():
    app = create_app()

    assert app.config["SECRET_KEY"]


def test_database_is_configured():
    app = create_app()

    assert app.config["SQLALCHEMY_DATABASE_URI"].startswith("sqlite:///")

    with app.app_context():
        assert db.engine.url.drivername == "sqlite"
