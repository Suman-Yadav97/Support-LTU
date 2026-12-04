
from flask import Flask

from app.extensions import db


def create_app():
    """Create and configure the Flask application."""

    app = Flask(__name__)

    # Load settings from the project's config.py file.
    app.config.from_object("config.Config")

    # Stop application startup if the secret key is missing.
    if not app.config.get("SECRET_KEY"):
        raise RuntimeError(
            "SECRET_KEY is missing. Check your .env file."
        )

    # Initialise Flask extensions.
    db.init_app(app)

    return app
