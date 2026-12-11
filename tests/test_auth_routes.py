
import base64
from datetime import datetime, timedelta, timezone

import pytest

from app import create_app
from app.extensions import db
from app.models import Role, User, UserRole
from app.services.email_security import (
    encrypt_email,
    generate_email_lookup_hash,
)
from app.services.password_security import hash_password


@pytest.fixture
def app():
    """Create an isolated application and in-memory database for each test."""
    test_config = {
        "TESTING": True,
        "WTF_CSRF_ENABLED": False,
        "SECRET_KEY": "test-secret-key",
        "SQLALCHEMY_DATABASE_URI": "sqlite://",
        "EMAIL_ENCRYPTION_KEY": base64.b64encode(
            b"E" * 32
        ).decode("utf-8"),
        "EMAIL_LOOKUP_HMAC_KEY": base64.b64encode(
            b"H" * 32
        ).decode("utf-8"),
        "EMAIL_ENCRYPTION_KEY_VERSION": "v1",
    }

    # The test configuration must be applied before db.init_app().
    application = create_app(test_config)

    with application.app_context():
        db.create_all()

        student_role = Role(
            name="Student",
            description="Access student support services.",
        )
        db.session.add(student_role)
        db.session.commit()

    yield application

    with application.app_context():
        db.session.remove()
        db.drop_all()
        db.session.remove()


@pytest.fixture
def client(app):
    """Provide a test client for HTTP requests."""
    return app.test_client()


def create_test_user(
    app,
    email="student@leedstrinity.ac.uk",
    password="SecurePassword123!",
    status="ACTIVE",
):
    """Create a test account with encrypted email and an Argon2 password hash."""
    with app.app_context():
        ciphertext, nonce, key_version = encrypt_email(email)

        user = User(
            email_ciphertext=ciphertext,
            email_nonce=nonce,
            email_key_version=key_version,
            email_lookup_hash=generate_email_lookup_hash(email),
            password_hash=hash_password(password),
            status=status,
            failed_login_attempts=0,
        )

        db.session.add(user)
        db.session.flush()

        student_role = db.session.query(Role).filter_by(name="Student").first()

        db.session.add(
            UserRole(
                user_id=user.id,
                role_id=student_role.id,
                assigned_by=None,
            )
        )

        db.session.commit()

        return user.id


def test_dashboard_requires_authentication(client):
    """Unauthenticated users must be redirected to login."""
    response = client.get("/dashboard")

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_active_user_can_login(app, client):
    """An active account with valid credentials can access the dashboard."""
    create_test_user(app)

    response = client.post(
        "/login",
        data={
            "email": "student@leedstrinity.ac.uk",
            "password": "SecurePassword123!",
        },
        follow_redirects=True,
    )

    assert response.status_code == 200
    assert b"You are successfully signed in." in response.data
    assert b"Student" in response.data


def test_invalid_password_increments_failed_attempts(app, client):
    """An incorrect password increments the account's failed login counter."""
    user_id = create_test_user(app)

    response = client.post(
        "/login",
        data={
            "email": "student@leedstrinity.ac.uk",
            "password": "IncorrectPassword!",
        },
    )

    assert response.status_code == 401

    with app.app_context():
        user = db.session.get(User, user_id)

        assert user.failed_login_attempts == 1
        assert user.status == "ACTIVE"


def test_five_failed_attempts_lock_account(app, client):
    """Five consecutive failed logins trigger a temporary account lock."""
    user_id = create_test_user(app)

    for _ in range(5):
        response = client.post(
            "/login",
            data={
                "email": "student@leedstrinity.ac.uk",
                "password": "IncorrectPassword!",
            },
        )

        assert response.status_code == 401

    with app.app_context():
        user = db.session.get(User, user_id)

        assert user.failed_login_attempts == 5
        assert user.status == "LOCKED"
        assert user.locked_until is not None

        # SQLite may return a timezone-naive datetime.
        # Convert it to UTC before comparing timestamps.
        locked_until = user.locked_until

        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)

        assert locked_until > datetime.now(timezone.utc)


def test_expired_lockout_allows_valid_login(app, client):
    """An expired temporary lockout allows login with the correct password."""
    user_id = create_test_user(app)

    with app.app_context():
        user = db.session.get(User, user_id)
        user.status = "LOCKED"
        user.failed_login_attempts = 5
        user.locked_until = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.session.commit()

    response = client.post(
        "/login",
        data={
            "email": "student@leedstrinity.ac.uk",
            "password": "SecurePassword123!",
        },
        follow_redirects=True,
    )

    assert response.status_code == 200
    assert b"You are successfully signed in." in response.data

    with app.app_context():
        user = db.session.get(User, user_id)

        assert user.status == "ACTIVE"
        assert user.failed_login_attempts == 0
        assert user.locked_until is None


def test_logout_ends_authenticated_session(app, client):
    """Logging out prevents further access to protected pages."""
    create_test_user(app)

    login_response = client.post(
        "/login",
        data={
            "email": "student@leedstrinity.ac.uk",
            "password": "SecurePassword123!",
        },
    )

    assert login_response.status_code == 302

    logout_response = client.post("/logout")

    assert logout_response.status_code == 302

    dashboard_response = client.get("/dashboard")

    assert dashboard_response.status_code == 302
    assert "/login" in dashboard_response.headers["Location"]


def test_invited_user_cannot_login(app, client):
    """An invited account cannot log in before activation."""
    create_test_user(
        app,
        status="INVITED",
    )

    response = client.post(
        "/login",
        data={
            "email": "student@leedstrinity.ac.uk",
            "password": "SecurePassword123!",
        },
    )

    assert response.status_code == 401
    assert b"Invalid email address or password." in response.data
