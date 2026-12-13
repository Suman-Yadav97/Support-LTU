
"""HTTP route tests for Support LTU invitation and account activation."""

import base64
from types import SimpleNamespace

import pytest

from app import create_app
from app.extensions import db
from app.models import Role, User, UserRole
from app.services.email_security import (
    encrypt_email,
    generate_email_lookup_hash,
)
from app.services.password_security import hash_password
from app.routes import invitations as invitation_routes


TEST_PASSWORD = "SecurePassword123!"


@pytest.fixture
def app():
    """Create an isolated Flask application and in-memory database."""
    config = {
        "TESTING": True,
        "WTF_CSRF_ENABLED": False,
        "SECRET_KEY": "test-secret-key",
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
        "EMAIL_ENCRYPTION_KEY": base64.b64encode(b"E" * 32).decode(),
        "EMAIL_LOOKUP_HMAC_KEY": base64.b64encode(b"H" * 32).decode(),
        "EMAIL_ENCRYPTION_KEY_VERSION": "v1",
        "OTP_PEPPER": "test-otp-pepper",
        "PRIVACY_NOTICE_VERSION": "1.0-test",
        "SERVER_NAME": "localhost",
    }

    application = create_app(config)

    with application.app_context():
        db.create_all()

        admin_role = Role(name="Admin")
        student_role = Role(name="Student")
        db.session.add_all([admin_role, student_role])
        db.session.flush()

        accounts = (
            ("admin@leedstrinity.ac.uk", admin_role),
            ("student@leedstrinity.ac.uk", student_role),
        )

        for email, role in accounts:
            ciphertext, nonce, key_version = encrypt_email(email)

            user = User(
                email_ciphertext=ciphertext,
                email_nonce=nonce,
                email_key_version=key_version,
                email_lookup_hash=generate_email_lookup_hash(email),
                password_hash=hash_password(TEST_PASSWORD),
                status="ACTIVE",
                failed_login_attempts=0,
            )

            db.session.add(user)
            db.session.flush()

            db.session.add(
                UserRole(
                    user_id=user.id,
                    role_id=role.id,
                    assigned_by=None,
                )
            )

        db.session.commit()

    yield application

    with application.app_context():
        db.session.remove()
        db.drop_all()
        db.session.remove()


@pytest.fixture
def client(app):
    """Provide a Flask test client."""
    return app.test_client()


def login_as(client, email):
    """Authenticate through the real application login endpoint."""
    response = client.post(
        "/login",
        data={
            "email": email,
            "password": TEST_PASSWORD,
        },
    )

    assert response.status_code in (200, 302), (
        f"Test account login failed for {email}: "
        f"HTTP {response.status_code}"
    )


@pytest.fixture
def admin_email():
    return "admin@leedstrinity.ac.uk"


@pytest.fixture
def student_email():
    return "student@leedstrinity.ac.uk"


def test_accept_invitation_displays_otp_form(client, monkeypatch):
    """A valid invitation displays the OTP verification page."""
    monkeypatch.setattr(
        invitation_routes,
        "get_pending_invitation",
        lambda token: SimpleNamespace(id=10),
    )

    response = client.get("/invitations/test-token")

    assert response.status_code == 200


def test_accept_invitation_rejects_invalid_token(client, monkeypatch):
    """An unknown invitation token receives an invalid response."""
    monkeypatch.setattr(
        invitation_routes,
        "get_pending_invitation",
        lambda token: None,
    )

    response = client.get("/invitations/invalid-token")

    assert response.status_code == 400


def test_accept_invitation_verifies_otp_and_stores_authorisation(
    client,
    monkeypatch,
):
    """Successful OTP verification stores authorisation in the session."""
    invitation = SimpleNamespace(id=10)
    calls = {}

    monkeypatch.setattr(
        invitation_routes,
        "get_pending_invitation",
        lambda token: invitation,
    )

    def fake_verify(received_invitation, submitted_otp, ip_address=None):
        calls["invitation"] = received_invitation
        calls["otp"] = submitted_otp
        calls["ip_address"] = ip_address
        return "temporary-authorisation"

    monkeypatch.setattr(
        invitation_routes,
        "verify_activation_otp",
        fake_verify,
    )

    response = client.post(
        "/invitations/test-token",
        data={"otp": "123456"},
    )

    assert response.status_code == 302
    assert "/invitations/test-token/activate" in response.headers["Location"]
    assert calls["invitation"] is invitation
    assert calls["otp"] == "123456"

    with client.session_transaction() as session:
        assert session[invitation_routes.ACTIVATION_SESSION_ID] == 10
        assert (
            session[invitation_routes.ACTIVATION_SESSION_AUTH]
            == "temporary-authorisation"
        )


def test_accept_invitation_handles_invalid_otp(client, monkeypatch):
    """A rejected OTP does not create activation authorisation."""
    monkeypatch.setattr(
        invitation_routes,
        "get_pending_invitation",
        lambda token: SimpleNamespace(id=10),
    )

    def reject_otp(*args, **kwargs):
        raise invitation_routes.InvitationError("Invalid verification code.")

    monkeypatch.setattr(
        invitation_routes,
        "verify_activation_otp",
        reject_otp,
    )

    response = client.post(
        "/invitations/test-token",
        data={"otp": "000000"},
    )

    assert response.status_code == 400

    with client.session_transaction() as session:
        assert invitation_routes.ACTIVATION_SESSION_ID not in session
        assert invitation_routes.ACTIVATION_SESSION_AUTH not in session


def test_resend_otp_calls_service_and_redirects(client, monkeypatch):
    """The resend endpoint delegates OTP replacement to the service."""
    invitation = SimpleNamespace(id=10)
    calls = []

    monkeypatch.setattr(
        invitation_routes,
        "get_pending_invitation",
        lambda token: invitation,
    )
    monkeypatch.setattr(
        invitation_routes,
        "resend_activation_otp",
        lambda received, ip_address=None: calls.append(received),
    )

    response = client.post("/invitations/test-token/resend-otp")

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/invitations/test-token")
    assert calls == [invitation]


def test_activate_invitation_requires_verified_otp(client, monkeypatch):
    """Password setup is unavailable before OTP verification."""
    monkeypatch.setattr(
        invitation_routes,
        "get_pending_invitation",
        lambda token: SimpleNamespace(id=10),
    )

    response = client.get("/invitations/test-token/activate")

    assert response.status_code == 302
    assert response.headers["Location"].endswith(
        "/invitations/test-token"
    )


def test_activate_invitation_rejects_mismatched_passwords(
    client,
    monkeypatch,
):
    """The route rejects mismatched password confirmation."""
    monkeypatch.setattr(
        invitation_routes,
        "get_pending_invitation",
        lambda token: SimpleNamespace(id=10),
    )

    with client.session_transaction() as session:
        session[invitation_routes.ACTIVATION_SESSION_ID] = 10
        session[invitation_routes.ACTIVATION_SESSION_AUTH] = "valid-auth"

    response = client.post(
        "/invitations/test-token/activate",
        data={
            "password": "SecurePass1!",
            "confirm_password": "DifferentPass1!",
            "privacy_acknowledged": "yes",
        },
    )

    assert response.status_code == 400


def test_activate_invitation_completes_activation_and_clears_session(
    client,
    monkeypatch,
):
    """Successful activation consumes the session authorisation."""
    invitation = SimpleNamespace(id=10)
    calls = {}

    monkeypatch.setattr(
        invitation_routes,
        "get_pending_invitation",
        lambda token: invitation,
    )

    def fake_complete(**kwargs):
        calls.update(kwargs)
        return 25

    monkeypatch.setattr(
        invitation_routes,
        "complete_activation",
        fake_complete,
    )

    with client.session_transaction() as session:
        session[invitation_routes.ACTIVATION_SESSION_ID] = 10
        session[invitation_routes.ACTIVATION_SESSION_AUTH] = "valid-auth"

    response = client.post(
        "/invitations/test-token/activate",
        data={
            "password": "SecurePass1!",
            "confirm_password": "SecurePass1!",
            "privacy_acknowledged": "yes",
        },
    )

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")
    assert calls["invitation_id"] == 10
    assert calls["raw_authorisation"] == "valid-auth"
    assert calls["password"] == "SecurePass1!"
    assert calls["privacy_acknowledged"] is True

    with client.session_transaction() as session:
        assert invitation_routes.ACTIVATION_SESSION_ID not in session
        assert invitation_routes.ACTIVATION_SESSION_AUTH not in session


def test_manage_invitations_requires_login(client):
    """Unauthenticated users cannot access invitation management."""
    response = client.get("/invitations/manage")

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_student_cannot_manage_invitations(client, student_email):
    """A Student account cannot access administrator invitation functions."""
    login_as(client, student_email)

    response = client.get("/invitations/manage")

    assert response.status_code == 403


def test_admin_can_view_invitation_management(client, admin_email):
    """An authenticated Admin can access the management page."""
    login_as(client, admin_email)

    response = client.get("/invitations/manage")

    assert response.status_code == 200


def test_admin_can_create_invitation(
    client,
    admin_email,
    monkeypatch,
):
    """An Admin can submit an invitation through the management route."""
    login_as(client, admin_email)
    calls = {}

    def fake_create_invitation(**kwargs):
        calls["email"] = kwargs["email"]
        calls["role_name"] = kwargs["role_name"]
        calls["actor_id"] = kwargs["actor"].id
        return 42

    monkeypatch.setattr(
        invitation_routes,
        "create_invitation",
        fake_create_invitation,
    )

    response = client.post(
        "/invitations/manage",
        data={
            "email": "newstudent@leedstrinity.ac.uk",
            "role_name": "Student",
        },
    )

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/invitations/manage")
    assert calls["email"] == "newstudent@leedstrinity.ac.uk"
    assert calls["role_name"] == "Student"
    assert calls["actor_id"] is not None


def test_admin_resend_rejects_invalid_user_id(
    client,
    admin_email,
    monkeypatch,
):
    """Invalid account IDs are rejected before calling the service."""
    login_as(client, admin_email)
    called = []

    monkeypatch.setattr(
        invitation_routes,
        "resend_invitation",
        lambda **kwargs: called.append(kwargs),
    )

    response = client.post(
        "/invitations/manage/resend",
        data={"user_id": "invalid"},
    )

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/invitations/manage")
    assert called == []


def test_admin_can_resend_invitation(
    client,
    admin_email,
    monkeypatch,
):
    """A valid administrator resend request delegates to the service."""
    login_as(client, admin_email)
    calls = {}

    def fake_resend(**kwargs):
        calls["user_id"] = kwargs["user_id"]
        calls["actor_id"] = kwargs["actor"].id

    monkeypatch.setattr(
        invitation_routes,
        "resend_invitation",
        fake_resend,
    )

    response = client.post(
        "/invitations/manage/resend",
        data={"user_id": "42"},
    )

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/invitations/manage")
    assert calls["user_id"] == 42
    assert calls["actor_id"] is not None


def test_student_cannot_resend_invitation(
    client,
    student_email,
    monkeypatch,
):
    """A Student cannot invoke the administrator resend endpoint."""
    login_as(client, student_email)
    called = []

    monkeypatch.setattr(
        invitation_routes,
        "resend_invitation",
        lambda **kwargs: called.append(kwargs),
    )

    response = client.post(
        "/invitations/manage/resend",
        data={"user_id": "42"},
    )

    assert response.status_code == 403
    assert called == []


def test_invitation_management_post_requires_csrf(
    app,
    client,
    admin_email,
):
    """The invitation management POST endpoint rejects missing CSRF tokens."""
    login_as(client, admin_email)
    app.config["WTF_CSRF_ENABLED"] = True

    response = client.post(
        "/invitations/manage",
        data={
            "email": "newstudent@leedstrinity.ac.uk",
            "role_name": "Student",
        },
    )

    assert response.status_code == 400
