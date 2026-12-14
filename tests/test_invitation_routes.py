"""HTTP route tests for Support LTU invitation and account activation."""

import base64
from types import SimpleNamespace

import pyotp
import pytest
from sqlalchemy import select

from app import create_app
from app.extensions import db
from app.models import Role, User, UserRole
from app.services.mfa_security import decrypt_totp_secret
from app.services.email_security import (
    encrypt_email,
    generate_email_lookup_hash,
)
from app.services.password_security import hash_password
from app.routes import invitations as invitation_routes
from app.services import invitation_service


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
        "MFA_ENCRYPTION_KEY": base64.b64encode(b"M" * 32).decode(),
        "MFA_ENCRYPTION_KEY_VERSION": "v1",
        "OTP_PEPPER": "test-otp-pepper",
        "PRIVACY_NOTICE_VERSION": "1.0-test",
        "SERVER_NAME": "localhost",
    }

    application = create_app(config)

    with application.app_context():
        db.create_all()

        admin_role = Role(name="Admin")
        student_role = Role(name="Student")
        staff_role = Role(name="Staff")
        superadmin_role = Role(name="Superadmin")
        db.session.add_all([admin_role, student_role, staff_role, superadmin_role])
        db.session.flush()

        accounts = (
            ("admin@leedstrinity.ac.uk", admin_role),
            ("student@leedstrinity.ac.uk", student_role),
            ("superadmin@leedstrinity.ac.uk", superadmin_role),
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
        from app.services.access_control import seed_access_control
        seed_access_control()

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
    """Authenticate through the real login and mandatory Admin MFA endpoints.

    Student accounts complete password authentication only. Privileged accounts
    must enrol in TOTP on first login and verify a fresh code before Flask-Login
    creates an authenticated session.
    """
    response = client.post(
        "/login",
        data={
            "email": email,
            "password": TEST_PASSWORD,
        },
        follow_redirects=False,
    )

    assert response.status_code == 302, (
        f"Password login did not redirect for {email}: "
        f"HTTP {response.status_code}"
    )

    # Students do not have mandatory MFA and should reach the dashboard.
    if response.headers.get("Location", "").endswith("/dashboard"):
        return

    setup_location = response.headers.get("Location", "")
    assert setup_location.endswith("/mfa/setup"), (
        f"Unexpected post-password destination for {email}: "
        f"{setup_location}"
    )

    setup_response = client.get("/mfa/setup")
    assert setup_response.status_code == 200, (
        f"MFA setup page failed for {email}: "
        f"HTTP {setup_response.status_code}"
    )

    # The setup page creates the encrypted TOTP record. Decrypt it using the
    # configured key version, then submit a real time-based one-time password.
    with client.application.app_context():
        user = db.session.scalar(
            select(User).where(
                User.email_lookup_hash == generate_email_lookup_hash(email)
            )
        )
        assert user is not None, f"Test account not found: {email}"

        mfa_record = user.mfa_record
        assert mfa_record is not None, (
            f"MFA setup did not create a record for {email}"
        )

        secret = decrypt_totp_secret(
            mfa_record.secret_ciphertext,
            mfa_record.secret_nonce,
            mfa_record.key_version,
        )

    verification_response = client.post(
        "/mfa/verify",
        data={"code": pyotp.TOTP(secret).now()},
        follow_redirects=False,
    )

    assert verification_response.status_code == 302, (
        f"MFA verification failed for {email}: "
        f"HTTP {verification_response.status_code}"
    )

    assert verification_response.headers.get("Location", "").endswith(
        "/dashboard"
    ), (
        f"MFA verification did not redirect to dashboard for {email}: "
        f"{verification_response.headers.get('Location', '')}"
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


def test_admin_management_page_shows_allowed_roles_and_managed_accounts(
    client,
    admin_email,
):
    """The management page renders its role options and account context."""
    login_as(client, admin_email)

    response = client.get("/invitations/manage")

    assert response.status_code == 200
    assert b'<option value="Student">Student</option>' in response.data
    assert b'<option value="Staff">Staff</option>' in response.data
    assert b"student@leedstrinity.ac.uk" in response.data
    # Admins may not create Admin accounts.
    assert b'<option value="Admin">Admin</option>' not in response.data


def test_resend_form_posts_user_id_to_existing_route(
    app,
    client,
    admin_email,
    monkeypatch,
):
    """The rendered resend form submits the ID expected by its route."""
    with app.app_context():
        student_role = db.session.scalar(
            select(Role).where(Role.name == "Student")
        )
        ciphertext, nonce, key_version = encrypt_email(
            "invitedstudent@leedstrinity.ac.uk"
        )
        invited_user = User(
            email_ciphertext=ciphertext,
            email_nonce=nonce,
            email_key_version=key_version,
            email_lookup_hash=generate_email_lookup_hash(
                "invitedstudent@leedstrinity.ac.uk"
            ),
            password_hash=None,
            status="INVITED",
            failed_login_attempts=0,
        )
        db.session.add(invited_user)
        db.session.flush()
        db.session.add(
            UserRole(
                user_id=invited_user.id,
                role_id=student_role.id,
                assigned_by=None,
            )
        )
        db.session.commit()
        invited_user_id = invited_user.id

    login_as(client, admin_email)
    calls = []
    monkeypatch.setattr(
        invitation_routes,
        "resend_invitation",
        lambda **kwargs: calls.append(kwargs),
    )

    page = client.get("/invitations/manage")
    assert page.status_code == 200
    assert b"invitedstudent@leedstrinity.ac.uk" in page.data
    assert b'name="user_id"' in page.data
    assert f'value="{invited_user_id}"'.encode() in page.data
    assert b'action="/invitations/manage/resend"' in page.data

    response = client.post(
        "/invitations/manage/resend",
        data={"user_id": str(invited_user_id)},
    )

    assert response.status_code == 302
    assert calls and calls[0]["user_id"] == invited_user_id


def test_student_cannot_manage_invitations(client, student_email):
    """A Student account cannot access administrator invitation functions."""
    login_as(client, student_email)

    # Route authorization must hold even if a user bypasses the admin UI.
    response = client.get("/invitations/manage")

    assert response.status_code == 403


def test_admin_can_view_invitation_management(client, admin_email):
    """An authenticated Admin can access the management page."""
    login_as(client, admin_email)

    response = client.get("/invitations/manage")

    assert response.status_code == 200


def test_superadmin_can_invite_admin(client, monkeypatch):
    """The Superadmin role may assign Admin, while route checks still apply."""
    login_as(client, "superadmin@leedstrinity.ac.uk")
    page = client.get("/invitations/manage")
    assert page.status_code == 200
    assert b'<option value="Admin">Admin</option>' in page.data

    calls = {}

    def fake_create_invitation(**kwargs):
        calls["email"] = kwargs["email"]
        calls["role_name"] = kwargs["role_name"]
        return 43

    monkeypatch.setattr(invitation_routes, "create_invitation", fake_create_invitation)
    response = client.post(
        "/invitations/manage",
        data={
            "email": "new.admin@leedstrinity.ac.uk",
            "role_name": "Admin",
            "first_name": "New",
            "last_name": "Administrator",
        },
    )
    assert response.status_code == 302
    assert calls == {"email": "new.admin@leedstrinity.ac.uk", "role_name": "Admin"}


def test_staff_invitation_activation_then_required_mfa(app, client, monkeypatch):
    """An invitee completes email verification and password setup before MFA login."""
    login_as(client, "admin@leedstrinity.ac.uk")
    delivered = {}

    def capture_delivery(user, raw_token, otp):
        delivered.update(token=raw_token, otp=otp)

    monkeypatch.setattr(invitation_service, "_deliver_invitation", capture_delivery)
    created = client.post(
        "/invitations/manage",
        data={"email": "new.staff@leedstrinity.ac.uk", "role_name": "Staff", "first_name": "New", "last_name": "Staff"},
    )
    assert created.status_code == 302
    assert delivered["token"]
    assert delivered["otp"]
    client.post("/logout")

    # Verify the separate emailed code before the server will accept a password.
    accept_url = f"/invitations/{delivered['token']}"
    page = client.get(accept_url)
    assert page.status_code == 200
    verified = client.post(accept_url, data={"otp": delivered["otp"]})
    assert verified.status_code == 302

    activated = client.post(
        f"{accept_url}/activate",
        data={
            "password": TEST_PASSWORD,
            "confirm_password": TEST_PASSWORD,
            "privacy_acknowledged": "yes",
        },
    )
    assert activated.status_code == 302

    with app.app_context():
        user = db.session.scalar(
            select(User).where(
                User.email_lookup_hash
                == generate_email_lookup_hash("new.staff@leedstrinity.ac.uk")
            )
        )
        assert user is not None
        assert user.status == "ACTIVE"

    # Activation alone creates no authenticated session; the Staff member must
    # enrol and verify a fresh TOTP before the dashboard becomes available.
    login = client.post(
        "/login",
        data={"email": "new.staff@leedstrinity.ac.uk", "password": TEST_PASSWORD},
    )
    assert login.headers["Location"].endswith("/mfa/setup")
    assert client.get("/dashboard").status_code == 302
    assert client.get("/mfa/setup").status_code == 200
    with app.app_context():
        user = db.session.scalar(
            select(User).where(
                User.email_lookup_hash
                == generate_email_lookup_hash("new.staff@leedstrinity.ac.uk")
            )
        )
        secret = decrypt_totp_secret(
            user.mfa_record.secret_ciphertext,
            user.mfa_record.secret_nonce,
            user.mfa_record.key_version,
        )
    mfa = client.post("/mfa/verify", data={"code": pyotp.TOTP(secret).now()})
    assert mfa.status_code == 302
    assert mfa.headers["Location"].endswith("/dashboard")
    assert client.get("/dashboard").status_code == 200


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
            "first_name": "New",
            "last_name": "Student",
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
