
import base64
import time
from datetime import datetime, timedelta, timezone

import pyotp
import pytest
from sqlalchemy import select

from app import create_app
from app.extensions import db
from app.models import AuditLog, Role, User, UserRole, UserMFA
from app.routes import auth as auth_routes
from app.services.email_security import (
    encrypt_email,
    generate_email_lookup_hash,
)
from app.services.password_security import hash_password
from app.services.mfa_security import decrypt_totp_secret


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
        "MFA_ENCRYPTION_KEY": base64.b64encode(
            b"M" * 32
        ).decode("utf-8"),
        "MFA_ENCRYPTION_KEY_VERSION": "v1",
    }

    # Apply test configuration before database extensions are initialised.
    application = create_app(test_config)

    with application.app_context():
        db.create_all()

        db.session.add_all([
            Role(name="Student", description="Student support access."),
            Role(name="Staff", description="Staff support access."),
            Role(name="Admin", description="Administrative access."),
            Role(name="Superadmin", description="System-wide administration."),
        ])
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
    role_name="Student",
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

        role = db.session.query(Role).filter_by(name=role_name).first()

        db.session.add(
            UserRole(
                user_id=user.id,
                role_id=role.id,
                assigned_by=None,
            )
        )

        db.session.commit()
        return user.id


def get_user_totp_secret(app, user_id):
    """Retrieve and decrypt a user's TOTP secret for test verification."""
    with app.app_context():
        record = db.session.query(UserMFA).filter_by(
            user_id=user_id
        ).first()

        assert record is not None

        return decrypt_totp_secret(
            record.secret_ciphertext,
            record.secret_nonce,
            record.key_version,
        )


def _invalid_totp_code(secret):
    """Return a code that is outside the current TOTP drift window."""
    totp = pyotp.TOTP(secret)
    current_step = int(time.time() // totp.interval)
    valid_codes = {
        totp.at(step * totp.interval)
        for step in (current_step - 1, current_step, current_step + 1)
    }
    return next(
        f"{candidate:06d}"
        for candidate in range(1_000_000)
        if f"{candidate:06d}" not in valid_codes
    )


def begin_privileged_enrolment(client, email):
    """Authenticate a privileged user and initialise their MFA setup."""
    login_response = client.post(
        "/login",
        data={
            "email": email,
            "password": "SecurePassword123!",
        },
    )

    assert login_response.status_code == 302
    assert "/mfa/setup" in login_response.headers["Location"]

    setup_page = client.get("/mfa/setup")
    assert setup_page.status_code == 200
    assert setup_page.headers["Cache-Control"] == "no-store, no-cache, private"
    assert setup_page.headers["Pragma"] == "no-cache"
    assert setup_page.headers["Expires"] == "0"


def test_dashboard_requires_authentication(client):
    """Unauthenticated users must be redirected to login."""
    response = client.get("/dashboard")

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_active_student_can_login(app, client):
    """Students can authenticate using their password."""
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
    assert b"data-login-toast" in response.data
    assert b"Student" in response.data
    assert (
        b"Access your student support workspace to manage support requests, "
        b"find university resources and stay informed about important "
        b"updates. Support LTU brings student support information and "
        b"services together in one place."
    ) in response.data
    assert b"Support Requests" in response.data
    assert b"University Resources" in response.data
    assert b"Announcements" in response.data
    assert b"Account Information" in response.data
    assert b"Alex Morgan" not in response.data
    assert b"Student example" not in response.data

    with app.app_context():
        user = db.session.scalar(
            select(User).where(
                User.email_lookup_hash
                == generate_email_lookup_hash("student@leedstrinity.ac.uk")
            )
        )
        assert user.last_login_at is not None

    # Flash messages are consumed by the response, so refreshing the page
    # cannot replay a previous login confirmation.
    assert b"You are successfully signed in." not in client.get("/dashboard").data
    assert b"You are successfully signed in." not in client.get("/dashboard").data


def test_superadmin_dashboard_hides_account_id_and_roles(app, client):
    user_id = create_test_user(
        app,
        email="superadmin@leedstrinity.ac.uk",
        role_name="Superadmin",
    )
    login_response = client.post(
        "/login",
        data={"email": "superadmin@leedstrinity.ac.uk", "password": "SecurePassword123!"},
    )
    assert login_response.headers["Location"].endswith("/mfa/setup")
    assert client.get("/mfa/setup").status_code == 200
    secret = get_user_totp_secret(app, user_id)
    client.post("/mfa/verify", data={"code": pyotp.TOTP(secret).now()})
    page = client.get("/dashboard")
    assert b"SuperAdmin Dashboard" in page.data
    assert b"Account ID" not in page.data
    assert b"Assigned role(s)" not in page.data
    assert f"<dd>{user_id}</dd>".encode() not in page.data


def test_privileged_user_must_complete_mfa_before_dashboard(app, client):
    """A privileged user's password alone must not establish authentication."""
    user_id = create_test_user(
        app,
        email="staff@leedstrinity.ac.uk",
        role_name="Staff",
    )

    response = client.post(
        "/login",
        data={
            "email": "staff@leedstrinity.ac.uk",
            "password": "SecurePassword123!",
        },
    )

    assert response.status_code == 302
    assert "/mfa/setup" in response.headers["Location"]

    with app.app_context():
        assert db.session.get(User, user_id).last_login_at is None

    dashboard_response = client.get("/dashboard")

    assert dashboard_response.status_code == 302
    assert "/login" in dashboard_response.headers["Location"]


def test_password_login_rotates_old_session_before_mfa_challenge(app, client):
    """A known pre-login session ID cannot access a pending MFA challenge."""
    user_id = create_test_user(
        app,
        email="staff@leedstrinity.ac.uk",
        role_name="Staff",
    )

    # Give the unauthenticated browser an existing server-side session ID.
    with client.session_transaction() as pre_auth_session:
        pre_auth_session["pre_auth_marker"] = "old-session"
    previous_cookie = client.get_cookie("session")
    assert previous_cookie is not None

    response = client.post(
        "/login",
        data={
            "email": "staff@leedstrinity.ac.uk",
            "password": "SecurePassword123!",
        },
    )

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/mfa/setup")
    pending_cookie = client.get_cookie("session")
    assert pending_cookie is not None
    assert pending_cookie.value != previous_cookie.value

    # A client retaining the old ID must get no pending challenge state.
    old_session_client = app.test_client()
    old_session_client.set_cookie("session", previous_cookie.value)
    old_id_response = old_session_client.get("/mfa/setup")
    assert old_id_response.status_code == 302
    assert old_id_response.headers["Location"].endswith("/login")

    # The newly rotated session still completes setup and verification.
    setup_page = client.get("/mfa/setup")
    assert setup_page.status_code == 200
    secret = get_user_totp_secret(app, user_id)
    verified = client.post(
        "/mfa/verify",
        data={"code": pyotp.TOTP(secret).now()},
    )
    assert verified.status_code == 302
    assert verified.headers["Location"].endswith("/dashboard")


def test_privileged_user_can_enrol_and_login_with_totp(app, client):
    """A Staff account can enrol in TOTP and complete its first login."""
    user_id = create_test_user(
        app,
        email="staff@leedstrinity.ac.uk",
        role_name="Staff",
    )

    begin_privileged_enrolment(
        client,
        "staff@leedstrinity.ac.uk",
    )

    with app.app_context():
        record = db.session.query(UserMFA).filter_by(
            user_id=user_id
        ).first()

        assert record is not None
        assert record.enabled is False
        assert record.enabled_at is None

    secret = get_user_totp_secret(app, user_id)
    code = pyotp.TOTP(secret).now()

    setup_response = client.post(
        "/mfa/verify",
        data={"code": code},
        follow_redirects=True,
    )

    assert setup_response.status_code == 200
    assert b"Staff" in setup_response.data

    with app.app_context():
        record = db.session.query(UserMFA).filter_by(
            user_id=user_id
        ).first()

        assert record.enabled is True
        assert record.enabled_at is not None
        assert record.last_verified_step is not None
        assert db.session.get(User, user_id).last_login_at is not None


def test_privileged_user_must_verify_totp_on_subsequent_login(app, client):
    """An enrolled privileged user must provide a TOTP code on every login."""
    user_id = create_test_user(
        app,
        email="admin@leedstrinity.ac.uk",
        role_name="Admin",
    )

    # Complete initial enrolment.
    begin_privileged_enrolment(
        client,
        "admin@leedstrinity.ac.uk",
    )

    secret = get_user_totp_secret(app, user_id)

    setup_code = pyotp.TOTP(secret).now()

    setup_response = client.post(
        "/mfa/verify",
        data={"code": setup_code},
        follow_redirects=True,
    )

    assert setup_response.status_code == 200
    assert b"Admin" in setup_response.data

    with app.app_context():
        last_login_after_enrollment = db.session.get(User, user_id).last_login_at
        assert last_login_after_enrollment is not None

    client.post("/logout")

    # Password authentication must lead to the second factor.
    login_response = client.post(
        "/login",
        data={
            "email": "admin@leedstrinity.ac.uk",
            "password": "SecurePassword123!",
        },
    )

    assert login_response.status_code == 302
    assert "/mfa/verify" in login_response.headers["Location"]
    with app.app_context():
        assert db.session.get(User, user_id).last_login_at == last_login_after_enrollment
    verify_page = client.get("/mfa/verify")
    assert verify_page.status_code == 200
    assert verify_page.headers["Cache-Control"] == "no-store, no-cache, private"
    assert verify_page.headers["Pragma"] == "no-cache"
    assert verify_page.headers["Expires"] == "0"

    dashboard_response = client.get("/dashboard")
    assert dashboard_response.status_code == 302
    assert "/login" in dashboard_response.headers["Location"]

    # Use the next TOTP time-step to avoid replaying the enrolment code.
    totp = pyotp.TOTP(secret)
    next_step = int(time.time() // totp.interval) + 1
    verification_code = totp.at(next_step * totp.interval)

    verification_response = client.post(
        "/mfa/verify",
        data={"code": verification_code},
        follow_redirects=True,
    )

    assert verification_response.status_code == 200
    assert b"Admin" in verification_response.data

    with app.app_context():
        user = db.session.get(User, user_id)
        assert user.last_login_at is not None


def test_invalid_totp_code_does_not_authenticate_privileged_user(app, client):
    """An invalid TOTP code must not establish an authenticated session."""
    create_test_user(
        app,
        email="staff@leedstrinity.ac.uk",
        role_name="Staff",
    )

    begin_privileged_enrolment(
        client,
        "staff@leedstrinity.ac.uk",
    )

    response = client.post(
        "/mfa/verify",
        data={"code": "000000"},
    )

    assert response.status_code == 401
    assert response.headers["Cache-Control"] == "no-store, no-cache, private"
    assert response.headers["Pragma"] == "no-cache"

    dashboard_response = client.get("/dashboard")

    assert dashboard_response.status_code == 302
    assert "/login" in dashboard_response.headers["Location"]

    with app.app_context():
        user = db.session.scalar(
            select(User).where(
                User.email_lookup_hash
                == generate_email_lookup_hash("staff@leedstrinity.ac.uk")
            )
        )
        assert user.last_login_at is None
        assert user.mfa_record.failed_attempts == 1
        events = db.session.query(AuditLog).filter_by(
            action="MFA_VERIFICATION_FAILED",
        ).all()
        assert events
        assert all("000000" not in (event.reason or "") for event in events)


@pytest.mark.parametrize("role_name", ["Staff", "Admin", "Superadmin"])
def test_all_privileged_roles_require_mfa(app, client, role_name):
    email = f"{role_name.lower()}@leedstrinity.ac.uk"
    create_test_user(app, email=email, role_name=role_name)

    response = client.post(
        "/login",
        data={"email": email, "password": "SecurePassword123!"},
    )

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/mfa/setup")
    assert client.get("/dashboard").status_code == 302


def test_mfa_failure_limit_is_temporary_and_does_not_lock_account(app, client):
    """Changing source IPs must not evade the account throttle or lock the user."""
    user_id = create_test_user(
        app,
        email="staff@leedstrinity.ac.uk",
        role_name="Staff",
    )
    begin_privileged_enrolment(client, "staff@leedstrinity.ac.uk")

    secret = get_user_totp_secret(app, user_id)
    invalid_code = _invalid_totp_code(secret)
    for attempt in range(5):
        remote = {"REMOTE_ADDR": f"198.51.100.{attempt + 20}"}
        response = client.post(
            "/mfa/verify",
            data={"code": invalid_code},
            environ_base=remote,
        )
        assert response.status_code == (429 if attempt == 4 else 401)

    with app.app_context():
        user = db.session.get(User, user_id)
        assert user.status == "ACTIVE"
        assert user.locked_until is None
        assert user.mfa_record.failed_attempts == 5
        assert user.mfa_record.failure_window_started_at is not None

    blocked = client.post(
        "/mfa/verify",
        data={"code": invalid_code},
        environ_base={"REMOTE_ADDR": "198.51.100.30"},
    )
    assert blocked.status_code == 429
    assert 1 <= int(blocked.headers["Retry-After"]) <= 60
    assert blocked.headers["Cache-Control"] == "no-store, no-cache, private"


def test_correct_totp_is_not_denied_during_account_failure_window(app, client):
    """A legitimate unused code must remain usable during the short throttle."""
    user_id = create_test_user(
        app,
        email="staff@leedstrinity.ac.uk",
        role_name="Staff",
    )
    begin_privileged_enrolment(client, "staff@leedstrinity.ac.uk")
    secret = get_user_totp_secret(app, user_id)
    invalid_code = _invalid_totp_code(secret)

    for attempt in range(5):
        response = client.post(
            "/mfa/verify",
            data={"code": invalid_code},
            environ_base={"REMOTE_ADDR": f"198.51.100.{attempt + 40}"},
        )
    assert response.status_code == 429

    valid_response = client.post(
        "/mfa/verify",
        data={"code": pyotp.TOTP(secret).now()},
        follow_redirects=False,
        environ_base={"REMOTE_ADDR": "198.51.100.50"},
    )

    assert valid_response.status_code == 302
    assert valid_response.headers["Location"].endswith("/dashboard")
    with client.session_transaction() as logged_in:
        assert "_user_id" in logged_in
    with app.app_context():
        user = db.session.get(User, user_id)
        assert user.mfa_record.failed_attempts == 0
        assert user.last_login_at is not None


def test_pending_mfa_session_expires_at_deadline(app, client, monkeypatch):
    user_id = create_test_user(
        app,
        email="admin@leedstrinity.ac.uk",
        role_name="Admin",
    )
    response = client.post(
        "/login",
        data={
            "email": "admin@leedstrinity.ac.uk",
            "password": "SecurePassword123!",
        },
    )
    assert response.status_code == 302

    monkeypatch.setattr(auth_routes.time, "time", lambda: 1000)
    with client.session_transaction() as pending:
        pending["pending_mfa_expires_at"] = 1000

    expired = client.get("/mfa/verify")
    assert expired.status_code == 302
    assert expired.headers["Location"].endswith("/login")
    assert client.get("/dashboard").status_code == 302
    with app.app_context():
        assert db.session.query(UserMFA).filter_by(user_id=user_id).first() is None


def test_cancelled_mfa_challenge_does_not_update_login_timestamp(app, client):
    user_id = create_test_user(
        app,
        email="staff@leedstrinity.ac.uk",
        role_name="Staff",
    )
    response = client.post(
        "/login",
        data={
            "email": "staff@leedstrinity.ac.uk",
            "password": "SecurePassword123!",
        },
    )
    assert response.status_code == 302

    cancelled = client.post("/mfa/cancel")
    assert cancelled.status_code == 302
    assert client.get("/dashboard").status_code == 302
    with app.app_context():
        assert db.session.get(User, user_id).last_login_at is None
        assert db.session.query(UserMFA).filter_by(user_id=user_id).first() is None


def test_mfa_setup_shows_local_qr_and_hides_manual_secret_by_default(app, client):
    user_id = create_test_user(
        app,
        email="staff@leedstrinity.ac.uk",
        role_name="Staff",
    )
    begin_privileged_enrolment(client, "staff@leedstrinity.ac.uk")
    secret = get_user_totp_secret(app, user_id)
    page = client.get("/mfa/setup")
    assert b"data:image/svg+xml;base64," in page.data
    assert b"QR scanning is unavailable?" not in page.data
    assert secret.encode() not in page.data


def test_mfa_post_requires_csrf_token(app, client):
    create_test_user(
        app,
        email="staff@leedstrinity.ac.uk",
        role_name="Staff",
    )
    begin_privileged_enrolment(client, "staff@leedstrinity.ac.uk")
    app.config["WTF_CSRF_ENABLED"] = True

    response = client.post("/mfa/verify", data={"code": "123456"})

    assert response.status_code == 400
    assert response.headers["Cache-Control"] == "no-store, no-cache, private"


def test_mfa_ip_rate_limit_remains_enabled(app, client):
    remote = {"REMOTE_ADDR": "198.51.100.77"}
    create_test_user(
        app,
        email="admin@leedstrinity.ac.uk",
        role_name="Admin",
    )
    login_response = client.post(
        "/login",
        data={
            "email": "admin@leedstrinity.ac.uk",
            "password": "SecurePassword123!",
        },
        environ_base=remote,
    )
    assert login_response.status_code == 302
    setup_response = client.get("/mfa/setup", environ_base=remote)
    assert setup_response.status_code == 200

    statuses = [
        client.get("/mfa/verify", environ_base=remote).status_code
        for _ in range(11)
    ]
    assert statuses[:10] == [200] * 10
    assert statuses[10] == 429


def test_decryption_failure_does_not_authenticate_or_log_secret(app, client):
    user_id = create_test_user(
        app,
        email="staff@leedstrinity.ac.uk",
        role_name="Staff",
    )
    begin_privileged_enrolment(client, "staff@leedstrinity.ac.uk")
    secret = get_user_totp_secret(app, user_id)
    code = pyotp.TOTP(secret).now()
    enrolled = client.post("/mfa/verify", data={"code": code})
    assert enrolled.status_code == 302
    client.post("/logout")

    with app.app_context():
        record = db.session.query(UserMFA).filter_by(user_id=user_id).first()
        record.secret_ciphertext = bytes([record.secret_ciphertext[0] ^ 1]) + record.secret_ciphertext[1:]
        db.session.commit()
        previous_login = db.session.get(User, user_id).last_login_at

    login_response = client.post(
        "/login",
        data={
            "email": "staff@leedstrinity.ac.uk",
            "password": "SecurePassword123!",
        },
    )
    assert login_response.status_code == 302
    failed = client.post("/mfa/verify", data={"code": "123456"})

    assert failed.status_code == 503
    assert failed.headers["Cache-Control"] == "no-store, no-cache, private"
    assert secret.encode() not in failed.data
    assert client.get("/dashboard").status_code == 302
    with app.app_context():
        user = db.session.get(User, user_id)
        assert user.last_login_at == previous_login
        event = db.session.query(AuditLog).filter_by(
            action="MFA_SECRET_DECRYPTION_FAILED",
        ).one()
        assert secret not in (event.reason or "")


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
        user.locked_until = (
            datetime.now(timezone.utc) - timedelta(minutes=1)
        )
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
