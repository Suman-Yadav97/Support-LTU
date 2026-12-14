import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier

import pyotp
import pytest
from flask_migrate import upgrade
from sqlalchemy import inspect, text

from app import create_app
from app.extensions import db
from app.models import User, UserMFA
from app.services import mfa_security
from app.services.mfa_security import (
    consume_totp_step,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_totp_secret,
    mfa_retry_after,
    register_mfa_failure,
    validate_mfa_configuration,
    verify_totp_code,
)


@pytest.fixture
def app():
    application = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-secret-key",
        "SQLALCHEMY_DATABASE_URI": "sqlite://",
        "MFA_ENCRYPTION_KEY": base64.b64encode(b"M" * 32).decode(),
        "MFA_ENCRYPTION_KEY_VERSION": "test-v1",
    })

    with application.app_context():
        db.create_all()

    yield application

    with application.app_context():
        db.session.remove()
        db.drop_all()
        db.session.remove()


def _create_mfa_record(enabled=False):
    user = User(
        email_ciphertext=b"encrypted-email",
        email_nonce=b"123456789012",
        email_key_version="v1",
        email_lookup_hash="a" * 64,
        status="ACTIVE",
    )
    db.session.add(user)
    db.session.flush()

    secret = generate_totp_secret()
    ciphertext, nonce, version = encrypt_totp_secret(secret)
    record = UserMFA(
        user_id=user.id,
        secret_ciphertext=ciphertext,
        secret_nonce=nonce,
        key_version=version,
        enabled=enabled,
    )
    db.session.add(record)
    db.session.commit()
    return user.id, record.id


def test_totp_secret_is_encrypted_and_decrypted(app):
    """A database copy must not expose the authenticator secret as plaintext."""
    with app.app_context():
        secret = generate_totp_secret()
        ciphertext, nonce, version = encrypt_totp_secret(secret)

        assert ciphertext != secret.encode()
        assert version == "test-v1"
        assert decrypt_totp_secret(ciphertext, nonce, version) == secret


def test_valid_totp_code_is_accepted(app):
    """A correctly generated code must pass the configured TOTP check."""
    with app.app_context():
        secret = generate_totp_secret()
        code = pyotp.TOTP(secret).now()

        assert verify_totp_code(secret, code) is not None


def test_totp_code_cannot_be_reused(app):
    """An accepted time-step must not authorize a second authentication."""
    with app.app_context():
        secret = generate_totp_secret()
        code = pyotp.TOTP(secret).now()

        accepted_step = verify_totp_code(secret, code)

        assert accepted_step is not None
        assert verify_totp_code(
            secret,
            code,
            last_verified_step=accepted_step,
        ) is None


@pytest.mark.parametrize("code", ["", "123", "abcdef", "1234567", None])
def test_malformed_totp_codes_are_rejected(app, code):
    """Reject malformed input before treating it as an authenticator code."""
    with app.app_context():
        secret = generate_totp_secret()
        assert verify_totp_code(secret, code) is None


def test_missing_mfa_key_is_rejected_at_startup():
    """Do not start an app that could create unverifiable MFA records."""
    with pytest.raises(RuntimeError, match="MFA_ENCRYPTION_KEY is not configured"):
        create_app({
            "SECRET_KEY": "test-secret-key",
            "MFA_ENCRYPTION_KEY": None,
            "MFA_ENCRYPTION_KEY_VERSION": "v1",
        })


@pytest.mark.parametrize(
    "overrides, message",
    [
        ({"MFA_ENCRYPTION_KEY": "not-valid-base64%"}, "valid Base64"),
        (
            {"MFA_ENCRYPTION_KEY": base64.b64encode(b"short").decode()},
            "exactly 32 bytes",
        ),
        ({"MFA_ENCRYPTION_KEY_VERSION": None}, "KEY_VERSION"),
        ({"MFA_ENCRYPTION_KEY_VERSION": "bad version"}, "KEY_VERSION"),
    ],
)
def test_invalid_mfa_configuration_is_rejected_at_startup(overrides, message):
    """Reject invalid key sizes and versions before serving authentication."""
    config = {
        "SECRET_KEY": "test-secret-key",
        "MFA_ENCRYPTION_KEY": base64.b64encode(b"M" * 32).decode(),
        "MFA_ENCRYPTION_KEY_VERSION": "test-v1",
    }
    config.update(overrides)

    with pytest.raises(RuntimeError, match=message):
        create_app(config)


def test_mfa_key_must_not_reuse_application_or_email_key():
    """Key separation limits the impact of compromise of any one key."""
    encoded = base64.b64encode(b"M" * 32).decode()
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        validate_mfa_configuration({
            "SECRET_KEY": encoded,
            "MFA_ENCRYPTION_KEY": encoded,
            "MFA_ENCRYPTION_KEY_VERSION": "test-v1",
        })

    with pytest.raises(RuntimeError, match="EMAIL_ENCRYPTION_KEY"):
        validate_mfa_configuration({
            "SECRET_KEY": "test-secret-key",
            "EMAIL_ENCRYPTION_KEY": encoded,
            "MFA_ENCRYPTION_KEY": encoded,
            "MFA_ENCRYPTION_KEY_VERSION": "test-v1",
        })


def test_decryption_rejects_key_version_mismatch(app):
    """Do not decrypt stored secrets under an unrecorded key version."""
    with app.app_context():
        secret = generate_totp_secret()
        ciphertext, nonce, version = encrypt_totp_secret(secret)

        with pytest.raises(RuntimeError, match="Unsupported MFA encryption"):
            decrypt_totp_secret(ciphertext, nonce, version + "-old")


def test_decryption_rejects_tampered_ciphertext_and_nonce(app):
    """AES-GCM authentication must reject modified secret storage data."""
    with app.app_context():
        secret = generate_totp_secret()
        ciphertext, nonce, version = encrypt_totp_secret(secret)

        tampered = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
        with pytest.raises(ValueError, match="decryption failed"):
            decrypt_totp_secret(tampered, nonce, version)

        with pytest.raises(ValueError):
            decrypt_totp_secret(ciphertext, b"bad-nonce", version)


def test_all_migrations_upgrade_a_fresh_database(tmp_path):
    """Apply the full schema and verify role policy seeds on isolated SQLite.

    This catches a migration that creates tables but seeds a broader Admin
    role than the service-level delegation policy allows.
    """
    database_path = tmp_path / "portal-migration.sqlite"
    application = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-secret-key",
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{database_path.as_posix()}",
        "MFA_ENCRYPTION_KEY": base64.b64encode(b"M" * 32).decode(),
        "MFA_ENCRYPTION_KEY_VERSION": "test-v1",
    })

    with application.app_context():
        upgrade(directory="migrations")
        columns = {
            column["name"]
            for column in inspect(db.engine).get_columns("user_mfa")
        }
        user_columns = {
            column["name"]
            for column in inspect(db.engine).get_columns("users")
        }
        revision = db.session.execute(
            text("SELECT version_num FROM alembic_version")
        ).scalar_one()

        assert "failed_attempts" in columns
        assert "failure_window_started_at" in columns
        assert {"first_name", "last_name", "contact_number"} <= user_columns
        assert revision == "a81c6e3f90b2"
        assert inspect(db.engine).has_table("role_module_access")
        role_grants = db.session.execute(text(
            "SELECT roles.name, permissions.name "
            "FROM role_permissions "
            "JOIN roles ON roles.id = role_permissions.role_id "
            "JOIN permissions ON permissions.id = role_permissions.permission_id"
        )).all()
        admin_grants = {name for role, name in role_grants if role == "Admin"}
        superadmin_grants = {name for role, name in role_grants if role == "Superadmin"}
        assert "support_requests.view_own" not in admin_grants
        assert "system.security.manage" not in admin_grants
        assert "settings.manage_role_access" in admin_grants
        assert "system.security.manage" in superadmin_grants
        tables = set(inspect(db.engine).get_table_names())
        assert {
            "access_groups", "access_group_permissions", "role_access_groups",
            "user_access_groups", "support_requests",
            "support_request_comments", "support_request_status_history",
            "role_module_access",
        } <= tables

        db.session.remove()
        db.drop_all()


def test_totp_accepts_one_step_clock_skew_and_rejects_two_steps(app, monkeypatch):
    """Allow minor clock drift without widening the online guessing window."""
    with app.app_context():
        secret = pyotp.random_base32()
        current_step = 600
        monkeypatch.setattr(
            mfa_security.time,
            "time",
            lambda: current_step * 30 + 15,
        )
        totp = pyotp.TOTP(secret)

        assert verify_totp_code(
            secret, totp.at((current_step - 1) * 30)
        ) == current_step - 1
        assert verify_totp_code(
            secret, totp.at((current_step + 1) * 30)
        ) == current_step + 1
        assert verify_totp_code(
            secret, totp.at((current_step - 2) * 30)
        ) is None
        assert verify_totp_code(
            secret, totp.at((current_step + 2) * 30)
        ) is None


def test_totp_step_is_consumed_atomically_and_clears_failures(app):
    """Setup consumes its first code and clears only the temporary throttle."""
    with app.app_context():
        user_id, record_id = _create_mfa_record(enabled=False)
        record = db.session.get(UserMFA, record_id)
        record.failed_attempts = 3
        record.failure_window_started_at = datetime.now(timezone.utc)
        db.session.commit()

        assert consume_totp_step(user_id, 100, "setup") is True
        db.session.commit()
        assert consume_totp_step(user_id, 100, "login") is False

        record = db.session.get(UserMFA, record_id)
        assert record.last_verified_step == 100
        assert record.enabled is True
        assert record.failed_attempts == 0
        assert record.failure_window_started_at is None


def test_concurrent_requests_cannot_consume_same_totp_step(tmp_path):
    """A race between valid requests must still produce one authenticated use."""
    database_path = tmp_path / "mfa-concurrent.sqlite"
    application = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-secret-key",
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{database_path.as_posix()}",
        "SQLALCHEMY_ENGINE_OPTIONS": {"connect_args": {"timeout": 10}},
        "MFA_ENCRYPTION_KEY": base64.b64encode(b"M" * 32).decode(),
        "MFA_ENCRYPTION_KEY_VERSION": "test-v1",
    })
    with application.app_context():
        db.create_all()
        user_id, record_id = _create_mfa_record(enabled=True)

    # Start both database updates together to exercise the replay race directly.
    barrier = Barrier(2)

    def consume():
        with application.app_context():
            barrier.wait(timeout=5)
            consumed = consume_totp_step(user_id, 200, "login")
            if consumed:
                db.session.commit()
            else:
                db.session.rollback()
            db.session.remove()
            return consumed

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: consume(), range(2)))

    assert sorted(results) == [False, True]
    with application.app_context():
        record = db.session.get(UserMFA, record_id)
        assert record.last_verified_step == 200
        db.session.remove()
        db.drop_all()


def test_account_failure_limit_expires_after_one_minute(app):
    """Repeated bad codes are bounded briefly and cannot lock the account."""
    with app.app_context():
        user_id, record_id = _create_mfa_record(enabled=True)
        now = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)

        for _ in range(5):
            assert register_mfa_failure(user_id, now) is True
            db.session.commit()

        record = db.session.get(UserMFA, record_id)
        assert record.failed_attempts == 5
        assert mfa_retry_after(record, now) == 60
        db.session.expire_all()
        assert register_mfa_failure(
            user_id,
            now + timedelta(seconds=30),
        ) is False
        db.session.rollback()
        assert register_mfa_failure(
            user_id,
            now + timedelta(seconds=61),
        ) is True
        db.session.commit()

        record = db.session.get(UserMFA, record_id)
        assert record.failed_attempts == 1
        assert mfa_retry_after(record, now + timedelta(seconds=61)) == 0
