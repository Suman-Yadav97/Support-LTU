
import base64

import pytest
from sqlalchemy.exc import IntegrityError

from app import create_app, load_user
from app.extensions import db
from app.models import User


@pytest.fixture
def app():
    """
    Provide an isolated application and in-memory database for each test.

    Configure the test database before extension initialisation so
    test setup and teardown cannot modify the development database.
    """
    test_config = {
        "TESTING": True,
        "SECRET_KEY": "test-secret-key",
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
        "MFA_ENCRYPTION_KEY": base64.b64encode(b"M" * 32).decode(),
        "MFA_ENCRYPTION_KEY_VERSION": "test-v1",
    }

    test_app = create_app(test_config)

    with test_app.app_context():
        db.create_all()
        yield test_app

        # Remove the session before dropping the isolated test schema.
        db.session.remove()
        db.drop_all()


def test_new_user_defaults_to_invited_status(app):
    """New accounts should begin in the INVITED state."""
    with app.app_context():
        user = User(
            email_ciphertext=b"encrypted-email",
            email_nonce=b"123456789012",
            email_key_version="v1",
            email_lookup_hash="a" * 64,
        )

        db.session.add(user)
        db.session.commit()

        assert user.status == "INVITED"


def test_invited_user_can_have_no_password(app):
    """Invited users must be able to exist before setting a password."""
    with app.app_context():
        user = User(
            email_ciphertext=b"encrypted-email",
            email_nonce=b"123456789012",
            email_key_version="v1",
            email_lookup_hash="b" * 64,
        )

        db.session.add(user)
        db.session.commit()

        assert user.password_hash is None


def test_user_requires_encrypted_email_fields(app):
    """Encrypted email fields and their key version are mandatory."""
    with app.app_context():
        user = User(
            email_nonce=b"123456789012",
            email_key_version="v1",
            email_lookup_hash="c" * 64,
        )

        db.session.add(user)

        with pytest.raises(IntegrityError):
            db.session.commit()

        db.session.rollback()


def test_user_rejects_invalid_status(app):
    """The database must reject account states outside the approved list."""
    with app.app_context():
        user = User(
            email_ciphertext=b"encrypted-email",
            email_nonce=b"123456789012",
            email_key_version="v1",
            email_lookup_hash="d" * 64,
            status="PENDING_APPROVAL",
        )

        db.session.add(user)

        # The database constraint is the final guard if application checks are
        # skipped or another code path writes an invalid lifecycle state.
        with pytest.raises(IntegrityError):
            db.session.commit()

        db.session.rollback()


def test_email_lookup_hash_must_be_unique(app):
    """Two accounts must not share the same email lookup hash."""
    with app.app_context():
        first_user = User(
            email_ciphertext=b"encrypted-email-one",
            email_nonce=b"123456789012",
            email_key_version="v1",
            email_lookup_hash="e" * 64,
        )

        second_user = User(
            email_ciphertext=b"encrypted-email-two",
            email_nonce=b"123456789012",
            email_key_version="v1",
            email_lookup_hash="e" * 64,
        )

        db.session.add_all([first_user, second_user])

        with pytest.raises(IntegrityError):
            db.session.commit()

        db.session.rollback()


def test_user_mixin_recognises_active_account(app):
    """An ACTIVE account should be recognised by Flask-Login."""
    with app.app_context():
        user = User(
            email_ciphertext=b"encrypted-email",
            email_nonce=b"123456789012",
            email_key_version="v1",
            email_lookup_hash="f" * 64,
            status="ACTIVE",
        )

        assert user.is_authenticated is True
        assert user.is_active is True


def test_non_active_account_is_not_active(app):
    """An invited account must not be treated as active."""
    with app.app_context():
        user = User(
            email_ciphertext=b"encrypted-email",
            email_nonce=b"123456789012",
            email_key_version="v1",
            email_lookup_hash="g" * 64,
            status="INVITED",
        )

        assert user.is_active is False


def test_user_loader_rejects_non_active_accounts(app):
    """Existing sessions must not reload non-active accounts."""
    with app.app_context():
        user = User(
            email_ciphertext=b"encrypted-email",
            email_nonce=b"123456789012",
            email_key_version="v1",
            email_lookup_hash="h" * 64,
            status="DISABLED",
        )

        db.session.add(user)
        db.session.commit()

        assert load_user(str(user.id)) is None
        assert load_user("invalid-id") is None
