
import base64

import pytest

from app import create_app
from app.services.password_security import (
    hash_password,
    verify_password,
    password_needs_rehash,
)
from app.services.email_security import (
    encrypt_email,
    decrypt_email,
    generate_email_lookup_hash,
)


@pytest.fixture
def app():
    """
    Create an isolated application with test-only security keys.

    Pass the test configuration into the application factory before
    extensions are initialised. This prevents tests from accidentally
    using production configuration.
    """
    test_config = {
        "TESTING": True,
        "EMAIL_ENCRYPTION_KEY": base64.b64encode(
            b"E" * 32
        ).decode("ascii"),
        "EMAIL_LOOKUP_HMAC_KEY": base64.b64encode(
            b"H" * 32
        ).decode("ascii"),
        "EMAIL_ENCRYPTION_KEY_VERSION": "v1",
        "MFA_ENCRYPTION_KEY": base64.b64encode(
            b"M" * 32
        ).decode("ascii"),
        "MFA_ENCRYPTION_KEY_VERSION": "test-v1",
    }

    return create_app(test_config)


def test_password_is_hashed_and_verified(app):
    """Passwords must be stored as hashes, not plaintext."""
    with app.app_context():
        password = "Test-Password-2026!"

        stored_hash = hash_password(password)

        # A database disclosure should not reveal a directly reusable password.
        assert stored_hash != password
        assert verify_password(password, stored_hash) is True
        assert verify_password("Wrong-Password!", stored_hash) is False


def test_empty_password_is_rejected(app):
    """The hashing service must reject empty passwords."""
    with app.app_context():
        with pytest.raises(ValueError):
            hash_password("")


def test_email_encryption_and_decryption_work(app):
    """An encrypted email must decrypt to its normalised value."""
    with app.app_context():
        email = "  Student@leedstrinity.ac.uk "

        ciphertext, nonce, key_version = encrypt_email(email)

        assert ciphertext != email.encode("utf-8")
        assert len(nonce) == 12
        assert key_version == "v1"

        decrypted_email = decrypt_email(
            ciphertext,
            nonce,
            key_version,
        )

        assert decrypted_email == "student@leedstrinity.ac.uk"


def test_email_lookup_hash_is_consistent(app):
    """Equivalent email inputs must produce the same lookup hash."""
    with app.app_context():
        first_hash = generate_email_lookup_hash(
            "Student@leedstrinity.ac.uk"
        )
        second_hash = generate_email_lookup_hash(
            " student@leedstrinity.ac.uk "
        )

        assert first_hash == second_hash
        assert len(first_hash) == 64


def test_email_lookup_hash_does_not_expose_plaintext(app):
    """The lookup value must not contain the original email."""
    with app.app_context():
        email = "student@leedstrinity.ac.uk"

        lookup_hash = generate_email_lookup_hash(email)

        assert email not in lookup_hash
        assert lookup_hash != email


def test_email_decryption_rejects_tampered_ciphertext(app):
    """AES-GCM must detect changes to encrypted email data."""
    with app.app_context():
        ciphertext, nonce, key_version = encrypt_email(
            "student@leedstrinity.ac.uk"
        )

        tampered_ciphertext = (
            bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
        )

        with pytest.raises(ValueError):
            decrypt_email(
                tampered_ciphertext,
                nonce,
                key_version,
            )
