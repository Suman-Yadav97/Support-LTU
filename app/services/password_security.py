
"""
Password security functions for Support LTU.

Passwords are stored as Argon2id hashes. Plaintext passwords
must never be written to the database, logs or audit records.
"""

from argon2 import PasswordHasher
from argon2.exceptions import (
    InvalidHashError,
    VerificationError,
    VerifyMismatchError,
)


# Use the Argon2 library's recommended default security parameters.
# The encoded hash stores the algorithm parameters and salt.
_password_hasher = PasswordHasher()


def hash_password(password):
    """
    Generate a secure Argon2id hash for a password.

    The caller must validate password length and complexity
    before calling this function.
    """
    if not isinstance(password, str) or not password:
        raise ValueError("A non-empty password is required.")

    return _password_hasher.hash(password)


def verify_password(password, stored_hash):
    """
    Verify a submitted password against its stored Argon2 hash.

    Return False for incorrect passwords or invalid stored hashes.
    Do not expose verification details to the login interface.
    """
    if not isinstance(password, str) or not isinstance(stored_hash, str):
        return False

    try:
        return _password_hasher.verify(stored_hash, password)
    except (
        VerifyMismatchError,
        VerificationError,
        InvalidHashError,
        ValueError,
    ):
        return False


def password_needs_rehash(stored_hash):
    """
    Check whether a stored hash should be upgraded to current parameters.

    The application can rehash a password after a successful login
    when the Argon2 configuration changes.
    """
    if not isinstance(stored_hash, str):
        return False

    try:
        return _password_hasher.check_needs_rehash(stored_hash)
    except (InvalidHashError, ValueError):
        return False