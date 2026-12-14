
"""
Password security functions for Support LTU.

Passwords are stored as Argon2id hashes. Plaintext passwords
must never be written to the database, logs or audit records.

Password policy:
- Minimum 7 characters and maximum 20 characters.
- At least one uppercase letter.
- At least one lowercase letter.
- At least one digit.
- At least one special character.
- No spaces or other whitespace characters.
"""

import string

from argon2 import PasswordHasher
from argon2.exceptions import (
    InvalidHashError,
    VerificationError,
    VerifyMismatchError,
)


# Use Argon2id's recommended defaults. Its memory cost makes large-scale
# offline guessing more expensive if the password-hash database is exposed.
# The encoded hash stores the algorithm parameters and a unique salt.
_password_hasher = PasswordHasher()


def validate_password(password):
    """
    Validate a password against the Support LTU password policy.

    Return True if all requirements are satisfied; otherwise False.
    """
    if not isinstance(password, str):
        return False

    if not 7 <= len(password) <= 20:
        return False

    if any(character.isspace() for character in password):
        return False

    if not any(character.isupper() for character in password):
        return False

    if not any(character.islower() for character in password):
        return False

    if not any(character.isdigit() for character in password):
        return False

    if not any(character in string.punctuation for character in password):
        return False

    return True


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
