
import pytest

from app.services.password_security import validate_password


@pytest.mark.parametrize(
    "password",
    [
        "Abc123!",
        "StrongPass123!@#$",
        "Aa1!bbb",
        "Abcdefgh12345678!@#$",
    ],
)
def test_valid_passwords_are_accepted(password):
    """Accept passwords that satisfy every policy requirement."""
    assert validate_password(password) is True


@pytest.mark.parametrize(
    "password",
    [
        "",
        "Ab1!",
        "Abc123!ThisPasswordIsTooLong",
        "abcdefg1!",
        "ABCDEFG1!",
        "Abcdefg!",
        "Abcdefg1",
        "Abc 123!",
        "Abc\t123!",
        "Abc\n123!",
    ],
)
def test_invalid_passwords_are_rejected(password):
    """Reject passwords that violate length, complexity or whitespace rules."""
    assert validate_password(password) is False


@pytest.mark.parametrize(
    "password",
    [
        None,
        12345678,
        [],
        {},
    ],
)
def test_non_string_passwords_are_rejected(password):
    """Reject values that are not strings."""
    assert validate_password(password) is False


def test_seven_character_password_is_accepted():
    """The minimum permitted password length is seven characters."""
    assert validate_password("Abc123!") is True


def test_twenty_character_password_is_accepted():
    """The maximum permitted password length is twenty characters."""
    assert validate_password("Abcdefgh12345678!@#$") is True


def test_twenty_one_character_password_is_rejected():
    """Passwords longer than twenty characters must be rejected."""
    assert validate_password("Abcdefgh12345678!@#$X") is False
