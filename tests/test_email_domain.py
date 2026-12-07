import pytest

from app.services.email_security import normalise_email


@pytest.mark.parametrize(
    "email, expected",
    [
        (
            "student@leedstrinity.ac.uk",
            "student@leedstrinity.ac.uk",
        ),
        (
            "STAFF@LEEDSTRINITY.AC.UK",
            "staff@leedstrinity.ac.uk",
        ),
        (
            "  admin@leedstrinity.ac.uk  ",
            "admin@leedstrinity.ac.uk",
        ),
    ],
)
def test_valid_university_emails_are_normalised(email, expected):
    """Accept the exact university domain and normalise its casing."""
    assert normalise_email(email) == expected


@pytest.mark.parametrize(
    "email",
    [
        "student@gmail.com",
        "staff@outlook.com",
        "admin@fakeleedstrinity.ac.uk",
        "student@leedstrinity.ac.uk.fake.com",
        "student@students.leedstrinity.ac.uk",
        "studentleedstrinity.ac.uk",
        "student@@leedstrinity.ac.uk",
        "@leedstrinity.ac.uk",
        "student@leedstrinity.ac.uk extra",
        "",
        None,
    ],
)
def test_non_university_or_invalid_emails_are_rejected(email):
    """Reject external domains, lookalike domains and malformed addresses."""
    with pytest.raises(ValueError):
        normalise_email(email)