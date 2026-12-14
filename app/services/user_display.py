"""Consistent, non-mutating display helpers for account identity."""

from app.services.email_security import decrypt_email


def get_display_name(user, email=None):
    """Use an LTU email prefix when available, without changing stored names."""
    if email is None:
        email = decrypt_email(
            user.email_ciphertext,
            user.email_nonce,
            user.email_key_version,
        )

    if isinstance(email, str) and "@" in email:
        prefix, domain = email.rsplit("@", 1)
        if prefix and domain.casefold() == "leedstrinity.ac.uk":
            return prefix

    stored_name = " ".join(
        part.strip()
        for part in (user.first_name, user.last_name)
        if isinstance(part, str) and part.strip()
    )
    return stored_name or "Name not recorded"
