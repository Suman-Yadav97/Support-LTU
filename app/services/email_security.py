import base64
import hashlib
import hmac
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import current_app


# Support LTU accepts university email addresses only.
ALLOWED_EMAIL_DOMAIN = "leedstrinity.ac.uk"


def normalise_email(email):
    """
    Validate and normalise a Leeds Trinity University email address.

    The exact domain restriction applies to every account role.
    Lowercase normalisation ensures consistent encryption and lookup.
    """
    if not isinstance(email, str):
        raise ValueError("A valid Leeds Trinity University email is required.")

    normalised = email.strip().lower()

    # Require one @ symbol, a non-empty local part and the exact domain.
    if normalised.count("@") != 1:
        raise ValueError("A valid Leeds Trinity University email is required.")

    local_part, domain = normalised.rsplit("@", 1)

    if (
        not local_part
        or not domain
        or domain != ALLOWED_EMAIL_DOMAIN
        or any(character.isspace() for character in normalised)
    ):
        raise ValueError(
            f"Email must use the @{ALLOWED_EMAIL_DOMAIN} domain."
        )

    return normalised


def _decode_key(config_name):
    """Load and validate a 32-byte Base64-encoded security key."""
    encoded_key = current_app.config.get(config_name)

    if not encoded_key:
        raise RuntimeError(
            f"Missing security configuration: {config_name}"
        )

    try:
        key = base64.b64decode(encoded_key, validate=True)
    except (ValueError, TypeError):
        raise RuntimeError(
            f"{config_name} must contain a valid Base64 key."
        ) from None

    if len(key) != 32:
        raise RuntimeError(
            f"{config_name} must decode to exactly 32 bytes."
        )

    return key


def encrypt_email(email):
    """Encrypt a validated university email using AES-256-GCM."""
    normalised = normalise_email(email)
    encryption_key = _decode_key("EMAIL_ENCRYPTION_KEY")

    # AES-GCM requires a unique nonce for each encryption operation.
    nonce = os.urandom(12)
    aesgcm = AESGCM(encryption_key)

    ciphertext = aesgcm.encrypt(
        nonce,
        normalised.encode("utf-8"),
        None,
    )

    key_version = current_app.config.get(
        "EMAIL_ENCRYPTION_KEY_VERSION",
        "v1",
    )

    return ciphertext, nonce, key_version


def decrypt_email(ciphertext, nonce, key_version):
    """Decrypt an email using the configured encryption-key version."""
    if key_version != current_app.config.get(
        "EMAIL_ENCRYPTION_KEY_VERSION",
        "v1",
    ):
        raise RuntimeError("Unsupported email encryption key version.")

    encryption_key = _decode_key("EMAIL_ENCRYPTION_KEY")

    try:
        plaintext = AESGCM(encryption_key).decrypt(
            nonce,
            ciphertext,
            None,
        )
    except InvalidTag:
        raise ValueError(
            "Email decryption failed authentication."
        ) from None

    return plaintext.decode("utf-8")


def generate_email_lookup_hash(email):
    """Generate a keyed SHA-256 HMAC for email lookup."""
    normalised = normalise_email(email)
    lookup_key = _decode_key("EMAIL_LOOKUP_HMAC_KEY")

    return hmac.new(
        lookup_key,
        normalised.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()