import base64
from io import BytesIO
import os
import re
import time
from datetime import datetime, timedelta, timezone
from math import ceil

import pyotp
import qrcode
import qrcode.image.svg
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import current_app
from sqlalchemy import case, or_, update
from sqlalchemy.exc import OperationalError

from app.extensions import db
from app.models import UserMFA


MFA_MAX_FAILURES = 5
MFA_FAILURE_WINDOW = timedelta(minutes=1)


def _decode_mfa_key(encoded_key):
    """Decode the dedicated MFA key and require an AES-256 key size."""
    if not encoded_key:
        raise RuntimeError("MFA_ENCRYPTION_KEY is not configured.")

    try:
        key = base64.b64decode(encoded_key, validate=True)
    except (ValueError, TypeError):
        raise RuntimeError(
            "MFA_ENCRYPTION_KEY must be valid Base64."
        ) from None

    if len(key) != 32:
        raise RuntimeError(
            "MFA_ENCRYPTION_KEY must decode to exactly 32 bytes."
        )

    return key


def validate_mfa_configuration(config):
    """Fail at startup for missing or unsafe MFA key configuration."""
    key = _decode_mfa_key(config.get("MFA_ENCRYPTION_KEY"))
    version = config.get("MFA_ENCRYPTION_KEY_VERSION")

    if (
        not isinstance(version, str)
        or not version
        or version != version.strip()
        or len(version) > 20
        or re.fullmatch(r"[A-Za-z0-9._-]+", version) is None
    ):
        raise RuntimeError(
            "MFA_ENCRYPTION_KEY_VERSION must be a non-empty version "
            "of at most 20 letters, digits, dots, underscores or hyphens."
        )

    # Compare decoded key material so the MFA key cannot be reused for
    # application signing or email encryption under another Base64 spelling.
    for setting in ("SECRET_KEY", "EMAIL_ENCRYPTION_KEY"):
        encoded_key = config.get(setting)
        if not encoded_key:
            continue

        if isinstance(encoded_key, str) and encoded_key.encode("utf-8") == key:
            raise RuntimeError(
                f"MFA_ENCRYPTION_KEY must be different from {setting}."
            )

        try:
            other_key = base64.b64decode(encoded_key, validate=True)
        except (ValueError, TypeError):
            other_key = None

        if other_key is not None and key == other_key:
            raise RuntimeError(
                f"MFA_ENCRYPTION_KEY must be different from {setting}."
            )


def _get_mfa_key():
    """Decode and validate the dedicated MFA encryption key."""
    return _decode_mfa_key(
        current_app.config.get("MFA_ENCRYPTION_KEY")
    )


def _mfa_key_version():
    """Return the active MFA key version after startup validation."""
    return current_app.config["MFA_ENCRYPTION_KEY_VERSION"]


def generate_totp_secret():
    """Generate a cryptographically random Base32 TOTP secret."""
    return pyotp.random_base32()


def encrypt_totp_secret(secret):
    """Encrypt a TOTP secret with the dedicated AES-256-GCM key.

    The per-record nonce and key version are stored beside the ciphertext so
    decryption can authenticate the data and identify its configured key.
    """
    if not isinstance(secret, str) or not secret:
        raise ValueError("A valid TOTP secret is required.")

    nonce = os.urandom(12)

    ciphertext = AESGCM(_get_mfa_key()).encrypt(
        nonce,
        secret.encode("utf-8"),
        None,
    )

    key_version = _mfa_key_version()

    return ciphertext, nonce, key_version


def decrypt_totp_secret(ciphertext, nonce, key_version):
    """Decrypt a stored secret only with its configured key version.

    Failing closed on a version mismatch avoids treating a rotated or
    misconfigured key as if it were compatible with existing ciphertext.
    """
    configured_version = _mfa_key_version()

    if key_version != configured_version:
        raise RuntimeError("Unsupported MFA encryption key version.")

    try:
        plaintext = AESGCM(_get_mfa_key()).decrypt(
            nonce,
            ciphertext,
            None,
        )
    except InvalidTag:
        raise ValueError(
            "TOTP secret decryption failed authentication."
        ) from None

    return plaintext.decode("utf-8")


def consume_totp_step(user_id, matched_step, mode):
    """Atomically consume a TOTP step; exactly one request can succeed.

    The conditional update combines the replay check and consumption in one
    database operation, so concurrent requests cannot both pass a read-then-
    write check. Enrollment also changes to enabled in that same operation.
    """
    if mode not in {"setup", "login"}:
        raise ValueError("A valid MFA verification mode is required.")

    now = datetime.now(timezone.utc)
    conditions = [
        UserMFA.user_id == user_id,
        or_(
            UserMFA.last_verified_step.is_(None),
            UserMFA.last_verified_step < matched_step,
        ),
        UserMFA.enabled.is_(mode == "login"),
    ]
    values = {
        "last_verified_step": matched_step,
        "failed_attempts": 0,
        "failure_window_started_at": None,
        "updated_at": now,
    }

    if mode == "setup":
        values.update(enabled=True, enabled_at=now)

    try:
        result = db.session.execute(
            update(UserMFA)
            .where(*conditions)
            .values(**values)
            .execution_options(synchronize_session=False)
        )
    except OperationalError:
        # A busy SQLite writer fails closed; it cannot authenticate from a
        # replay check that did not complete atomically.
        db.session.rollback()
        return False

    if result.rowcount != 1:
        db.session.rollback()
        return False

    return True


def register_mfa_failure(user_id, now=None):
    """Atomically count failures in a fixed, one-minute account window.

    The window does not slide on each failure and never changes account
    status; this bounds guessing while avoiding a persistent account lockout.
    The conditional update also keeps concurrent requests within the limit.
    """
    now = now or datetime.now(timezone.utc)
    window_expired = or_(
        UserMFA.failure_window_started_at.is_(None),
        UserMFA.failure_window_started_at <= now - MFA_FAILURE_WINDOW,
    )

    try:
        result = db.session.execute(
            update(UserMFA)
            .where(
                UserMFA.user_id == user_id,
                or_(
                    window_expired,
                    UserMFA.failed_attempts < MFA_MAX_FAILURES,
                ),
            )
            .values(
                failed_attempts=case(
                    (window_expired, 1),
                    else_=UserMFA.failed_attempts + 1,
                ),
                failure_window_started_at=case(
                    (window_expired, now),
                    else_=UserMFA.failure_window_started_at,
                ),
                updated_at=now,
            )
            .execution_options(synchronize_session=False)
        )
    except OperationalError:
        db.session.rollback()
        return False

    if result.rowcount != 1:
        db.session.rollback()
        return False

    return True


def mfa_retry_after(record, now=None):
    """Return the remaining throttle duration in seconds, if any."""
    if (
        record.failed_attempts < MFA_MAX_FAILURES
        or record.failure_window_started_at is None
    ):
        return 0

    now = now or datetime.now(timezone.utc)
    started_at = record.failure_window_started_at
    if started_at.tzinfo is None:
        started_at = started_at.replace(tzinfo=timezone.utc)

    remaining = (started_at + MFA_FAILURE_WINDOW - now).total_seconds()
    # Round up so a client is never told to retry while the window is active.
    return max(0, ceil(remaining))


def create_totp_uri(secret, account_name):
    """Create an authenticator-compatible provisioning URI."""
    return pyotp.TOTP(secret).provisioning_uri(
        name=account_name,
        issuer_name="Support LTU",
    )


def create_totp_qr_data_uri(provisioning_uri):
    """Render the provisioning URI locally so the secret never reaches a QR API."""
    image = qrcode.make(
        provisioning_uri,
        image_factory=qrcode.image.svg.SvgPathImage,
        box_size=6,
        border=4,
    )
    output = BytesIO()
    image.save(output)
    encoded = base64.b64encode(output.getvalue()).decode("ascii")
    return f"data:image/svg+xml;base64,{encoded}"


def verify_totp_code(secret, code, last_verified_step=None):
    """
    Verify a six-digit TOTP and reject a previously accepted time-step.

    A one-step window allows minor clock drift. The matching time-step
    is returned so the caller can persist it atomically after verification;
    validation alone does not consume a code.
    """
    if not isinstance(code, str) or not code.isdigit() or len(code) != 6:
        return None

    totp = pyotp.TOTP(secret)
    interval = totp.interval
    current_step = int(time.time() // interval)

    for step in (current_step - 1, current_step, current_step + 1):
        if step < 0:
            continue

        if totp.at(step * interval) != code:
            continue

        if (
            last_verified_step is not None
            and step <= last_verified_step
        ):
            return None

        return step

    return None
