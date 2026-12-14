from sqlalchemy import func

from app.extensions import db


class UserMFA(db.Model):
    """Store encrypted TOTP configuration for an individual account."""

    __tablename__ = "user_mfa"

    id = db.Column(db.Integer, primary_key=True)

    # A removed account must not leave an orphaned authenticator secret.
    # The unique constraint also limits each account to one MFA record.
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
        index=True,
    )

    # AES-GCM ciphertext and nonce; never store the TOTP secret in plaintext.
    secret_ciphertext = db.Column(db.LargeBinary, nullable=False)
    secret_nonce = db.Column(db.LargeBinary, nullable=False)
    # Keep the encryption version with each ciphertext so key changes cannot
    # silently reinterpret old data under a different key.
    key_version = db.Column(db.String(20), nullable=False, default="v1")

    # Enrollment becomes active only when its first code is atomically used.
    enabled = db.Column(
        db.Boolean,
        nullable=False,
        default=False,
        server_default="0",
    )

    # Prevent accepting the same TOTP time-step more than once.
    last_verified_step = db.Column(db.Integer, nullable=True)

    # This throttle is temporary and separate from User.status lockout; a
    # correct unused TOTP clears it, and expiry restores attempts automatically.
    failed_attempts = db.Column(
        db.Integer,
        nullable=False,
        default=0,
        server_default="0",
    )
    failure_window_started_at = db.Column(
        db.DateTime(timezone=True),
        nullable=True,
    )

    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    enabled_at = db.Column(db.DateTime(timezone=True), nullable=True)
    updated_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    user = db.relationship(
        "User",
        backref=db.backref("mfa_record", uselist=False),
    )

    def __repr__(self):
        return (
            f"<UserMFA user_id={self.user_id} "
            f"enabled={self.enabled}>"
        )
