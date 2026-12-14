
from flask_login import UserMixin
from sqlalchemy import CheckConstraint, func

from app.extensions import db


class User(UserMixin, db.Model):
    """Store account identity, authentication and security information."""

    __tablename__ = "users"

    # Keep lifecycle states and counters valid even when writes bypass forms
    # or application-level validation.
    __table_args__ = (
        CheckConstraint(
            "status IN "
            "('INVITED', 'ACTIVE', 'LOCKED', 'DISABLED', 'DEACTIVATED')",
            name="check_user_status",
        ),
        CheckConstraint(
            "failed_login_attempts >= 0",
            name="check_failed_login_attempts_nonnegative",
        ),
    )

    id = db.Column(db.Integer, primary_key=True)

    # Names and an optional contact number support the authenticated profile
    # and staff directory without inventing identity data for older accounts.
    first_name = db.Column(db.String(80), nullable=True)
    last_name = db.Column(db.String(80), nullable=True)
    contact_number = db.Column(db.String(30), nullable=True)

    # Store email encrypted; use a keyed hash for account lookup.
    email_ciphertext = db.Column(db.LargeBinary, nullable=False)
    email_nonce = db.Column(db.LargeBinary, nullable=False)
    email_key_version = db.Column(db.String(50), nullable=False)
    email_lookup_hash = db.Column(
        db.String(64),
        nullable=False,
        unique=True,
        index=True,
    )

    # Passwords are stored only as Argon2id hashes. NULL is permitted only
    # while an invited account has not completed activation.
    password_hash = db.Column(db.String(255), nullable=True)

    status = db.Column(
        db.String(20),
        nullable=False,
        default="INVITED",
        server_default="INVITED",
    )

    failed_login_attempts = db.Column(
        db.Integer,
        nullable=False,
        default=0,
        server_default="0",
    )

    email_verified_at = db.Column(db.DateTime(timezone=True), nullable=True)
    locked_until = db.Column(db.DateTime(timezone=True), nullable=True)

    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    # Track the most recent account modification automatically.
    updated_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    last_login_at = db.Column(db.DateTime(timezone=True), nullable=True)
    password_changed_at = db.Column(db.DateTime(timezone=True), nullable=True)

    @property
    def is_active(self):
        """Only fully active accounts may use authenticated sessions."""
        return self.status == "ACTIVE"

    def __repr__(self):
        """Avoid exposing unnecessary user information."""
        return f"<User id={self.id} status={self.status}>"
