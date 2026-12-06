
from sqlalchemy import CheckConstraint, func

from app.extensions import db


class User(db.Model):
    """
    Store the core account and authentication information.

    Email addresses are stored as encrypted data. The separate lookup
    hash allows the application to find an account without querying
    or comparing decrypted email addresses.
    """

    __tablename__ = "users"

    # Restrict account status values to the states defined in the
    # project's security design. This also protects data integrity
    # if records are created outside the normal application workflow.
    __table_args__ = (
        CheckConstraint(
            "status IN "
            "('INVITED', 'ACTIVE', 'LOCKED', 'DISABLED', 'DEACTIVATED')",
            name="check_user_status",
        ),
    )

    # Primary key used to identify a user across related database tables.
    id = db.Column(db.Integer, primary_key=True)

    # AES-256-GCM encrypted email data. The nonce and key version are
    # required to decrypt the email using the correct encryption key.
    email_ciphertext = db.Column(db.LargeBinary, nullable=False)
    email_nonce = db.Column(db.LargeBinary, nullable=False)
    email_key_version = db.Column(db.String(50), nullable=False)

    # HMAC-SHA256 lookup hash supports email searches and uniqueness
    # checks without storing the email address in plaintext.
    email_lookup_hash = db.Column(
        db.String(64),
        nullable=False,
        unique=True,
        index=True,
    )

    # Invited accounts have no password until the user completes
    # email verification and creates their own password.
    password_hash = db.Column(db.String(255), nullable=True)

    # New accounts begin as INVITED. Account status changes must be
    # controlled by the authentication and account-management logic.
    status = db.Column(
        db.String(20),
        nullable=False,
        default="INVITED",
        server_default="INVITED",
    )

    # A timestamp provides an auditable record of successful email
    # verification. NULL means verification has not been completed.
    email_verified_at = db.Column(
        db.DateTime(timezone=True),
        nullable=True,
    )

    # Temporary login lockout expiry. NULL means no timed lockout
    # is currently recorded for the account.
    locked_until = db.Column(
        db.DateTime(timezone=True),
        nullable=True,
    )

    # Database-generated timestamps record account creation and
    # subsequent modifications. Store and interpret timestamps in UTC.
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    # Authentication history fields support account monitoring
    # and security-related workflows.
    last_login_at = db.Column(
        db.DateTime(timezone=True),
        nullable=True,
    )
    password_changed_at = db.Column(
        db.DateTime(timezone=True),
        nullable=True,
    )

    def __repr__(self):
        """Provide a safe representation without exposing email data."""
        return f"<User id={self.id} status={self.status}>"
