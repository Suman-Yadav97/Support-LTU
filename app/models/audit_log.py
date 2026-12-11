
from sqlalchemy import func

from app.extensions import db


class AuditLog(db.Model):
    """
    Record security-relevant and administrative application events.

    Audit records must not contain passwords, OTPs, session tokens,
    full email addresses or confidential student case information.

    This model records events but does not, by itself, enforce
    database-level immutability or tamper-proof storage.
    """

    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)

    # The actor may no longer exist, so retain the event if the
    # associated user account is later removed.
    actor_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    # Store the actor's role at the time of the event.
    actor_role = db.Column(db.String(30), nullable=True)

    # Examples: USER_INVITED, LOGIN_SUCCESS, ROLE_CHANGED.
    action = db.Column(db.String(100), nullable=False, index=True)

    # Identify the affected record without storing its confidential data.
    target_type = db.Column(db.String(50), nullable=True)
    target_id = db.Column(db.String(64), nullable=True)

    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        index=True,
    )

    # IPv4 and IPv6 addresses fit within 45 characters.
    ip_address = db.Column(db.String(45), nullable=True)

    # Examples: SUCCESS, FAILURE, DENIED.
    result = db.Column(db.String(20), nullable=False)

    # A short, generalised explanation; never store secrets or case details.
    reason = db.Column(db.String(255), nullable=True)

    actor = db.relationship(
        "User",
        foreign_keys=[actor_user_id],
    )

    def __repr__(self):
        """Avoid exposing sensitive event details in representations."""
        return (
            f"<AuditLog id={self.id} "
            f"action={self.action} result={self.result}>"
        )
