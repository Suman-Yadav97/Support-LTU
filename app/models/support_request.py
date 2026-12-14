from sqlalchemy import CheckConstraint, func

from app.extensions import db


REQUEST_STATUSES = ("Active", "In Progress", "Resolved", "Closed")
SUPPORT_TYPES = {
    "wellbeing": "Mental health and wellbeing",
    "academic": "Academic support",
    "financial": "Financial support",
    "accessibility": "Accessibility and disability support",
    "other": "Other student support",
}


class SupportRequest(db.Model):
    """A confidential support case owned by a student and optionally assigned.

    Database checks constrain status and type even if a write bypasses the
    forms; RESTRICT on user references preserves case history when accounts
    are deactivated or removed from normal use.
    """

    __tablename__ = "support_requests"
    __table_args__ = (
        CheckConstraint("status IN ('Active', 'In Progress', 'Resolved', 'Closed')", name="check_support_request_status"),
        CheckConstraint("support_type IN ('wellbeing', 'academic', 'financial', 'accessibility', 'other')", name="check_support_request_type"),
    )

    id = db.Column(db.Integer, primary_key=True)
    student_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True)
    assigned_staff_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="RESTRICT"), nullable=True, index=True)
    support_type = db.Column(db.String(30), nullable=False, index=True)
    details = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(20), nullable=False, default="Active", server_default="Active", index=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, server_default=func.now(), index=True)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())

    student = db.relationship("User", foreign_keys=[student_id])
    assigned_staff = db.relationship("User", foreign_keys=[assigned_staff_id])
    comments = db.relationship("SupportRequestComment", back_populates="support_request", cascade="all, delete-orphan", order_by="SupportRequestComment.created_at")
    history = db.relationship("SupportRequestStatusHistory", back_populates="support_request", cascade="all, delete-orphan", order_by="SupportRequestStatusHistory.created_at")


class SupportRequestComment(db.Model):
    """Keep staff discussion separate from the student's original request.

    Comments are visible to the request owner and authorized caseworkers, so
    route scoping protects them with the same care as the request details.
    """

    __tablename__ = "support_request_comments"

    id = db.Column(db.Integer, primary_key=True)
    support_request_id = db.Column(db.Integer, db.ForeignKey("support_requests.id", ondelete="CASCADE"), nullable=False, index=True)
    author_user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True)
    body = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, server_default=func.now(), index=True)
    support_request = db.relationship("SupportRequest", back_populates="comments")
    author = db.relationship("User")


class SupportRequestStatusHistory(db.Model):
    """Record each transition separately so later status edits keep their history.

    The database validates both status values, and RESTRICT keeps the actor
    identity available while retained audit history refers to that account.
    """

    __tablename__ = "support_request_status_history"
    __table_args__ = (
        CheckConstraint("new_status IN ('Active', 'In Progress', 'Resolved', 'Closed')", name="check_support_history_new_status"),
        CheckConstraint("previous_status IS NULL OR previous_status IN ('Active', 'In Progress', 'Resolved', 'Closed')", name="check_support_history_previous_status"),
    )

    id = db.Column(db.Integer, primary_key=True)
    support_request_id = db.Column(db.Integer, db.ForeignKey("support_requests.id", ondelete="CASCADE"), nullable=False, index=True)
    actor_user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True)
    previous_status = db.Column(db.String(20), nullable=True)
    new_status = db.Column(db.String(20), nullable=False)
    comment = db.Column(db.String(1000), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, server_default=func.now(), index=True)
    support_request = db.relationship("SupportRequest", back_populates="history")
    actor = db.relationship("User")
