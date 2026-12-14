
# Export all database models from one package.
# Importing them here ensures SQLAlchemy registers their tables
# with the application's metadata before database migrations run.

from app.models.user import User
from app.models.role import Role, Permission, UserRole, RolePermission
from app.models.invitation import (
    Invitation,
    EmailVerificationOTP,
    ActivationAuthorisation,
)
from app.models.audit_log import AuditLog
from app.models.user_mfa import UserMFA


__all__ = [
    "User",
    "Role",
    "Permission",
    "UserRole",
    "RolePermission",
    "Invitation",
    "EmailVerificationOTP",
    "ActivationAuthorisation",
    "AuditLog",
    "UserMFA",
]
