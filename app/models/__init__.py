# Export all database models from one package.
# This ensures SQLAlchemy can discover their tables and relationships
# when the application initialises its database metadata.

from app.models.user import User
from app.models.role import Role, Permission, UserRole, RolePermission

__all__ = [
    "User",
    "Role",
    "Permission",
    "UserRole",
    "RolePermission",
]