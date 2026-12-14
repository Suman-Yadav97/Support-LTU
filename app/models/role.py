
from sqlalchemy import UniqueConstraint, func

from app.extensions import db


class Role(db.Model):
    """
    Define the roles available within Support LTU.

    Roles determine which groups of permissions can be assigned
    to user accounts. The initial roles are Student, Staff, Admin
    and Superadmin.
    """

    __tablename__ = "roles"

    id = db.Column(db.Integer, primary_key=True)

    # Role names must be unique to prevent duplicate role definitions.
    name = db.Column(db.String(30), nullable=False, unique=True, index=True)

    description = db.Column(db.Text, nullable=True)

    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    # Keep role assignments and permission mappings accessible
    # through their associated role.
    user_assignments = db.relationship(
        "UserRole",
        back_populates="role",
        cascade="all, delete-orphan",
    )

    permission_assignments = db.relationship(
        "RolePermission",
        back_populates="role",
        cascade="all, delete-orphan",
    )

    def __repr__(self):
        """Provide a readable representation of a role."""
        return f"<Role id={self.id} name={self.name}>"


class Permission(db.Model):
    """
    Define individual actions that users may be authorised to perform.

    Keeping permissions separate from roles allows administrators
    to manage access through role-permission assignments.
    """

    __tablename__ = "permissions"

    id = db.Column(db.Integer, primary_key=True)

    # Use unique identifiers such as 'view_own_profile' or
    # 'manage_user_accounts' for consistent permission checks.
    name = db.Column(db.String(100), nullable=False, unique=True, index=True)

    description = db.Column(db.Text, nullable=True)

    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    role_assignments = db.relationship(
        "RolePermission",
        back_populates="permission",
        cascade="all, delete-orphan",
    )

    def __repr__(self):
        """Provide a readable representation of a permission."""
        return f"<Permission id={self.id} name={self.name}>"


class UserRole(db.Model):
    """
    Associate user accounts with their assigned roles.

    The assigning administrator is recorded for accountability.
    assigned_by is nullable to support initial system provisioning
    when no administrator account exists yet.
    """

    __tablename__ = "user_roles"

    # Prevent the same role from being assigned to one user twice.
    __table_args__ = (
        UniqueConstraint(
            "user_id",
            "role_id",
            name="uq_user_role",
        ),
    )

    id = db.Column(db.Integer, primary_key=True)

    # RESTRICT prevents deleting an account or role while assignments refer
    # to them; role removal must be an explicit administrative change.
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )

    role_id = db.Column(
        db.Integer,
        db.ForeignKey("roles.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )

    # NULL represents system-level initial provisioning.
    # Normal administrative assignments should record the actor.
    assigned_by = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    assigned_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    # Explicit foreign-key selection is necessary because this model
    # references users twice: the account receiving the role and
    # the account responsible for assigning it.
    user = db.relationship(
        "User",
        foreign_keys=[user_id],
    )

    assigner = db.relationship(
        "User",
        foreign_keys=[assigned_by],
    )

    role = db.relationship(
        "Role",
        back_populates="user_assignments",
    )

    def __repr__(self):
        """Avoid exposing unnecessary user information."""
        return (
            f"<UserRole user_id={self.user_id} "
            f"role_id={self.role_id}>"
        )


class RolePermission(db.Model):
    """
    Associate roles with the permissions they are allowed to perform.

    This structure supports centrally managed role-based access control.
    """

    __tablename__ = "role_permissions"

    # A role must not receive the same permission more than once.
    __table_args__ = (
        UniqueConstraint(
            "role_id",
            "permission_id",
            name="uq_role_permission",
        ),
    )

    id = db.Column(db.Integer, primary_key=True)

    # Do not allow deleting a role or permission while this mapping refers to it.
    role_id = db.Column(
        db.Integer,
        db.ForeignKey("roles.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )

    permission_id = db.Column(
        db.Integer,
        db.ForeignKey("permissions.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )

    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    role = db.relationship(
        "Role",
        back_populates="permission_assignments",
    )

    permission = db.relationship(
        "Permission",
        back_populates="role_assignments",
    )

    def __repr__(self):
        """Provide a readable representation of the mapping."""
        return (
            f"<RolePermission role_id={self.role_id} "
            f"permission_id={self.permission_id}>"
        )
