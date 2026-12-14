from sqlalchemy import CheckConstraint, UniqueConstraint, func

from app.extensions import db


class AccessGroup(db.Model):
    """Bundle catalog permissions for existing roles or individual accounts.

    Protected system groups preserve a usable baseline for each fixed role;
    administrators can manage custom groups without changing role identity.
    """

    __tablename__ = "access_groups"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), nullable=False, unique=True, index=True)
    description = db.Column(db.String(500), nullable=False, default="")
    enabled = db.Column(db.Boolean, nullable=False, default=True, server_default="1")
    # System bundles carry protected baselines and cannot be edited or deleted
    # through the ordinary Access Group management workflow.
    is_system = db.Column(db.Boolean, nullable=False, default=False, server_default="0")
    created_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"))
    updated_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"))
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())

    permissions = db.relationship(
        "AccessGroupPermission", back_populates="access_group",
        cascade="all, delete-orphan",
    )
    role_assignments = db.relationship(
        "RoleAccessGroup", back_populates="access_group",
        cascade="all, delete-orphan",
    )
    user_assignments = db.relationship(
        "UserAccessGroup", back_populates="access_group",
        cascade="all, delete-orphan",
    )


class AccessGroupPermission(db.Model):
    """Join a bundle to one known permission identifier.

    The unique pair prevents duplicate grants; RESTRICT keeps a permission in
    the catalog while any bundle still references it.
    """

    __tablename__ = "access_group_permissions"
    __table_args__ = (
        UniqueConstraint("access_group_id", "permission_id", name="uq_access_group_permission"),
    )

    id = db.Column(db.Integer, primary_key=True)
    access_group_id = db.Column(db.Integer, db.ForeignKey("access_groups.id", ondelete="CASCADE"), nullable=False, index=True)
    permission_id = db.Column(db.Integer, db.ForeignKey("permissions.id", ondelete="RESTRICT"), nullable=False, index=True)
    access_group = db.relationship("AccessGroup", back_populates="permissions")
    permission = db.relationship("Permission")


class RoleAccessGroup(db.Model):
    """Apply one bundle to every account with a fixed system role.

    RESTRICT preserves role and bundle references, while the unique pair makes
    repeated assignments idempotent at the database boundary.
    """

    __tablename__ = "role_access_groups"
    __table_args__ = (
        UniqueConstraint("role_id", "access_group_id", name="uq_role_access_group"),
    )

    id = db.Column(db.Integer, primary_key=True)
    role_id = db.Column(db.Integer, db.ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False, index=True)
    access_group_id = db.Column(db.Integer, db.ForeignKey("access_groups.id", ondelete="RESTRICT"), nullable=False, index=True)
    assigned_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"))
    assigned_at = db.Column(db.DateTime(timezone=True), nullable=False, server_default=func.now())
    role = db.relationship("Role")
    access_group = db.relationship("AccessGroup", back_populates="role_assignments")


class UserAccessGroup(db.Model):
    """Add an individual bundle without replacing the account's role bundles.

    Effective access is still intersected with the fixed role ceiling, so this
    join table cannot grant a Student Staff or administrative permissions.
    """

    __tablename__ = "user_access_groups"
    __table_args__ = (
        UniqueConstraint("user_id", "access_group_id", name="uq_user_access_group"),
    )

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True)
    access_group_id = db.Column(db.Integer, db.ForeignKey("access_groups.id", ondelete="RESTRICT"), nullable=False, index=True)
    assigned_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"))
    assigned_at = db.Column(db.DateTime(timezone=True), nullable=False, server_default=func.now())
    access_group = db.relationship("AccessGroup", back_populates="user_assignments")
    user = db.relationship("User", foreign_keys=[user_id])
    assigner = db.relationship("User", foreign_keys=[assigned_by])


class RoleModuleAccess(db.Model):
    """Store administrator-managed module availability for a fixed role.

    Role permissions still define the maximum authority; this table can only
    remove a role's module access. The unique key prevents conflicting states.
    """

    __tablename__ = "role_module_access"
    __table_args__ = (
        UniqueConstraint("role_id", "module_key", name="uq_role_module_access"),
        CheckConstraint(
            "module_key IN ('profile', 'system_users', 'support_requests', 'settings', 'system_security')",
            name="check_role_module_access_key",
        ),
    )

    id = db.Column(db.Integer, primary_key=True)
    role_id = db.Column(db.Integer, db.ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False, index=True)
    module_key = db.Column(db.String(40), nullable=False)
    enabled = db.Column(db.Boolean, nullable=False, default=True, server_default="1")
    updated_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"))
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())
    role = db.relationship("Role")
    updater = db.relationship("User")
