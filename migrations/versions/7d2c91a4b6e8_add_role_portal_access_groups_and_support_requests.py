"""Add profile fields, bounded Access Groups and support request workflows.

Revision ID: 7d2c91a4b6e8
Revises: 5e8d2f9c41a7

Existing user rows are retained: profile fields are nullable and new case
tables begin empty. Downgrade removes the newly introduced case data and
profile fields, so it must not be used after the application has accepted cases.
"""
from alembic import op
import sqlalchemy as sa


revision = "7d2c91a4b6e8"
down_revision = "5e8d2f9c41a7"
branch_labels = None
depends_on = None


PERMISSIONS = {
    "profile.view": "View the signed-in user's profile.",
    "system_users.module": "Show the System Users module.",
    "system_users.view": "View and search system users.",
    "system_users.create": "Create invited accounts through the invitation workflow.",
    "system_users.edit": "Edit permitted user profile fields.",
    "system_users.activate": "Activate a disabled account.",
    "system_users.disable": "Disable an active account.",
    "system_users.delete": "Soft-deactivate an account.",
    "system_users.invite": "Issue an account invitation.",
    "system_users.resend_invitation": "Resend an eligible account invitation.",
    "support_requests.module": "Show the Support Requests module.",
    "support_requests.view_all": "View all support requests.",
    "support_requests.view_assigned": "View assigned support requests.",
    "support_requests.view_own": "View own support requests.",
    "support_requests.submit": "Submit a support request.",
    "support_requests.assign": "Assign a request to active Staff.",
    "support_requests.comment": "Add a staff comment to a request.",
    "support_requests.change_status": "Change request status with a note.",
    "settings.module": "Show administration settings.",
    "access_groups.view": "View Access Groups.",
    "access_groups.create": "Create an Access Group.",
    "access_groups.edit": "Edit an Access Group.",
    "access_groups.assign": "Assign Access Groups within role ceilings.",
    "access_groups.enable_disable": "Enable or disable an Access Group.",
    "access_groups.delete": "Delete an unused custom Access Group.",
    "system.security.manage": "Manage system-wide security configuration.",
}

PROFILE = {"profile.view"}
SYSTEM_USERS = {
    "system_users.module", "system_users.view", "system_users.create",
    "system_users.edit", "system_users.activate", "system_users.disable",
    "system_users.delete", "system_users.invite",
    "system_users.resend_invitation",
}
SUPPORT_ADMIN = {
    "support_requests.module", "support_requests.view_all",
    "support_requests.assign",
    "support_requests.comment", "support_requests.change_status",
}
SETTINGS = {
    "settings.module", "access_groups.view", "access_groups.create",
    "access_groups.edit", "access_groups.assign",
    "access_groups.enable_disable",
    "access_groups.delete",
}
ADMIN_PERSONAL = PROFILE | SYSTEM_USERS | SUPPORT_ADMIN | SETTINGS
ROLE_LIMITS = {
    "Superadmin": set(PERMISSIONS),
    # Admin's role cap covers personal administration only. Delegation to
    # Staff and Student uses their separate fixed permission ceilings.
    "Admin": ADMIN_PERSONAL,
    "Staff": PROFILE | {
        "support_requests.module", "support_requests.view_assigned",
        "support_requests.comment", "support_requests.change_status",
    },
    "Student": PROFILE | {
        "support_requests.module", "support_requests.view_own",
        "support_requests.submit",
    },
}
GROUPS = {
    "Superadmin System Access": ("Superadmin", ROLE_LIMITS["Superadmin"]),
    "Administrator Access": ("Admin", ROLE_LIMITS["Admin"]),
    "Staff Casework": ("Staff", ROLE_LIMITS["Staff"]),
    "Student Self Service": ("Student", ROLE_LIMITS["Student"]),
}


def upgrade():
    # Legacy accounts have no verified name or phone source, so these fields
    # remain nullable rather than being backfilled with invented identity data.
    op.add_column("users", sa.Column("first_name", sa.String(80), nullable=True))
    op.add_column("users", sa.Column("last_name", sa.String(80), nullable=True))
    op.add_column("users", sa.Column("contact_number", sa.String(30), nullable=True))

    # Permission bundles reference the existing catalog. RESTRICT on catalog
    # and role references prevents removing policy rows still used by a group.
    op.create_table(
        "access_groups",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(80), nullable=False),
        sa.Column("description", sa.String(500), nullable=False, server_default=""),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("is_system", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("updated_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_access_groups_name", "access_groups", ["name"], unique=True)
    op.create_table(
        "access_group_permissions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("access_group_id", sa.Integer(), sa.ForeignKey("access_groups.id", ondelete="CASCADE"), nullable=False),
        sa.Column("permission_id", sa.Integer(), sa.ForeignKey("permissions.id", ondelete="RESTRICT"), nullable=False),
        sa.UniqueConstraint("access_group_id", "permission_id", name="uq_access_group_permission"),
    )
    op.create_index("ix_access_group_permissions_access_group_id", "access_group_permissions", ["access_group_id"])
    op.create_index("ix_access_group_permissions_permission_id", "access_group_permissions", ["permission_id"])
    op.create_table(
        "role_access_groups",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("role_id", sa.Integer(), sa.ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("access_group_id", sa.Integer(), sa.ForeignKey("access_groups.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("assigned_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("assigned_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("role_id", "access_group_id", name="uq_role_access_group"),
    )
    op.create_index("ix_role_access_groups_role_id", "role_access_groups", ["role_id"])
    op.create_index("ix_role_access_groups_access_group_id", "role_access_groups", ["access_group_id"])
    op.create_table(
        "user_access_groups",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("access_group_id", sa.Integer(), sa.ForeignKey("access_groups.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("assigned_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("assigned_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("user_id", "access_group_id", name="uq_user_access_group"),
    )
    op.create_index("ix_user_access_groups_user_id", "user_access_groups", ["user_id"])
    op.create_index("ix_user_access_groups_access_group_id", "user_access_groups", ["access_group_id"])

    # Case ownership and assignment reference retained accounts; comments and
    # history cascade only with their parent case, never with a user deletion.
    op.create_table(
        "support_requests",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("student_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("assigned_staff_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="RESTRICT")),
        sa.Column("support_type", sa.String(30), nullable=False),
        sa.Column("details", sa.Text(), nullable=False),
        sa.Column("status", sa.String(20), nullable=False, server_default="Active"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("status IN ('Active', 'In Progress', 'Resolved', 'Closed')", name="check_support_request_status"),
        sa.CheckConstraint("support_type IN ('wellbeing', 'academic', 'financial', 'accessibility', 'other')", name="check_support_request_type"),
    )
    for column in ("student_id", "assigned_staff_id", "support_type", "status", "created_at"):
        op.create_index(f"ix_support_requests_{column}", "support_requests", [column])
    op.create_table(
        "support_request_comments",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("support_request_id", sa.Integer(), sa.ForeignKey("support_requests.id", ondelete="CASCADE"), nullable=False),
        sa.Column("author_user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_support_request_comments_support_request_id", "support_request_comments", ["support_request_id"])
    op.create_index("ix_support_request_comments_author_user_id", "support_request_comments", ["author_user_id"])
    op.create_index("ix_support_request_comments_created_at", "support_request_comments", ["created_at"])
    op.create_table(
        "support_request_status_history",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("support_request_id", sa.Integer(), sa.ForeignKey("support_requests.id", ondelete="CASCADE"), nullable=False),
        sa.Column("actor_user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("previous_status", sa.String(20)),
        sa.Column("new_status", sa.String(20), nullable=False),
        sa.Column("comment", sa.String(1000), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("new_status IN ('Active', 'In Progress', 'Resolved', 'Closed')", name="check_support_history_new_status"),
        sa.CheckConstraint("previous_status IS NULL OR previous_status IN ('Active', 'In Progress', 'Resolved', 'Closed')", name="check_support_history_previous_status"),
    )
    op.create_index("ix_support_request_status_history_support_request_id", "support_request_status_history", ["support_request_id"])
    op.create_index("ix_support_request_status_history_actor_user_id", "support_request_status_history", ["actor_user_id"])
    op.create_index("ix_support_request_status_history_created_at", "support_request_status_history", ["created_at"])

    # Seed explicit permissions and protected role bundles. Existing roles and
    # permission rows are reused so the upgrade does not replace user data.
    bind = op.get_bind()
    roles = sa.table("roles", sa.column("id", sa.Integer), sa.column("name", sa.String), sa.column("description", sa.Text))
    permissions = sa.table("permissions", sa.column("id", sa.Integer), sa.column("name", sa.String), sa.column("description", sa.Text))
    existing_roles = {row.name: row.id for row in bind.execute(sa.select(roles.c.id, roles.c.name))}
    for name, description in (
        ("Superadmin", "Full system administration and configuration."),
        ("Admin", "Manage users, roles and support operations."),
        ("Staff", "Manage assigned student support requests."),
        ("Student", "Access student support services and own requests."),
    ):
        if name not in existing_roles:
            role_id = bind.execute(sa.insert(roles).values(name=name, description=description).returning(roles.c.id)).scalar_one()
            existing_roles[name] = role_id

    permission_ids = {row.name: row.id for row in bind.execute(sa.select(permissions.c.id, permissions.c.name))}
    for name, description in PERMISSIONS.items():
        if name not in permission_ids:
            permission_id = bind.execute(sa.insert(permissions).values(name=name, description=description).returning(permissions.c.id)).scalar_one()
            permission_ids[name] = permission_id

    role_permission = sa.table("role_permissions", sa.column("role_id", sa.Integer), sa.column("permission_id", sa.Integer))
    for role_name, names in ROLE_LIMITS.items():
        for name in names:
            exists = bind.execute(sa.select(role_permission.c.role_id).where(
                role_permission.c.role_id == existing_roles[role_name],
                role_permission.c.permission_id == permission_ids[name],
            )).first()
            if exists is None:
                bind.execute(sa.insert(role_permission).values(
                    role_id=existing_roles[role_name], permission_id=permission_ids[name],
                ))

    groups = sa.table("access_groups", sa.column("id", sa.Integer), sa.column("name", sa.String), sa.column("description", sa.String), sa.column("enabled", sa.Boolean), sa.column("is_system", sa.Boolean))
    group_permissions = sa.table("access_group_permissions", sa.column("access_group_id", sa.Integer), sa.column("permission_id", sa.Integer))
    role_groups = sa.table("role_access_groups", sa.column("role_id", sa.Integer), sa.column("access_group_id", sa.Integer))
    for group_name, (role_name, names) in GROUPS.items():
        group_id = bind.execute(sa.select(groups.c.id).where(groups.c.name == group_name)).scalar_one_or_none()
        if group_id is None:
            group_id = bind.execute(sa.insert(groups).values(
                name=group_name, description=f"Protected default permissions for {role_name}.",
                enabled=True, is_system=True,
            ).returning(groups.c.id)).scalar_one()
        for name in names:
            exists = bind.execute(sa.select(group_permissions.c.access_group_id).where(
                group_permissions.c.access_group_id == group_id,
                group_permissions.c.permission_id == permission_ids[name],
            )).first()
            if exists is None:
                bind.execute(sa.insert(group_permissions).values(
                    access_group_id=group_id, permission_id=permission_ids[name],
                ))
        exists = bind.execute(sa.select(role_groups.c.role_id).where(
            role_groups.c.role_id == existing_roles[role_name],
            role_groups.c.access_group_id == group_id,
        )).first()
        if exists is None:
            bind.execute(sa.insert(role_groups).values(
                role_id=existing_roles[role_name], access_group_id=group_id,
            ))


def downgrade():
    # Rollback drops tables introduced here, including cases entered after
    # upgrade. Keep catalog rows because later migrations may reference them.
    op.drop_table("support_request_status_history")
    op.drop_table("support_request_comments")
    for column in ("student_id", "assigned_staff_id", "support_type", "status", "created_at"):
        op.drop_index(f"ix_support_requests_{column}", table_name="support_requests")
    op.drop_table("support_requests")
    op.drop_index("ix_user_access_groups_access_group_id", table_name="user_access_groups")
    op.drop_index("ix_user_access_groups_user_id", table_name="user_access_groups")
    op.drop_table("user_access_groups")
    op.drop_index("ix_role_access_groups_access_group_id", table_name="role_access_groups")
    op.drop_index("ix_role_access_groups_role_id", table_name="role_access_groups")
    op.drop_table("role_access_groups")
    op.drop_index("ix_access_group_permissions_permission_id", table_name="access_group_permissions")
    op.drop_index("ix_access_group_permissions_access_group_id", table_name="access_group_permissions")
    op.drop_table("access_group_permissions")
    op.drop_index("ix_access_groups_name", table_name="access_groups")
    op.drop_table("access_groups")
    op.drop_column("users", "contact_number")
    op.drop_column("users", "last_name")
    op.drop_column("users", "first_name")
