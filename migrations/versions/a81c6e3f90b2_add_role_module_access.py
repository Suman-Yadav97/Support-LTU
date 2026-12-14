"""Add audited, role-scoped module availability controls.

Revision ID: a81c6e3f90b2
Revises: 7d2c91a4b6e8

The new table begins with each module enabled only when the existing fixed role
permission rows already include that module. Existing grants are preserved;
the new setting can narrow those grants but cannot expand a role's ceiling.
"""
from alembic import op
import sqlalchemy as sa


revision = "a81c6e3f90b2"
down_revision = "7d2c91a4b6e8"
branch_labels = None
depends_on = None


MODULES = {
    "profile": lambda name: name == "profile.view",
    "system_users": lambda name: name.startswith("system_users."),
    "support_requests": lambda name: name.startswith("support_requests."),
    "settings": lambda name: name == "settings.module" or name.startswith("access_groups.") or name == "settings.manage_role_access",
    "system_security": lambda name: name.startswith("system.security."),
}


def upgrade():
    op.create_table(
        "role_module_access",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("role_id", sa.Integer(), sa.ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("module_key", sa.String(40), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("updated_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("role_id", "module_key", name="uq_role_module_access"),
        sa.CheckConstraint(
            "module_key IN ('profile', 'system_users', 'support_requests', 'settings', 'system_security')",
            name="check_role_module_access_key",
        ),
    )
    op.create_index("ix_role_module_access_role_id", "role_module_access", ["role_id"])

    bind = op.get_bind()
    permissions = sa.table("permissions", sa.column("id", sa.Integer), sa.column("name", sa.String), sa.column("description", sa.Text))
    roles = sa.table("roles", sa.column("id", sa.Integer), sa.column("name", sa.String))
    role_permissions = sa.table("role_permissions", sa.column("role_id", sa.Integer), sa.column("permission_id", sa.Integer))
    groups = sa.table("access_groups", sa.column("id", sa.Integer), sa.column("name", sa.String))
    group_permissions = sa.table("access_group_permissions", sa.column("access_group_id", sa.Integer), sa.column("permission_id", sa.Integer))
    module_access = sa.table("role_module_access", sa.column("role_id", sa.Integer), sa.column("module_key", sa.String), sa.column("enabled", sa.Boolean))

    permission_id = bind.execute(sa.select(permissions.c.id).where(
        permissions.c.name == "settings.manage_role_access"
    )).scalar_one_or_none()
    if permission_id is None:
        permission_id = bind.execute(sa.insert(permissions).values(
            name="settings.manage_role_access",
            description="Manage module availability for authorised roles.",
        ).returning(permissions.c.id)).scalar_one()

    for role_name in ("Admin", "Superadmin"):
        role_id = bind.execute(sa.select(roles.c.id).where(roles.c.name == role_name)).scalar_one()
        exists = bind.execute(sa.select(role_permissions.c.role_id).where(
            role_permissions.c.role_id == role_id,
            role_permissions.c.permission_id == permission_id,
        )).first()
        if exists is None:
            bind.execute(sa.insert(role_permissions).values(role_id=role_id, permission_id=permission_id))
        group_name = "Administrator Access" if role_name == "Admin" else "Superadmin System Access"
        group_id = bind.execute(sa.select(groups.c.id).where(groups.c.name == group_name)).scalar_one_or_none()
        if group_id is not None:
            exists = bind.execute(sa.select(group_permissions.c.access_group_id).where(
                group_permissions.c.access_group_id == group_id,
                group_permissions.c.permission_id == permission_id,
            )).first()
            if exists is None:
                bind.execute(sa.insert(group_permissions).values(access_group_id=group_id, permission_id=permission_id))

    existing_roles = bind.execute(sa.select(roles.c.id, roles.c.name)).all()
    grants = bind.execute(
        sa.select(role_permissions.c.role_id, permissions.c.name)
        .join(permissions, permissions.c.id == role_permissions.c.permission_id)
    ).all()
    grants_by_role = {}
    for role_id, permission_name in grants:
        grants_by_role.setdefault(role_id, set()).add(permission_name)

    # Do not rewrite permission assignments; record their current module availability.
    for role_id, role_name in existing_roles:
        role_grants = grants_by_role.get(role_id, set())
        for module_key, permits in MODULES.items():
            enabled = any(permits(name) for name in role_grants)
            bind.execute(sa.insert(module_access).values(
                role_id=role_id, module_key=module_key, enabled=enabled,
            ))


def downgrade():
    # The toggle history is a policy configuration; rollback drops its table.
    # Keep the permission catalog row because seeded groups may still reference it.
    op.drop_index("ix_role_module_access_role_id", table_name="role_module_access")
    op.drop_table("role_module_access")
