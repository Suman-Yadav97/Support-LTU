"""Permission catalog, fixed-role ceilings, and Access Group enforcement."""

from functools import wraps

from flask import abort
from flask_login import current_user
from sqlalchemy import select

from app.extensions import db
from app.models import (
    AccessGroup,
    AccessGroupPermission,
    Permission,
    Role,
    RoleModuleAccess,
    RoleAccessGroup,
    RolePermission,
    UserAccessGroup,
    UserRole,
)


ROLE_NAMES = ("Superadmin", "Admin", "Staff", "Student")

# This migration-managed ceiling is deliberately separate from editable
# Access Groups: a bundle can only grant actions already permitted to a role.
PERMISSION_CATALOG = {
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
    "support_requests.view_assigned": "View requests assigned to the signed-in staff member.",
    "support_requests.view_own": "View requests submitted by the signed-in student.",
    "support_requests.submit": "Submit a support request.",
    "support_requests.assign": "Assign a request to an active Staff account.",
    "support_requests.comment": "Add a staff comment to an accessible request.",
    "support_requests.change_status": "Change request status with a required note.",
    "settings.module": "Show administration settings.",
    "settings.manage_role_access": "Manage module availability for authorised roles.",
    "access_groups.view": "View Access Groups.",
    "access_groups.create": "Create an Access Group.",
    "access_groups.edit": "Edit an Access Group.",
    "access_groups.assign": "Assign Access Groups within role ceilings.",
    "access_groups.enable_disable": "Enable or disable an Access Group.",
    "access_groups.delete": "Delete an unused custom Access Group.",
    "system.security.manage": "Manage system-wide security configuration.",
}

ALL_PERMISSION_NAMES = frozenset(PERMISSION_CATALOG)

PROFILE = {"profile.view"}
SYSTEM_USER = {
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
    "settings.module", "settings.manage_role_access", "access_groups.view", "access_groups.create",
    "access_groups.edit", "access_groups.assign",
    "access_groups.enable_disable",
    "access_groups.delete",
}
ADMIN_PERSONAL_PERMISSIONS = PROFILE | SYSTEM_USER | SUPPORT_ADMIN | SETTINGS
ROLE_PERMISSION_LIMITS = {
    "Superadmin": set(ALL_PERMISSION_NAMES),
    "Admin": ADMIN_PERSONAL_PERMISSIONS,
    "Staff": PROFILE | {
        "support_requests.module", "support_requests.view_assigned",
        "support_requests.comment", "support_requests.change_status",
    },
    "Student": PROFILE | {
        "support_requests.module", "support_requests.view_own",
        "support_requests.submit",
    },
}

# Admin's authority to configure other accounts is deliberately separate from
# its personal role ceiling. It covers only Staff and Student capabilities.
ADMIN_DELEGATION_PERMISSIONS = (
    ROLE_PERMISSION_LIMITS["Staff"] | ROLE_PERMISSION_LIMITS["Student"]
)
ACCESS_GROUP_ADMIN_ACTIONS = {
    "access_groups.create", "access_groups.edit", "access_groups.assign",
}

DEFAULT_GROUPS = {
    "Superadmin System Access": ("Superadmin", ROLE_PERMISSION_LIMITS["Superadmin"]),
    "Administrator Access": ("Admin", ROLE_PERMISSION_LIMITS["Admin"]),
    "Staff Casework": ("Staff", ROLE_PERMISSION_LIMITS["Staff"]),
    "Student Self Service": ("Student", ROLE_PERMISSION_LIMITS["Student"]),
}

# A module switch can only filter permissions inside a role's fixed ceiling.
# This mapping also keeps navigation and route checks tied to the same setting.
MODULE_PERMISSION_MAP = {
    "profile": {"profile.view"},
    "system_users": {name for name in ALL_PERMISSION_NAMES if name.startswith("system_users.")},
    "support_requests": {name for name in ALL_PERMISSION_NAMES if name.startswith("support_requests.")},
    "settings": {name for name in ALL_PERMISSION_NAMES if name.startswith(("settings.", "access_groups."))},
    "system_security": {name for name in ALL_PERMISSION_NAMES if name.startswith("system.security.")},
}


def seed_access_control():
    """Create missing catalog and baseline rows without replacing custom groups.

    Keeping this seed additive lets an existing installation run initialization
    more than once without losing administrator-created bundles or assignments.
    """
    roles = {
        role.name: role
        for role in db.session.scalars(select(Role)).all()
        if role.name in ROLE_NAMES
    }
    missing = set(ROLE_NAMES) - set(roles)
    if missing:
        raise RuntimeError("Run the database migration and role initialization first.")

    permissions = {
        permission.name: permission
        for permission in db.session.scalars(select(Permission)).all()
    }
    for name, description in PERMISSION_CATALOG.items():
        if name not in permissions:
            permission = Permission(name=name, description=description)
            db.session.add(permission)
            permissions[name] = permission
    db.session.flush()

    for role_name, names in ROLE_PERMISSION_LIMITS.items():
        role = roles[role_name]
        existing = {
            row.permission.name for row in role.permission_assignments
        }
        for name in names - existing:
            db.session.add(RolePermission(
                role_id=role.id,
                permission_id=permissions[name].id,
            ))

    # Existing role grants determine each module's initial state. Re-running
    # initialization adds missing rows without overwriting later admin choices.
    for role_name, role in roles.items():
        existing_modules = {
            row.module_key for row in db.session.scalars(
                select(RoleModuleAccess).where(RoleModuleAccess.role_id == role.id)
            ).all()
        }
        for module_key, module_permissions in MODULE_PERMISSION_MAP.items():
            if module_key not in existing_modules:
                db.session.add(RoleModuleAccess(
                    role_id=role.id,
                    module_key=module_key,
                    enabled=bool(module_permissions & ROLE_PERMISSION_LIMITS[role_name]),
                ))

    for group_name, (role_name, names) in DEFAULT_GROUPS.items():
        group = db.session.scalar(
            select(AccessGroup).where(AccessGroup.name == group_name)
        )
        if group is None:
            group = AccessGroup(
                name=group_name,
                description=f"Protected default permissions for {role_name}.",
                enabled=True,
                is_system=True,
            )
            db.session.add(group)
            db.session.flush()

        existing = {
            row.permission.name for row in group.permissions
        }
        for name in names - existing:
            db.session.add(AccessGroupPermission(
                access_group_id=group.id,
                permission_id=permissions[name].id,
            ))

        role = roles[role_name]
        if not any(row.role_id == role.id for row in group.role_assignments):
            db.session.add(RoleAccessGroup(
                role_id=role.id,
                access_group_id=group.id,
            ))

    db.session.commit()


def get_role_name(user_id):
    """Return the sole fixed system role; malformed multi-role users fail closed."""
    names = db.session.scalars(
        select(Role.name)
        .join(UserRole, UserRole.role_id == Role.id)
        .where(UserRole.user_id == user_id)
    ).all()
    if len(names) != 1 or names[0] not in ROLE_NAMES:
        return None
    return names[0]


def get_effective_permissions(user_id):
    """Union role and user group grants, then enforce the fixed-role ceiling."""
    role_name = get_role_name(user_id)
    if role_name is None:
        return set()

    # Both the database mapping and this code-defined ceiling must allow a
    # permission. A stale or overly broad row therefore cannot grant access.
    ceiling_ids = set(db.session.scalars(
        select(RolePermission.permission_id)
        .join(Role, RolePermission.role_id == Role.id)
        .where(Role.name == role_name)
    ).all())
    ceiling = set(db.session.scalars(
        select(Permission.name).where(Permission.id.in_(ceiling_ids))
    ).all())
    ceiling &= ROLE_PERMISSION_LIMITS[role_name]
    if role_name == "Superadmin":
        granted = ceiling & ALL_PERMISSION_NAMES
    else:
        # User-specific groups are additive so a tailored grant cannot accidentally
        # remove the services every member receives from their fixed role.
        user_group_ids = set(db.session.scalars(
            select(UserAccessGroup.access_group_id).where(
                UserAccessGroup.user_id == user_id
            )
        ).all())
        group_ids = set(db.session.scalars(
            select(RoleAccessGroup.access_group_id)
            .join(AccessGroup, AccessGroup.id == RoleAccessGroup.access_group_id)
            .where(
                RoleAccessGroup.role_id.in_(
                    select(UserRole.role_id).where(UserRole.user_id == user_id)
                ),
                AccessGroup.enabled.is_(True),
            )
        ).all())
        group_ids.update(db.session.scalars(
            select(AccessGroup.id).where(
                AccessGroup.id.in_(user_group_ids),
                AccessGroup.enabled.is_(True),
            )
        ).all())
        if not group_ids:
            granted = set()
        else:
            granted = set(db.session.scalars(
                select(Permission.name)
                .join(AccessGroupPermission, AccessGroupPermission.permission_id == Permission.id)
                .join(AccessGroup, AccessGroup.id == AccessGroupPermission.access_group_id)
                .where(
                    AccessGroup.id.in_(group_ids),
                    AccessGroup.enabled.is_(True),
                )
            ).all()) & ceiling

    enabled_modules = {
        row.module_key for row in db.session.scalars(
            select(RoleModuleAccess).where(
                RoleModuleAccess.role_id == db.session.scalar(
                    select(Role.id).where(Role.name == role_name)
                ),
                RoleModuleAccess.enabled.is_(True),
            )
        ).all()
    }
    # Even a missing module row fails closed. Superadmin retains the two
    # recovery controls needed to restore system access after a configuration error.
    result = set()
    for module_key, module_permissions in MODULE_PERMISSION_MAP.items():
        if module_key in enabled_modules or (
            role_name == "Superadmin" and module_key in {"settings", "system_security"}
        ):
            result.update(granted & module_permissions)
    return result


def can_configure_permissions(actor, permission_names):
    """Check whether an actor may define a bundle for its allowed targets.

    Admin can configure its own grants plus the bounded Staff/Student grants,
    but this delegation set is not added to Admin's personal permissions.
    Superadmin may configure the full catalog through its effective grants.
    """
    names = set(permission_names)
    personal = get_effective_permissions(actor.id)
    if names <= personal:
        return True
    if (
        get_role_name(actor.id) != "Admin"
        or not (ACCESS_GROUP_ADMIN_ACTIONS & personal)
    ):
        return False
    return names <= (personal | ADMIN_DELEGATION_PERMISSIONS)


def get_configurable_permissions(user_id):
    """Return grants the account may configure, without changing its access.

    The result populates the Access Group editor; every submitted selection is
    independently revalidated by the service before it is stored or assigned.
    """
    personal = get_effective_permissions(user_id)
    if (
        get_role_name(user_id) == "Admin"
        and bool(ACCESS_GROUP_ADMIN_ACTIONS & personal)
    ):
        return personal | ADMIN_DELEGATION_PERMISSIONS
    return personal


def has_permission(user_id, permission_name):
    """Check a catalogued permission at the server-side route boundary."""
    if permission_name not in ALL_PERMISSION_NAMES:
        return False
    return permission_name in get_effective_permissions(user_id)


def require_permission(permission_name):
    """Decorate an authenticated endpoint with a server-side permission check."""
    def decorate(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated:
                abort(403)
            if not has_permission(current_user.id, permission_name):
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorate


def actor_role(actor):
    return get_role_name(actor.id)


def actor_can_manage_user(actor, target):
    """Keep Admin within student/staff scope; Superadmin manages all fixed roles."""
    actor_name = actor_role(actor)
    target_role = get_role_name(target.id)
    if actor_name == "Superadmin":
        return target_role in ROLE_NAMES
    return actor_name == "Admin" and target_role in {"Student", "Staff"}
