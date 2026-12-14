"""Validated Access Group changes with audit records and role ceilings."""

from sqlalchemy import delete, select

from app.extensions import db
from app.models import (
    AccessGroup,
    AccessGroupPermission,
    AuditLog,
    Permission,
    Role,
    RoleAccessGroup,
    RolePermission,
    User,
    UserAccessGroup,
    UserRole,
)
from app.services.access_control import (
    ALL_PERMISSION_NAMES,
    actor_role,
    can_configure_permissions,
    DEFAULT_GROUPS,
    get_role_name,
    has_permission,
    ROLE_PERMISSION_LIMITS,
)


class AccessGroupError(ValueError):
    """Raised when an Access Group change violates an authorization rule."""


def _audit(actor, action, group, result="SUCCESS", reason=None):
    """Record who changed a bundle so permission changes remain attributable."""
    db.session.add(AuditLog(
        actor_user_id=actor.id,
        actor_role=actor_role(actor),
        action=action,
        target_type="AccessGroup",
        target_id=str(group.id),
        result=result,
        reason=reason,
    ))


def _require(actor, permission):
    """Recheck the permission in the service, even when routes already check it."""
    if not has_permission(actor.id, permission):
        raise AccessGroupError("You are not authorised to manage access groups.")


def _permission_names(group):
    return {row.permission.name for row in group.permissions}


def _role_ceiling(role_id):
    role = db.session.get(Role, role_id)
    if role is None or role.name not in ROLE_PERMISSION_LIMITS:
        return set()
    mapped = set(db.session.scalars(
        select(Permission.name)
        .join(RolePermission, RolePermission.permission_id == Permission.id)
        .where(RolePermission.role_id == role_id)
    ).all())
    return mapped & ROLE_PERMISSION_LIMITS[role.name]


def _group_compatible_with_assignments(group, proposed_names):
    """Protect every current recipient before a shared bundle is changed.

    A group can be assigned to several roles and accounts, so validating only
    the editor's role could silently escalate another recipient.
    """
    role_ids = set(db.session.scalars(
        select(RoleAccessGroup.role_id).where(
            RoleAccessGroup.access_group_id == group.id
        )
    ).all())
    user_ids = set(db.session.scalars(
        select(UserAccessGroup.user_id).where(
            UserAccessGroup.access_group_id == group.id
        )
    ).all())
    for user_id in user_ids:
        assigned_roles = set(db.session.scalars(
            select(UserRole.role_id).where(UserRole.user_id == user_id)
        ).all())
        # Ambiguous or missing fixed roles cannot be used to validate a grant.
        if len(assigned_roles) != 1:
            return False
        role_ids.update(assigned_roles)
    return all(proposed_names <= _role_ceiling(role_id) for role_id in role_ids)


def create_group(actor, name, description, permission_names):
    """Create a catalog-only bundle within personal or delegated authority."""
    _require(actor, "access_groups.create")
    name = name.strip() if isinstance(name, str) else ""
    description = description.strip() if isinstance(description, str) else ""
    names = set(permission_names)
    if not 2 <= len(name) <= 80 or len(description) > 500:
        raise AccessGroupError("Provide a group name and a description of at most 500 characters.")
    if names - ALL_PERMISSION_NAMES:
        raise AccessGroupError("The group includes an unknown permission.")
    if not can_configure_permissions(actor, names):
        raise AccessGroupError("You cannot configure permissions beyond your delegated authority.")
    if db.session.scalar(select(AccessGroup.id).where(AccessGroup.name == name)):
        raise AccessGroupError("An Access Group with that name already exists.")

    group = AccessGroup(name=name, description=description, created_by=actor.id, updated_by=actor.id)
    db.session.add(group)
    db.session.flush()
    permissions = db.session.scalars(select(Permission).where(Permission.name.in_(names))).all() if names else []
    for permission in permissions:
        db.session.add(AccessGroupPermission(access_group_id=group.id, permission_id=permission.id))
    _audit(actor, "ACCESS_GROUP_CREATED", group)
    db.session.commit()
    return group


def update_group(actor, group_id, name, description, permission_names):
    """Validate all existing recipients before replacing a bundle's grants."""
    _require(actor, "access_groups.edit")
    group = db.session.get(AccessGroup, group_id)
    if group is None:
        raise AccessGroupError("Access Group not found.")
    if group.is_system:
        raise AccessGroupError("Protected default groups cannot be edited.")
    protected_role = db.session.scalar(
        select(Role.name)
        .join(RoleAccessGroup, RoleAccessGroup.role_id == Role.id)
        .where(
            RoleAccessGroup.access_group_id == group.id,
            Role.name.in_(("Admin", "Superadmin")),
        )
    )
    if protected_role and actor_role(actor) != "Superadmin":
        raise AccessGroupError("Only a Superadmin may edit a group assigned to an administrator role.")

    name = name.strip() if isinstance(name, str) else ""
    description = description.strip() if isinstance(description, str) else ""
    names = set(permission_names)
    if not 2 <= len(name) <= 80 or len(description) > 500:
        raise AccessGroupError("Provide a group name and a description of at most 500 characters.")
    if names - ALL_PERMISSION_NAMES:
        raise AccessGroupError("The group includes an unknown permission.")
    if not can_configure_permissions(actor, names):
        raise AccessGroupError("You cannot configure permissions beyond your delegated authority.")
    if not _group_compatible_with_assignments(group, names):
        raise AccessGroupError("These permissions exceed a role assigned to this group.")
    duplicate = db.session.scalar(select(AccessGroup.id).where(
        AccessGroup.name == name, AccessGroup.id != group.id,
    ))
    if duplicate:
        raise AccessGroupError("An Access Group with that name already exists.")

    group.name = name
    group.description = description
    group.updated_by = actor.id
    db.session.execute(delete(AccessGroupPermission).where(
        AccessGroupPermission.access_group_id == group.id,
    ))
    permissions = db.session.scalars(select(Permission).where(Permission.name.in_(names))).all() if names else []
    for permission in permissions:
        db.session.add(AccessGroupPermission(access_group_id=group.id, permission_id=permission.id))
    _audit(actor, "ACCESS_GROUP_UPDATED", group)
    db.session.commit()
    return group


def set_group_enabled(actor, group_id, enabled):
    """Toggle a custom bundle while keeping protected role baselines available."""
    _require(actor, "access_groups.enable_disable")
    group = db.session.get(AccessGroup, group_id)
    if group is None:
        raise AccessGroupError("Access Group not found.")
    if group.is_system:
        raise AccessGroupError("Protected default groups cannot be disabled.")
    protected_role = db.session.scalar(
        select(Role.name)
        .join(RoleAccessGroup, RoleAccessGroup.role_id == Role.id)
        .where(
            RoleAccessGroup.access_group_id == group.id,
            Role.name.in_(("Admin", "Superadmin")),
        )
    )
    if protected_role and actor_role(actor) != "Superadmin":
        raise AccessGroupError("Only a Superadmin may change a group assigned to an administrator role.")
    group.enabled = bool(enabled)
    group.updated_by = actor.id
    _audit(actor, "ACCESS_GROUP_ENABLED" if enabled else "ACCESS_GROUP_DISABLED", group)
    db.session.commit()


def delete_group(actor, group_id):
    """Delete an unused custom bundle while retaining its audit event."""
    _require(actor, "access_groups.delete")
    group = db.session.get(AccessGroup, group_id)
    if group is None:
        raise AccessGroupError("Access Group not found.")
    if group.is_system:
        raise AccessGroupError("Protected default groups cannot be deleted.")
    if group.role_assignments or group.user_assignments:
        raise AccessGroupError("Unassign this group before deleting it.")
    _audit(actor, "ACCESS_GROUP_DELETED", group, reason="Unused custom group deleted.")
    db.session.delete(group)
    db.session.commit()


def set_group_assignment(actor, group_id, target_type, target_id, assigned):
    """Assign a bundle only within the actor's scope and recipient's ceiling.

    Role ceilings are checked at assignment time as well as during permission
    evaluation so an invalid bundle cannot become active through later edits.
    """
    _require(actor, "access_groups.assign")
    group = db.session.get(AccessGroup, group_id)
    if group is None or not group.enabled:
        raise AccessGroupError("Enabled Access Group not found.")
    role_name = actor_role(actor)
    if target_type == "role":
        role = db.session.scalar(select(Role).where(Role.id == target_id))
        if role is None or role.name not in {"Superadmin", "Admin", "Staff", "Student"}:
            raise AccessGroupError("Choose one of the four fixed system roles.")
        if role_name == "Admin" and role.name not in {"Staff", "Student"}:
            raise AccessGroupError("Admins may only manage Staff and Student access groups.")
        if role.name == "Superadmin":
            raise AccessGroupError("The Superadmin baseline cannot be changed here.")
        if group.is_system:
            default_role = DEFAULT_GROUPS.get(group.name, (None, set()))[0]
            if default_role not in {"Staff", "Student"} or role.name != default_role:
                raise AccessGroupError("Protected baselines can only be assigned to their own Staff or Student role.")
        elif assigned and not can_configure_permissions(actor, _permission_names(group)):
            raise AccessGroupError("You cannot assign permissions beyond your delegated authority.")
        if not _permission_names(group) <= _role_ceiling(role.id):
            raise AccessGroupError("This group grants permissions beyond the selected role's ceiling.")
        existing = db.session.scalar(select(RoleAccessGroup).where(
            RoleAccessGroup.role_id == role.id,
            RoleAccessGroup.access_group_id == group.id,
        ))
        if assigned and existing is None:
            db.session.add(RoleAccessGroup(role_id=role.id, access_group_id=group.id, assigned_by=actor.id))
        elif not assigned and existing is not None:
            db.session.delete(existing)
        target_label = f"role:{role.name}"
    elif target_type == "user":
        if group.is_system:
            raise AccessGroupError("Protected default groups cannot be assigned directly to users.")
        user = db.session.get(User, target_id)
        if user is None or get_role_name(user.id) is None:
            raise AccessGroupError("Choose an account with exactly one fixed system role.")
        user_role = get_role_name(user.id)
        if role_name == "Admin" and user_role not in {"Staff", "Student"}:
            raise AccessGroupError("Admins may only manage Staff and Student access groups.")
        if user_role == "Superadmin":
            raise AccessGroupError("Individual Access Groups cannot alter Superadmin safeguards.")
        if not _permission_names(group) <= ROLE_PERMISSION_LIMITS[user_role]:
            raise AccessGroupError("This group grants permissions beyond the user's role ceiling.")
        if assigned and not can_configure_permissions(actor, _permission_names(group)):
            raise AccessGroupError("You cannot assign permissions beyond your delegated authority.")
        existing = db.session.scalar(select(UserAccessGroup).where(
            UserAccessGroup.user_id == user.id,
            UserAccessGroup.access_group_id == group.id,
        ))
        if assigned and existing is None:
            db.session.add(UserAccessGroup(user_id=user.id, access_group_id=group.id, assigned_by=actor.id))
        elif not assigned and existing is not None:
            db.session.delete(existing)
        target_label = f"user:{user.id}"
    else:
        raise AccessGroupError("Invalid assignment type.")

    _audit(actor, "ACCESS_GROUP_ASSIGNED" if assigned else "ACCESS_GROUP_UNASSIGNED", group, reason=target_label)
    db.session.commit()
