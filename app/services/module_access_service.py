"""Validate and audit changes to fixed-role module availability."""

from flask import request
from sqlalchemy import select

from app.extensions import db
from app.models import AuditLog, Role, RoleModuleAccess
from app.services.access_control import (
    MODULE_PERMISSION_MAP,
    ROLE_PERMISSION_LIMITS,
    get_role_name,
)


class ModuleAccessError(ValueError):
    """Raised when a requested change crosses the actor's delegated scope."""


def set_role_module_access(actor, role_id, module_key, enabled):
    """Change a role toggle only when the actor can safely administer it.

    A module toggle narrows a role's existing permission ceiling; it never
    creates a permission that the role could not already receive.
    """
    actor_role = get_role_name(actor.id)
    if actor_role not in {"Admin", "Superadmin"}:
        raise ModuleAccessError("Only Admin and Superadmin may manage role access.")
    if module_key not in MODULE_PERMISSION_MAP:
        raise ModuleAccessError("Choose a recognised module.")

    role = db.session.get(Role, role_id)
    if role is None or role.name not in ROLE_PERMISSION_LIMITS:
        raise ModuleAccessError("Choose one of the existing system roles.")
    if actor_role == "Admin" and role.name not in {"Staff", "Student"}:
        raise ModuleAccessError("Admins may only configure Staff and Student access.")

    allowed_for_role = MODULE_PERMISSION_MAP[module_key] & ROLE_PERMISSION_LIMITS[role.name]
    if not allowed_for_role:
        raise ModuleAccessError("This role has no fixed permission for that module.")
    if (
        actor_role == "Superadmin"
        and role.name == "Superadmin"
        and module_key in {"settings", "system_security"}
        and not enabled
    ):
        raise ModuleAccessError("Superadmin recovery access must remain enabled.")

    row = db.session.scalar(select(RoleModuleAccess).where(
        RoleModuleAccess.role_id == role.id,
        RoleModuleAccess.module_key == module_key,
    ))
    if row is None:
        row = RoleModuleAccess(role_id=role.id, module_key=module_key)
        db.session.add(row)
    row.enabled = bool(enabled)
    row.updated_by = actor.id
    db.session.add(AuditLog(
        actor_user_id=actor.id,
        actor_role=actor_role,
        action="ROLE_MODULE_ACCESS_ENABLED" if enabled else "ROLE_MODULE_ACCESS_DISABLED",
        target_type="RoleModuleAccess",
        target_id=f"{role.id}:{module_key}",
        result="SUCCESS",
        reason=f"{module_key} access {'enabled' if enabled else 'disabled'} for {role.name}.",
        ip_address=request.remote_addr,
    ))
    db.session.commit()
