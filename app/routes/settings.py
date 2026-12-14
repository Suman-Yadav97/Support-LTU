"""Role-scoped module availability management."""

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy import select

from app.extensions import db
from app.models import Role, RoleModuleAccess
from app.services.access_control import (
    MODULE_PERMISSION_MAP, ROLE_NAMES, ROLE_PERMISSION_LIMITS,
    get_role_name, require_permission,
)
from app.services.module_access_service import ModuleAccessError, set_role_module_access


settings_bp = Blueprint("settings", __name__, url_prefix="/settings")

MODULE_LABELS = {
    "profile": "Profile",
    "system_users": "System Users",
    "support_requests": "Support Requests",
    "settings": "Settings and Access Groups",
    "system_security": "System Security",
}


@settings_bp.route("/manage", methods=["GET", "POST"])
@login_required
@require_permission("settings.manage_role_access")
def manage_role_access():
    """Let authorised administrators alter module availability in their scope."""
    actor_role = get_role_name(current_user.id)
    if actor_role not in {"Admin", "Superadmin"}:
        abort(403)

    roles = db.session.scalars(
        select(Role).where(Role.name.in_(ROLE_NAMES)).order_by(Role.id)
    ).all()
    if actor_role == "Admin":
        roles = [role for role in roles if role.name in {"Staff", "Student"}]

    if request.method == "POST":
        try:
            role_id = int(request.form.get("role_id", ""))
            module_key = request.form.get("module_key", "")
            enabled = request.form.get("enabled") == "yes"
            set_role_module_access(current_user, role_id, module_key, enabled)
        except (TypeError, ValueError, ModuleAccessError) as error:
            flash(str(error) or "Choose a valid role and module.", "error")
        else:
            flash("Role module access updated.", "success")
            return redirect(url_for("settings.manage_role_access"))

    allowed_role_ids = [role.id for role in roles]
    states = {
        (row.role_id, row.module_key): row.enabled
        for row in db.session.scalars(
            select(RoleModuleAccess).where(RoleModuleAccess.role_id.in_(allowed_role_ids))
        ).all()
    } if allowed_role_ids else {}
    return render_template(
        "settings/manage.html",
        roles=roles,
        module_labels=MODULE_LABELS,
        states=states,
        actor_role=actor_role,
        module_permissions={
            role.name: {
                key for key, permissions in MODULE_PERMISSION_MAP.items()
                if permissions & ROLE_PERMISSION_LIMITS[role.name]
            }
            for role in roles
        },
    )
