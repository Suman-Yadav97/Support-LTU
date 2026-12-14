from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy import select

from app.extensions import db
from app.models import AccessGroup, Permission, Role, User, UserRole
from app.services.access_control import (
    DEFAULT_GROUPS,
    get_configurable_permissions,
    get_role_name,
    require_permission,
)
from app.services.access_group_service import (
    AccessGroupError,
    create_group,
    delete_group,
    set_group_assignment,
    set_group_enabled,
    update_group,
)
from app.services.user_display import get_display_name


access_groups_bp = Blueprint("access_groups", __name__, url_prefix="/settings/access-groups")


@access_groups_bp.route("")
@login_required
@require_permission("access_groups.view")
def list_groups():
    """List permission bundles after the route-level access check."""
    groups = db.session.scalars(select(AccessGroup).order_by(AccessGroup.name)).all()
    return render_template("access_groups/list.html", groups=groups)


@access_groups_bp.route("/new", methods=["GET", "POST"])
@login_required
@require_permission("access_groups.create")
def create():
    """Offer only permissions the actor can personally use or delegate."""
    permissions = db.session.scalars(
        select(Permission).where(
            Permission.name.in_(get_configurable_permissions(current_user.id))
        ).order_by(Permission.name)
    ).all()
    if request.method == "POST":
        try:
            create_group(
                current_user,
                request.form.get("name", ""),
                request.form.get("description", ""),
                request.form.getlist("permissions"),
            )
        except AccessGroupError as error:
            flash(str(error), "error")
        else:
            flash("Access Group created.", "success")
            return redirect(url_for("access_groups.list_groups"))
    return render_template("access_groups/form.html", group=None, permissions=permissions)


@access_groups_bp.route("/<int:group_id>", methods=["GET", "POST"])
@login_required
@require_permission("access_groups.edit")
def edit(group_id):
    """Edit a bundle while the service rechecks every submitted action."""
    group = db.session.get(AccessGroup, group_id)
    if group is None:
        from flask import abort
        abort(404)
    permissions = db.session.scalars(
        select(Permission).where(
            Permission.name.in_(get_configurable_permissions(current_user.id))
        ).order_by(Permission.name)
    ).all()
    if request.method == "POST":
        action = request.form.get("action", "edit")
        try:
            if action == "edit":
                update_group(
                    current_user, group.id,
                    request.form.get("name", ""),
                    request.form.get("description", ""),
                    request.form.getlist("permissions"),
                )
                flash("Access Group updated.", "success")
            elif action == "toggle":
                set_group_enabled(current_user, group.id, request.form.get("enabled") == "yes")
                flash("Access Group status updated.", "success")
            elif action == "delete":
                delete_group(current_user, group.id)
                flash("Access Group deleted.", "success")
                return redirect(url_for("access_groups.list_groups"))
            elif action == "assignment":
                target_id = int(request.form.get("target_id", ""))
                set_group_assignment(
                    current_user, group.id, request.form.get("target_type", ""),
                    target_id, request.form.get("assigned") == "yes",
                )
                flash("Access Group assignment updated.", "success")
            else:
                from flask import abort
                abort(400)
            return redirect(url_for("access_groups.edit", group_id=group.id))
        except (AccessGroupError, ValueError) as error:
            flash(str(error) or "Provide a valid assignment.", "error")

    actor_role = get_role_name(current_user.id)
    role_options = db.session.execute(
        select(Role.id, Role.name).where(Role.name != "Superadmin").order_by(Role.name)
    ).all()
    default_role = DEFAULT_GROUPS.get(group.name, (None, set()))[0] if group.is_system else None
    may_manage_role_assignment = default_role in {"Staff", "Student"}
    if group.is_system:
        role_options = [row for row in role_options if row.name == default_role]
    elif actor_role == "Admin":
        role_options = [row for row in role_options if row.name in {"Student", "Staff"}]
    accounts = db.session.scalars(
        select(User).join(UserRole, UserRole.user_id == User.id)
        .join(Role, Role.id == UserRole.role_id)
        .where(User.status != "DEACTIVATED", Role.name != "Superadmin")
        .order_by(User.last_name, User.first_name, User.id).limit(500)
    ).all()
    if actor_role == "Admin":
        target_ids = set(db.session.scalars(
            select(UserRole.user_id).join(Role, Role.id == UserRole.role_id)
            .where(Role.name.in_(("Student", "Staff")))
        ).all())
        accounts = [account for account in accounts if account.id in target_ids]
    return render_template(
        "access_groups/form.html", group=group, permissions=permissions,
        role_options=role_options, accounts=accounts,
        may_manage_role_assignment=may_manage_role_assignment,
        account_names={account.id: get_display_name(account) for account in accounts},
        selected_permissions={row.permission.name for row in group.permissions},
        assigned_roles={row.role.name for row in group.role_assignments},
        assigned_users={row.user_id for row in group.user_assignments},
    )
