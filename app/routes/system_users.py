from datetime import datetime, timezone

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy import select

from app.extensions import db
from app.models import AuditLog, Role, User, UserRole
from app.services.access_control import actor_can_manage_user, get_role_name, require_permission
from app.services.email_security import decrypt_email
from app.services.invitation_service import InvitationError, resend_invitation
from app.services.user_display import get_display_name


system_users_bp = Blueprint("system_users", __name__, url_prefix="/users")
PAGE_SIZE = 25
VALID_STATUSES = {"INVITED", "ACTIVE", "LOCKED", "DISABLED", "DEACTIVATED"}


@system_users_bp.after_request
def prevent_user_data_caching(response):
    """Prevent account details from persisting in shared or browser caches."""
    response.headers["Cache-Control"] = "no-store, no-cache, private"
    response.headers["Pragma"] = "no-cache"
    return response


@system_users_bp.route("")
@login_required
@require_permission("system_users.view")
def list_users():
    """Search a bounded page of real accounts within the operator's scope."""
    actor_role = get_role_name(current_user.id)
    roles = db.session.execute(
        select(UserRole.user_id, Role.name)
        .join(Role, Role.id == UserRole.role_id)
    ).all()
    role_sets = {}
    for user_id, role_name in roles:
        role_sets.setdefault(user_id, set()).add(role_name)
    # A single fixed system role is required; malformed multi-role assignments
    # fail closed instead of depending on whichever row the database returns last.
    role_by_user = {
        user_id: next(iter(names)) for user_id, names in role_sets.items()
        if len(names) == 1 and next(iter(names)) in {"Student", "Staff", "Admin", "Superadmin"}
    }
    allowed_roles = {"Student", "Staff", "Admin", "Superadmin"} if actor_role == "Superadmin" else {"Student", "Staff"}
    query = select(User).order_by(User.id.desc())
    # Admin's list is confined to Student/Staff IDs before search or paging;
    # action checks below repeat the boundary for each account.
    allowed_ids = [user_id for user_id, role in role_by_user.items() if role in allowed_roles]
    query = query.where(User.id.in_(allowed_ids)) if allowed_ids else query.where(User.id == -1)

    search = request.args.get("q", "").strip()[:80]
    status = request.args.get("status", "").strip().upper()
    if status not in VALID_STATUSES:
        status = ""
    if status:
        query = query.where(User.status == status)

    page = request.args.get("page", 1, type=int) or 1
    page = max(page, 1)
    if search:
        # The visible name is the encrypted email's LTU prefix, so search only
        # role-scoped records after decrypting; ciphertext is not searchable.
        matching_accounts = []
        for account in db.session.scalars(query).all():
            email = decrypt_email(
                account.email_ciphertext,
                account.email_nonce,
                account.email_key_version,
            )
            name = get_display_name(account, email)
            if search.casefold() in name.casefold():
                matching_accounts.append((account, email, name))
        total = len(matching_accounts)
        page_accounts = matching_accounts[(page - 1) * PAGE_SIZE:page * PAGE_SIZE]
    else:
        total = db.session.scalar(select(db.func.count()).select_from(query.subquery())) or 0
        page_accounts = [
            (account, decrypt_email(
                account.email_ciphertext,
                account.email_nonce,
                account.email_key_version,
            ), None)
            for account in db.session.scalars(
                query.offset((page - 1) * PAGE_SIZE).limit(PAGE_SIZE)
            ).all()
        ]
    permissions = _permissions()
    # Hide actions that could remove the final repair-capable administrator.
    active_superadmins = db.session.scalar(
        select(db.func.count()).select_from(User)
        .join(UserRole, UserRole.user_id == User.id)
        .join(Role, Role.id == UserRole.role_id)
        .where(Role.name == "Superadmin", User.status == "ACTIVE")
    ) or 0
    rows = []
    for user, email, name in page_accounts:
        user_role = role_by_user.get(user.id)
        if user_role not in allowed_roles or not actor_can_manage_user(current_user, user):
            continue
        rows.append({
            "id": user.id,
            "name": name or get_display_name(user, email),
            "email": email,
            "status": user.status,
            "role": user_role,
            "can_resend": user.status == "INVITED" and "system_users.resend_invitation" in permissions,
            "can_activate": (
                user.status == "DISABLED"
                and user.password_hash is not None
                and user.email_verified_at is not None
                and "system_users.activate" in permissions
            ),
            "can_disable": (
                user.id != current_user.id
                and user.status == "ACTIVE"
                and "system_users.disable" in permissions
                and (user_role != "Superadmin" or active_superadmins > 1)
            ),
            "can_delete": (
                user.id != current_user.id
                and user.status != "DEACTIVATED"
                and "system_users.delete" in permissions
                and (user_role != "Superadmin" or active_superadmins > 1)
            ),
        })
    return render_template(
        "system_users.html", users=rows, q=search,
        status_filter=status, page=page,
        pages=max((total + PAGE_SIZE - 1) // PAGE_SIZE, 1),
    )


def _permissions():
    """Resolve current grants so a disabled group takes effect immediately."""
    from app.services.access_control import get_effective_permissions
    return get_effective_permissions(current_user.id)


def _load_manageable_user(user_id):
    """Return only an account in scope; hide out-of-scope IDs from the caller."""
    user = db.session.get(User, user_id)
    if user is None or not actor_can_manage_user(current_user, user):
        abort(404)
    return user


def _audit(action, user, reason):
    """Keep account changes attributable without copying unnecessary PII."""
    db.session.add(AuditLog(
        actor_user_id=current_user.id,
        actor_role=get_role_name(current_user.id),
        action=action,
        target_type="User",
        target_id=str(user.id),
        result="SUCCESS",
        reason=reason,
        ip_address=request.remote_addr,
    ))


@system_users_bp.route("/<int:user_id>/action", methods=["POST"])
@login_required
def user_action(user_id):
    """Perform only state-valid, permission-checked account actions."""
    user = _load_manageable_user(user_id)
    action = request.form.get("action", "")
    required = {
        "resend": "system_users.resend_invitation",
        "activate": "system_users.activate",
        "disable": "system_users.disable",
        "delete": "system_users.delete",
    }.get(action)
    from app.services.access_control import has_permission
    if required is None or not has_permission(current_user.id, required):
        abort(403)

    if action == "resend":
        if user.status != "INVITED":
            abort(409)
        try:
            resend_invitation(user_id=user.id, actor=current_user, ip_address=request.remote_addr)
        except InvitationError as error:
            flash(str(error), "error")
        else:
            flash("A replacement invitation has been sent.", "success")
        return redirect(url_for("system_users.list_users"))

    if user.id == current_user.id:
        abort(409)
    if action == "activate":
        # A disabled account can return only after its original verification
        # and password setup have completed; activation is not invitation.
        if user.status != "DISABLED" or not user.password_hash or not user.email_verified_at:
            abort(409)
        user.status = "ACTIVE"
        _audit("USER_ACTIVATED", user, "Disabled account activated by an administrator.")
    elif action == "disable":
        if user.status != "ACTIVE":
            abort(409)
        user.status = "DISABLED"
        _audit("USER_DISABLED", user, "Account disabled by an administrator.")
    elif action == "delete":
        if user.status == "DEACTIVATED":
            abort(409)
        if get_role_name(user.id) == "Superadmin":
            # Keep one active Superadmin so the installation retains a recovery path.
            active_superadmins = db.session.scalar(
                select(db.func.count()).select_from(User)
                .join(UserRole, UserRole.user_id == User.id)
                .join(Role, Role.id == UserRole.role_id)
                .where(Role.name == "Superadmin", User.status == "ACTIVE")
            )
            if active_superadmins <= 1:
                abort(409)
        # Retain the row because invitations, cases and audit records may
        # reference it; deactivation revokes access without erasing history.
        user.status = "DEACTIVATED"
        user.locked_until = None
        _audit("USER_SOFT_DEACTIVATED", user, "Account deactivated; records retained for audit and foreign-key integrity.")
    user.updated_at = datetime.now(timezone.utc)
    db.session.commit()
    flash("Account status updated.", "success")
    return redirect(url_for("system_users.list_users"))
