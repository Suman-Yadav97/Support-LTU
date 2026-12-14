
"""Invitation management and account activation routes.

The invitation service owns credential generation, verification, expiry,
resend limits, role-based permissions and account activation.

Routes coordinate HTTP requests and keep short-lived activation
authorisation in the server-side session.
"""

from datetime import datetime, timezone

from flask import (
    Blueprint,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import current_user, login_required
from sqlalchemy import select

from app.extensions import db
from app.models import Invitation, Role, User, UserRole
from app.services.invitation_service import (
    InvitationError,
    complete_activation,
    create_invitation,
    get_pending_invitation,
    resend_activation_otp,
    resend_invitation,
    verify_activation_otp,
)
from app.services.email_security import decrypt_email


invitations_bp = Blueprint(
    "invitations",
    __name__,
    url_prefix="/invitations",
)

ACTIVATION_SESSION_ID = "activation_invitation_id"
ACTIVATION_SESSION_AUTH = "activation_authorisation"


def _client_ip():
    """Use the direct client address; do not trust forwarded headers by default."""
    return request.remote_addr


def _is_invitation_manager():
    """Only Admin and Superadmin accounts may manage invitations."""
    if not current_user.is_authenticated:
        return False

    permitted_role = db.session.scalar(
        select(Role.id)
        .join(UserRole, UserRole.role_id == Role.id)
        .where(
            UserRole.user_id == current_user.id,
            Role.name.in_(("Admin", "Superadmin")),
        )
        .limit(1)
    )

    return permitted_role is not None


def _require_invitation_manager():
    """Reject users without invitation-management access."""
    if not _is_invitation_manager():
        abort(403)


def _clear_activation_session():
    """Remove only this workflow's credentials from the session."""
    session.pop(ACTIVATION_SESSION_ID, None)
    session.pop(ACTIVATION_SESSION_AUTH, None)


@invitations_bp.route("/<token>", methods=["GET", "POST"])
def accept_invitation(token):
    """Display the OTP form and verify the code supplied by the invitee."""
    invitation = get_pending_invitation(token)

    if invitation is None:
        _clear_activation_session()
        return render_template(
            "invitations/accept.html",
            invalid=True,
        ), 400

    if request.method == "POST":
        submitted_otp = request.form.get("otp", "").strip()

        try:
            raw_authorisation = verify_activation_otp(
                invitation,
                submitted_otp,
                ip_address=_client_ip(),
            )
        except InvitationError as error:
            flash(str(error), "error")
            return render_template(
                "invitations/accept.html",
                invalid=False,
            ), 400

        # Flask-Session stores this server-side. The browser receives
        # only the session identifier, not the authorisation itself.
        session[ACTIVATION_SESSION_ID] = invitation.id
        session[ACTIVATION_SESSION_AUTH] = raw_authorisation

        flash(
            "Email verification successful. Set your password "
            "to activate your account.",
            "success",
        )

        return redirect(
            url_for(
                "invitations.activate_invitation",
                token=token,
            )
        )

    return render_template(
        "invitations/accept.html",
        invalid=False,
    )


@invitations_bp.route("/<token>/resend-otp", methods=["POST"])
def resend_otp(token):
    """Send a replacement OTP while retaining the existing invitation link."""
    invitation = get_pending_invitation(token)

    if invitation is None:
        _clear_activation_session()
        flash("This invitation is no longer valid.", "error")
        return redirect(url_for("auth.login"))

    try:
        resend_activation_otp(
            invitation,
            ip_address=_client_ip(),
        )
    except InvitationError as error:
        flash(str(error), "error")
    else:
        flash(
            "A replacement verification code has been sent.",
            "success",
        )

    return redirect(
        url_for(
            "invitations.accept_invitation",
            token=token,
        )
    )


@invitations_bp.route("/<token>/activate", methods=["GET", "POST"])
def activate_invitation(token):
    """Set the password after successful OTP verification."""
    invitation = get_pending_invitation(token)

    if invitation is None:
        _clear_activation_session()
        flash("This invitation is no longer valid.", "error")
        return redirect(url_for("auth.login"))

    authorised_invitation_id = session.get(ACTIVATION_SESSION_ID)
    raw_authorisation = session.get(ACTIVATION_SESSION_AUTH)

    if (
        authorised_invitation_id != invitation.id
        or not isinstance(raw_authorisation, str)
        or not raw_authorisation
    ):
        flash(
            "Verify your email address before setting your password.",
            "error",
        )
        return redirect(
            url_for(
                "invitations.accept_invitation",
                token=token,
            )
        )

    if request.method == "POST":
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        privacy_acknowledged = (
            request.form.get("privacy_acknowledged") == "yes"
        )

        if password != confirm_password:
            flash("The passwords do not match.", "error")
            return render_template(
                "invitations/activate.html"
            ), 400

        try:
            complete_activation(
                invitation_id=invitation.id,
                raw_authorisation=raw_authorisation,
                password=password,
                privacy_acknowledged=privacy_acknowledged,
                ip_address=_client_ip(),
            )
        except InvitationError as error:
            flash(str(error), "error")
            return render_template(
                "invitations/activate.html"
            ), 400

        _clear_activation_session()

        flash(
            "Your account is active. You can now sign in.",
            "success",
        )

        return redirect(url_for("auth.login"))

    return render_template("invitations/activate.html")


@invitations_bp.route("/manage", methods=["GET", "POST"])
@login_required
def manage_invitations():
    """Allow authorised administrators to create invited accounts."""
    _require_invitation_manager()

    actor_roles = set(
        db.session.scalars(
            select(Role.name)
            .join(UserRole, UserRole.role_id == Role.id)
            .where(UserRole.user_id == current_user.id)
        ).all()
    )
    # Keep the form and account list within the same role scope as the service.
    # These display choices are not the authorization boundary: create/resend
    # still re-check permissions inside invitation_service.
    manageable_roles = (
        {"Student", "Staff", "Admin"}
        if "Superadmin" in actor_roles
        else {"Student", "Staff"}
    )
    allowed_roles = [
        role for role in ("Student", "Staff", "Admin")
        if role in manageable_roles
    ]

    role_rows = db.session.execute(
        select(UserRole.user_id, Role.name)
        .join(Role, Role.id == UserRole.role_id)
    ).all()
    roles_by_user = {}
    for user_id, role_name in role_rows:
        roles_by_user.setdefault(user_id, set()).add(role_name)

    invitations = db.session.scalars(
        select(Invitation).order_by(
            Invitation.created_at.desc(),
            Invitation.id.desc(),
        )
    ).all()
    latest_invitation_by_user = {}
    for invitation in invitations:
        latest_invitation_by_user.setdefault(invitation.user_id, invitation)

    now = datetime.now(timezone.utc)
    accounts = []
    for account in db.session.scalars(select(User).order_by(User.id)).all():
        account_roles = roles_by_user.get(account.id, set())
        if not account_roles or not account_roles.issubset(manageable_roles):
            continue

        invitation = latest_invitation_by_user.get(account.id)
        invitation_status = invitation.status if invitation is not None else None
        if invitation is not None and invitation_status == "PENDING":
            expires_at = invitation.expires_at
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if expires_at <= now:
                invitation_status = "EXPIRED"

        accounts.append(
            {
                "id": account.id,
                "email": decrypt_email(
                    account.email_ciphertext,
                    account.email_nonce,
                    account.email_key_version,
                ),
                "roles": ", ".join(sorted(account_roles)),
                "status": account.status,
                "invitation_status": invitation_status,
                "invitation_expires": (
                    invitation.expires_at if invitation is not None else None
                ),
                "can_resend": account.status == "INVITED",
            }
        )

    if request.method == "POST":
        email = request.form.get("email", "").strip()
        role_name = request.form.get("role_name", "").strip()

        try:
            user_id = create_invitation(
                email=email,
                role_name=role_name,
                actor=current_user,
                ip_address=_client_ip(),
            )
        except InvitationError as error:
            flash(str(error), "error")
        else:
            flash(
                f"Invitation created for account ID {user_id}. "
                "The invitation email has been sent.",
                "success",
            )
            return redirect(
                url_for("invitations.manage_invitations")
            )

    return render_template(
        "invitations/manage.html",
        allowed_roles=allowed_roles,
        accounts=accounts,
    )


@invitations_bp.route("/manage/resend", methods=["POST"])
@login_required
def resend_user_invitation():
    """Resend an invitation using the account ID submitted in the form."""
    _require_invitation_manager()

    raw_user_id = request.form.get("user_id", "").strip()

    # Validate the submitted ID before calling the service.
    # Invalid input returns the administrator to the management page.
    try:
        user_id = int(raw_user_id)
        if user_id <= 0:
            raise ValueError
    except (TypeError, ValueError):
        flash("Please provide a valid account ID.", "error")
        return redirect(
            url_for("invitations.manage_invitations")
        )

    try:
        resend_invitation(
            user_id=user_id,
            actor=current_user,
            ip_address=_client_ip(),
        )
    except InvitationError as error:
        flash(str(error), "error")
    else:
        flash(
            "A replacement invitation email has been sent.",
            "success",
        )

    return redirect(
        url_for("invitations.manage_invitations")
    )
