from flask import Blueprint, render_template
from flask_login import current_user, login_required
from sqlalchemy import select

from app.extensions import db
from app.models import Role, UserRole
from app.services.access_control import require_permission
from app.services.email_security import decrypt_email
from app.services.user_display import get_display_name


profile_bp = Blueprint("profile", __name__)


@profile_bp.after_request
def prevent_profile_data_caching(response):
    """Keep identity data out of shared browser and proxy caches."""
    response.headers["Cache-Control"] = "no-store, no-cache, private"
    response.headers["Pragma"] = "no-cache"
    return response


@profile_bp.route("/profile")
@login_required
@require_permission("profile.view")
def view_profile():
    """Show only identity data belonging to the signed-in account."""
    roles = db.session.scalars(
        select(Role.name)
        .join(UserRole, UserRole.role_id == Role.id)
        .where(UserRole.user_id == current_user.id)
    ).all()
    email = decrypt_email(
        current_user.email_ciphertext,
        current_user.email_nonce,
        current_user.email_key_version,
    )
    return render_template(
        "profile.html",
        name=get_display_name(current_user, email),
        email=email,
        roles=roles,
    )
