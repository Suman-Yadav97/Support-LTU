
from datetime import datetime, timedelta, timezone

from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import (
    current_user,
    login_required,
    login_user,
    logout_user,
)
from sqlalchemy import select

from app.extensions import db, limiter
from app.models import Role, User, UserRole
from app.services.email_security import generate_email_lookup_hash
from app.services.password_security import verify_password


auth_bp = Blueprint("auth", __name__)

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_DURATION = timedelta(minutes=15)


def _utc_datetime(value):
    """Make SQLite's potentially naive datetime values safe to compare."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _get_user_by_email(email):
    """Find an account using its keyed university-email lookup hash."""
    try:
        lookup_hash = generate_email_lookup_hash(email)
    except ValueError:
        return None

    return db.session.scalar(
        select(User).where(User.email_lookup_hash == lookup_hash)
    )


@auth_bp.route("/")
def index():
    """Redirect authenticated users to their dashboard."""
    if current_user.is_authenticated:
        return redirect(url_for("auth.dashboard"))

    return redirect(url_for("auth.login"))


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def login():
    """Authenticate an active university account."""
    if current_user.is_authenticated:
        return redirect(url_for("auth.dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "")
        password = request.form.get("password", "")

        user = _get_user_by_email(email)

        if user is None:
            flash("Invalid email address or password.", "error")
            return render_template("auth/login.html"), 401

        now = datetime.now(timezone.utc)

        # Release expired temporary lockouts automatically.
        if user.status == "LOCKED":
            if user.locked_until is None:
                flash("Invalid email address or password.", "error")
                return render_template("auth/login.html"), 401

            if _utc_datetime(user.locked_until) > now:
                flash("Invalid email address or password.", "error")
                return render_template("auth/login.html"), 401

            user.status = "ACTIVE"
            user.failed_login_attempts = 0
            user.locked_until = None

        # Invited, disabled and deactivated accounts cannot authenticate.
        if user.status != "ACTIVE":
            flash("Invalid email address or password.", "error")
            return render_template("auth/login.html"), 401

        if not verify_password(password, user.password_hash):
            user.failed_login_attempts += 1

            if user.failed_login_attempts >= MAX_FAILED_ATTEMPTS:
                user.status = "LOCKED"
                user.locked_until = now + LOCKOUT_DURATION

            db.session.commit()

            flash("Invalid email address or password.", "error")
            return render_template("auth/login.html"), 401

        # Clear failed attempts after successful authentication.
        user.failed_login_attempts = 0
        user.locked_until = None
        user.last_login_at = now

        db.session.commit()

        # Clear old session data before establishing a new login session.
        session.clear()
        login_user(user, remember=False, fresh=True)

        # Regenerate the server-side session identifier after login.
        current_app.session_interface.regenerate(session)

        return redirect(url_for("auth.dashboard"))

    return render_template("auth/login.html")


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    """Terminate the authenticated session and clear session data."""
    logout_user()
    session.clear()

    flash("You have been logged out.", "success")
    return redirect(url_for("auth.login"))


@auth_bp.route("/dashboard")
@login_required
def dashboard():
    """Display the authenticated user's assigned roles."""
    role_names = db.session.scalars(
        select(Role.name)
        .join(UserRole, UserRole.role_id == Role.id)
        .where(UserRole.user_id == current_user.id)
    ).all()

    return render_template(
        "dashboard.html",
        role_names=role_names,
    )