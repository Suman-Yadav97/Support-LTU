from datetime import datetime, timedelta, timezone
import time

from flask import (
    Blueprint,
    current_app,
    flash,
    make_response,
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
from app.models import AuditLog, Role, User, UserRole, UserMFA, SupportRequest
from app.models.support_request import REQUEST_STATUSES, SUPPORT_TYPES
from app.services.email_security import generate_email_lookup_hash
from app.services.password_security import verify_password
from app.services.mfa_security import (
    create_totp_uri,
    create_totp_qr_data_uri,
    consume_totp_step,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_totp_secret,
    mfa_retry_after,
    register_mfa_failure,
    verify_totp_code,
)
from app.services.support_request_access import visible_support_request_query
from app.services.access_control import get_effective_permissions


auth_bp = Blueprint("auth", __name__)

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_DURATION = timedelta(minutes=15)
MFA_PENDING_SECONDS = 300

PRIVILEGED_ROLES = {"Staff", "Admin", "Superadmin"}


@auth_bp.after_request
def prevent_mfa_response_caching(response):
    """Keep setup credentials and verification responses out of caches."""
    if request.endpoint in {"auth.mfa_setup", "auth.mfa_verify"}:
        response.headers["Cache-Control"] = "no-store, no-cache, private"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"

    return response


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


def _get_role_names(user_id):
    """Return the names of roles assigned to an account."""
    return set(
        db.session.scalars(
            select(Role.name)
            .join(UserRole, UserRole.role_id == Role.id)
            .where(UserRole.user_id == user_id)
        ).all()
    )


def _is_privileged_user(user_id):
    """Determine whether an account is required to use MFA."""
    return bool(_get_role_names(user_id) & PRIVILEGED_ROLES)


def _record_mfa_event(user_id, action, result, reason=None):
    """Record an MFA event without storing secrets or submitted codes."""
    db.session.add(
        AuditLog(
            actor_user_id=user_id,
            actor_role=", ".join(sorted(_get_role_names(user_id))),
            action=action,
            target_type="UserMFA",
            target_id=str(user_id),
            ip_address=request.remote_addr,
            result=result,
            reason=reason,
        )
    )


def _clear_pending_mfa():
    """Remove temporary MFA authentication state from the session."""
    session.pop("pending_mfa_user_id", None)
    session.pop("pending_mfa_mode", None)
    session.pop("pending_mfa_expires_at", None)


def _regenerate_session_id():
    """Rotate even an otherwise-empty pre-authentication session."""
    # Flask-Session skips regeneration when the session is empty. The marker
    # ensures the old server-side session is deleted in that case too.
    session["_session_rotation_marker"] = True
    current_app.session_interface.regenerate(session)
    session.pop("_session_rotation_marker", None)


def _set_pending_mfa(user, mode):
    """Start a short-lived, unauthenticated MFA challenge."""
    session.clear()
    session["pending_mfa_user_id"] = user.id
    session["pending_mfa_mode"] = mode
    session["pending_mfa_expires_at"] = int(time.time()) + MFA_PENDING_SECONDS


def _get_pending_mfa_user():
    """Return the pending account only while its MFA challenge is valid."""
    user_id = session.get("pending_mfa_user_id")
    expires_at = session.get("pending_mfa_expires_at")

    if not user_id or not expires_at:
        return None

    if int(time.time()) >= int(expires_at):
        # An incomplete enrollment is only useful during the five-minute
        # challenge; remove its encrypted secret so an expired QR cannot be
        # enrolled later by anyone who retained it.
        if session.get("pending_mfa_mode") == "setup":
            _discard_pending_enrollment(user_id)
        _clear_pending_mfa()
        return None

    user = db.session.get(User, user_id)

    if user is None or user.status != "ACTIVE":
        _clear_pending_mfa()
        return None

    return user


def _discard_pending_enrollment(user_id):
    """Delete only disabled setup credentials; active MFA is never affected."""
    record = db.session.scalar(
        select(UserMFA).where(UserMFA.user_id == user_id)
    )
    if record is not None and not record.enabled:
        db.session.delete(record)
        db.session.commit()


def _complete_login(user, regenerate=True):
    """Establish the authenticated session only after required checks."""
    _clear_pending_mfa()
    session.clear()

    login_user(user, remember=False, fresh=True)

    # Regenerate the server-side session identifier after authentication.
    if regenerate:
        current_app.session_interface.regenerate(session)


@auth_bp.route("/")
def index():
    """Redirect authenticated users to their dashboard."""
    if current_user.is_authenticated:
        return redirect(url_for("auth.dashboard"))

    return redirect(url_for("auth.login"))


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def login():
    """Authenticate an active university account using its password."""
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

        # Rotate the pre-authentication ID as soon as the password succeeds.
        # This prevents a known old ID from inheriting a pending MFA challenge.
        _regenerate_session_id()

        user.failed_login_attempts = 0
        user.locked_until = None
        if _is_privileged_user(user.id):
            mfa_record = db.session.scalar(
                select(UserMFA).where(UserMFA.user_id == user.id)
            )

            db.session.commit()

            # Password success alone is not a login for privileged roles;
            # keep Flask-Login unauthenticated until a fresh TOTP is consumed.
            # A privileged account must enrol before it can sign in.
            if mfa_record is None or not mfa_record.enabled:
                _set_pending_mfa(user, "setup")
                return redirect(url_for("auth.mfa_setup"))

            _set_pending_mfa(user, "login")
            return redirect(url_for("auth.mfa_verify"))

        user.last_login_at = now
        db.session.commit()
        _complete_login(user, regenerate=False)

        flash("You are successfully signed in.", "login_success")
        return redirect(url_for("auth.dashboard"))

    return render_template("auth/login.html")


@auth_bp.route("/mfa/setup", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def mfa_setup():
    """Enrol a privileged account in TOTP before allowing sign-in."""
    user = _get_pending_mfa_user()

    if user is None or session.get("pending_mfa_mode") != "setup":
        _clear_pending_mfa()
        flash("Please sign in again to continue.", "error")
        return redirect(url_for("auth.login"))

    if not _is_privileged_user(user.id):
        _clear_pending_mfa()
        flash("MFA enrolment is not required for this account.", "info")
        return redirect(url_for("auth.login"))

    mfa_record = db.session.scalar(
        select(UserMFA).where(UserMFA.user_id == user.id)
    )

    if mfa_record is not None and mfa_record.enabled:
        _set_pending_mfa(user, "login")
        return redirect(url_for("auth.mfa_verify"))

    # Create the encrypted secret once. Refreshing the page must not
    # silently replace an existing enrolment secret.
    if mfa_record is None:
        secret = generate_totp_secret()
        ciphertext, nonce, key_version = encrypt_totp_secret(secret)

        mfa_record = UserMFA(
            user_id=user.id,
            secret_ciphertext=ciphertext,
            secret_nonce=nonce,
            key_version=key_version,
            enabled=False,
        )

        db.session.add(mfa_record)
        db.session.commit()
    else:
        try:
            secret = decrypt_totp_secret(
                mfa_record.secret_ciphertext,
                mfa_record.secret_nonce,
                mfa_record.key_version,
            )
        except (RuntimeError, ValueError):
            _record_mfa_event(
                user.id,
                "MFA_SECRET_DECRYPTION_FAILED",
                "FAILURE",
                "Stored authenticator secret is unavailable.",
            )
            db.session.commit()
            flash(
                "Authenticator setup is temporarily unavailable. "
                "Please contact an administrator.",
                "error",
            )
            return render_template("auth/mfa_setup.html"), 503

    provisioning_uri = create_totp_uri(
        secret,
        f"Support LTU account {user.id}",
    )

    try:
        qr_code_data_uri = create_totp_qr_data_uri(provisioning_uri)
    except (ImportError, OSError, ValueError):
        # Keep enrollment available when the optional QR renderer fails.
        qr_code_data_uri = None

    return render_template(
        "auth/mfa_setup.html",
        secret=secret,
        qr_code_data_uri=qr_code_data_uri,
    )


@auth_bp.route("/mfa/verify", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def mfa_verify():
    """Verify the authenticator code before completing authentication."""
    user = _get_pending_mfa_user()

    if user is None:
        _clear_pending_mfa()
        flash("Your verification session expired. Please sign in again.", "error")
        return redirect(url_for("auth.login"))

    mode = session.get("pending_mfa_mode")

    if mode not in {"setup", "login"} or not _is_privileged_user(user.id):
        _clear_pending_mfa()
        flash("Please sign in again to continue.", "error")
        return redirect(url_for("auth.login"))

    mfa_record = db.session.scalar(
        select(UserMFA).where(UserMFA.user_id == user.id)
    )

    if mfa_record is None:
        _clear_pending_mfa()
        flash("MFA setup is required. Please sign in again.", "error")
        return redirect(url_for("auth.login"))

    if mode == "login" and not mfa_record.enabled:
        _clear_pending_mfa()
        flash("MFA setup is required. Please sign in again.", "error")
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        code = request.form.get("code", "").strip()

        try:
            secret = decrypt_totp_secret(
                mfa_record.secret_ciphertext,
                mfa_record.secret_nonce,
                mfa_record.key_version,
            )
        except (RuntimeError, ValueError):
            _record_mfa_event(
                user.id,
                "MFA_SECRET_DECRYPTION_FAILED",
                "FAILURE",
                "Stored authenticator secret is unavailable.",
            )
            db.session.commit()
            flash(
                "Authenticator verification is temporarily unavailable. "
                "Please contact an administrator.",
                "error",
            )
            return render_template("auth/mfa_verify.html"), 503

        matched_step = verify_totp_code(
            secret,
            code,
            mfa_record.last_verified_step,
        )

        consumed = (
            matched_step is not None
            and consume_totp_step(user.id, matched_step, mode)
        )

        if not consumed:
            retry_after = mfa_retry_after(mfa_record)
            if retry_after:
                _record_mfa_event(
                    user.id,
                    "MFA_VERIFICATION_THROTTLED",
                    "DENIED",
                    "The account verification failure window is active.",
                )
                db.session.commit()
                flash(
                    f"Too many incorrect codes. Please wait {retry_after} "
                    "seconds before trying again.",
                    "error",
                )
                response = make_response(
                    render_template("auth/mfa_verify.html"),
                    429,
                )
                response.headers["Retry-After"] = str(retry_after)
                return response

            attempt_recorded = register_mfa_failure(user.id)
            _record_mfa_event(
                user.id,
                "MFA_VERIFICATION_FAILED",
                "FAILURE",
                "Invalid, expired, replayed or concurrently used TOTP code.",
            )
            db.session.commit()

            db.session.refresh(mfa_record)
            retry_after = mfa_retry_after(mfa_record)
            if not attempt_recorded or retry_after:
                flash(
                    f"Too many incorrect codes. Please wait {max(retry_after, 1)} "
                    "seconds before trying again.",
                    "error",
                )
                response = make_response(
                    render_template("auth/mfa_verify.html"),
                    429,
                )
                response.headers["Retry-After"] = str(max(retry_after, 1))
                return response

            flash("The verification code is invalid or has expired.", "error")
            return render_template("auth/mfa_verify.html"), 401

        user.last_login_at = datetime.now(timezone.utc)
        if mode == "setup":
            _record_mfa_event(
                user.id,
                "MFA_ENROLMENT_COMPLETED",
                "SUCCESS",
            )
        else:
            _record_mfa_event(
                user.id,
                "MFA_LOGIN_VERIFIED",
                "SUCCESS",
            )

        db.session.commit()
        _complete_login(user)

        flash("You are successfully signed in.", "login_success")
        return redirect(url_for("auth.dashboard"))

    return render_template("auth/mfa_verify.html")


@auth_bp.route("/mfa/cancel", methods=["POST"])
def mfa_cancel():
    """Cancel an incomplete MFA challenge without authenticating."""
    user_id = session.get("pending_mfa_user_id")
    if user_id and session.get("pending_mfa_mode") == "setup":
        _discard_pending_enrollment(user_id)
    _clear_pending_mfa()
    flash("MFA verification was cancelled. Please sign in again.", "info")
    return redirect(url_for("auth.login"))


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
    """Show the account's roles and only support requests within its scope."""
    role_names = db.session.scalars(
        select(Role.name)
        .join(UserRole, UserRole.role_id == Role.id)
        .where(UserRole.user_id == current_user.id)
    ).all()

    # These controls only change the read query. The shared scope helper keeps
    # counts and rows aligned with the authorization used by case endpoints.
    status_filter = request.args.get("support_status", "").strip()
    if status_filter not in REQUEST_STATUSES:
        status_filter = ""
    requested_size = request.args.get("total_support", "all").strip().lower()
    page_size = requested_size if requested_size in {"10", "25", "50", "all"} else "all"
    current_permissions = get_effective_permissions(current_user.id)
    can_view_support = bool(current_permissions & {
        "support_requests.view_all", "support_requests.view_assigned",
        "support_requests.view_own",
    })
    total = 0
    requests = []
    if can_view_support:
        query = visible_support_request_query(current_user.id)
        if status_filter:
            query = query.where(SupportRequest.status == status_filter)
        total = db.session.scalar(
            select(db.func.count()).select_from(query.subquery())
        ) or 0
        records_query = query.order_by(SupportRequest.created_at.desc(), SupportRequest.id.desc())
        if page_size != "all":
            records_query = records_query.limit(int(page_size))
        requests = [
            {
                "id": record.id,
                "type": SUPPORT_TYPES[record.support_type],
                "status": record.status,
            }
            for record in db.session.scalars(records_query).all()
        ]

    return render_template(
        "dashboard.html",
        role_names=role_names,
        is_superadmin="Superadmin" in role_names,
        support_requests=requests,
        support_request_total=total,
        support_statuses=REQUEST_STATUSES,
        support_status_filter=status_filter,
        total_support_filter=page_size,
        can_view_support=can_view_support,
    )
