
"""Secure invitation and account-activation workflows.

Invitation links and activation OTPs are separate credentials. Only
cryptographic hashes are stored for these credentials. Passwords are
stored using the shared Argon2id password service.

Email delivery for resend operations happens before the database
transaction is committed. This preserves the previous usable credential
if SMTP delivery fails. A database commit failure after successful email
delivery remains a possible delivery/transaction edge case.

Invitation permissions:
- Admin can invite and manage Student and Staff accounts.
- Superadmin can invite and manage Student, Staff and Admin accounts.
- Superadmin accounts can only be provisioned through the restricted CLI.
"""

import hashlib
import re
import hmac
import secrets

from datetime import datetime, timedelta, timezone

from flask import current_app, url_for
from sqlalchemy import func, select, update

from app.extensions import db
from app.models import (
    ActivationAuthorisation,
    AuditLog,
    EmailVerificationOTP,
    Invitation,
    Role,
    User,
    UserRole,
)
from app.services.email_delivery import (
    EmailDeliveryError,
    send_activation_email,
    send_activation_otp,
)
from app.services.email_security import (
    decrypt_email,
    encrypt_email,
    generate_email_lookup_hash,
    normalise_email,
)
from app.services.access_control import has_permission
from app.services.password_security import (
    hash_password,
    validate_password,
)


INVITATION_LIFETIME = timedelta(hours=24)
OTP_LIFETIME = timedelta(minutes=5)
OTP_RESEND_COOLDOWN = timedelta(seconds=30)
ACTIVATION_AUTH_LIFETIME = timedelta(minutes=10)

MAX_OTP_ATTEMPTS = 5
MAX_OTP_RESENDS = 3
MAX_INVITATION_RESENDS = 3
INVITATION_RESEND_WINDOW = timedelta(hours=24)


class InvitationError(Exception):
    """Expected invitation workflow failure."""


def utc_now():
    """Return the current timezone-aware UTC time."""
    return datetime.now(timezone.utc)


def as_utc(value):
    """Normalise SQLite's potentially naive datetime values."""
    if value is None:
        return None

    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def _hash_token(value):
    """Hash a high-entropy random token before database storage."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _otp_digest(otp):
    """HMAC a low-entropy OTP using a separate application secret."""
    pepper = current_app.config.get("OTP_PEPPER")

    if not pepper:
        raise RuntimeError("OTP_PEPPER is not configured.")

    return hmac.new(
        pepper.encode("utf-8"),
        otp.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _new_otp():
    """Generate a cryptographically secure six-digit OTP."""
    return f"{secrets.randbelow(1_000_000):06d}"


def _valid_otp_format(otp):
    """Accept only six ASCII digits."""
    return (
        isinstance(otp, str)
        and len(otp) == 6
        and all("0" <= character <= "9" for character in otp)
    )


def _actor_role_names(actor):
    """Return all roles assigned to the requesting user."""
    if actor is None:
        return set()

    return set(
        db.session.scalars(
            select(Role.name)
            .join(UserRole, UserRole.role_id == Role.id)
            .where(UserRole.user_id == actor.id)
        ).all()
    )


def _assert_can_assign_role(actor, target_role_name):
    """Enforce which account roles an administrator may invite.

    Admins may invite Students and Staff.
    Superadmins may additionally invite Admins.
    Neither role may create Superadmin accounts.
    """
    actor_roles = _actor_role_names(actor)
    if not has_permission(actor.id, "system_users.invite"):
        raise InvitationError(
            "You do not have permission to invite accounts."
        )

    if target_role_name in {"Student", "Staff"}:
        if actor_roles.intersection({"Admin", "Superadmin"}):
            return

    elif target_role_name == "Admin":
        if "Superadmin" in actor_roles:
            return

    raise InvitationError(
        "You do not have permission to invite an account with that role."
    )


def _assert_can_manage_user(actor, target_user):
    """Enforce role-based access when resending an invitation.

    An Admin can manage only Student and Staff accounts.
    A Superadmin can manage Student, Staff and Admin accounts.
    Superadmin accounts are never manageable through invitations.
    """
    actor_roles = _actor_role_names(actor)

    if not has_permission(actor.id, "system_users.resend_invitation"):
        raise InvitationError(
            "You do not have permission to manage invitations."
        )

    if not actor_roles.intersection({"Admin", "Superadmin"}):
        raise InvitationError(
            "You do not have permission to manage invitations."
        )

    target_roles = set(
        db.session.scalars(
            select(Role.name)
            .join(UserRole, UserRole.role_id == Role.id)
            .where(UserRole.user_id == target_user.id)
        ).all()
    )

    # Reject accounts without a recognised role and accounts with
    # Superadmin or any other role outside the permitted scope.
    if not target_roles:
        raise InvitationError(
            "You do not have permission to manage this account."
        )

    if "Superadmin" in target_roles:
        raise InvitationError(
            "Superadmin accounts cannot be managed through invitations."
        )

    if "Superadmin" in actor_roles:
        permitted_roles = {"Student", "Staff", "Admin"}
    else:
        permitted_roles = {"Student", "Staff"}

    if not target_roles.issubset(permitted_roles):
        raise InvitationError(
            "You do not have permission to manage this account."
        )


def _record_audit(
    actor,
    action,
    target_type,
    target_id,
    result,
    reason=None,
    ip_address=None,
    actor_role=None,
):
    """Record an event without storing authentication secrets.

    If an actor has multiple roles and the caller does not identify the
    role used for the action, actor_role is left unset rather than
    recording an arbitrary role.
    """
    if actor is not None and actor_role is None:
        actor_roles = db.session.scalars(
            select(Role.name)
            .join(UserRole, UserRole.role_id == Role.id)
            .where(UserRole.user_id == actor.id)
        ).all()

        if len(actor_roles) == 1:
            actor_role = actor_roles[0]

    db.session.add(
        AuditLog(
            actor_user_id=actor.id if actor is not None else None,
            actor_role=actor_role,
            action=action,
            target_type=target_type,
            target_id=(
                str(target_id) if target_id is not None else None
            ),
            ip_address=ip_address,
            result=result,
            reason=reason,
        )
    )


def _invalidate_invitation_credentials(invitation, now):
    """Invalidate outstanding OTPs and authorisations for an invitation."""
    otp_records = db.session.scalars(
        select(EmailVerificationOTP).where(
            EmailVerificationOTP.invitation_id == invitation.id,
            EmailVerificationOTP.consumed_at.is_(None),
            EmailVerificationOTP.invalidated_at.is_(None),
        )
    ).all()

    for record in otp_records:
        record.invalidated_at = now

    authorisations = db.session.scalars(
        select(ActivationAuthorisation).where(
            ActivationAuthorisation.invitation_id == invitation.id,
            ActivationAuthorisation.consumed_at.is_(None),
            ActivationAuthorisation.invalidated_at.is_(None),
        )
    ).all()

    for authorisation in authorisations:
        authorisation.invalidated_at = now


def _invalidate_pending_invitations(user_id, now):
    """Ensure only one pending invitation can be used for an account."""
    invitations = db.session.scalars(
        select(Invitation).where(
            Invitation.user_id == user_id,
            Invitation.status == "PENDING",
        )
    ).all()

    for invitation in invitations:
        invitation.status = "INVALIDATED"
        invitation.invalidated_at = now
        _invalidate_invitation_credentials(invitation, now)


def _create_otp(user_id, invitation_id, now, resend_count=0):
    """Create a replacement OTP and invalidate the previous usable OTP."""
    existing = db.session.scalars(
        select(EmailVerificationOTP).where(
            EmailVerificationOTP.invitation_id == invitation_id,
            EmailVerificationOTP.consumed_at.is_(None),
            EmailVerificationOTP.invalidated_at.is_(None),
        )
    ).all()

    for record in existing:
        record.invalidated_at = now

    otp = _new_otp()

    record = EmailVerificationOTP(
        user_id=user_id,
        invitation_id=invitation_id,
        otp_hash=_otp_digest(otp),
        purpose="ACTIVATION",
        attempts=0,
        resend_count=resend_count,
        created_at=now,
        last_sent_at=now,
        expires_at=now + OTP_LIFETIME,
    )

    db.session.add(record)

    return otp


def _ensure_invitation_usable(invitation, now=None):
    """Reject invitations that are expired, invalid or no longer pending."""
    now = now or utc_now()

    if invitation is None or invitation.status != "PENDING":
        raise InvitationError("This invitation is no longer valid.")

    if as_utc(invitation.expires_at) <= now:
        # Retire the invitation and its outstanding credentials together so
        # an expired link cannot later be revived through an OTP or resend path.
        invitation.status = "EXPIRED"
        _invalidate_invitation_credentials(invitation, now)
        db.session.commit()
        raise InvitationError("This invitation has expired.")

    user = invitation.user

    if user is None or user.status != "INVITED":
        raise InvitationError("This invitation is no longer valid.")

    return user


def _deliver_invitation(user, raw_token, otp):
    """Send the invitation link and separate OTP to the user's email."""
    recipient = decrypt_email(
        user.email_ciphertext,
        user.email_nonce,
        user.email_key_version,
    )

    invitation_url = url_for(
        "invitations.accept_invitation",
        token=raw_token,
        _external=True,
    )

    send_activation_email(
        recipient,
        invitation_url,
        otp,
    )


def _record_delivery_failure(
    actor,
    action,
    target_id,
    ip_address=None,
):
    """Record a delivery failure without recording the email contents."""
    _record_audit(
        actor,
        action,
        "User",
        target_id,
        "FAILURE",
        reason="SMTP delivery failed.",
        ip_address=ip_address,
    )
    db.session.commit()


def create_invitation(
    email, role_name, actor, ip_address=None, first_name=None,
    last_name=None, contact_number=None,
):
    """Create an invited account and send its invitation.

    The requesting user's permissions are checked before creating
    any account records.
    """
    # Enforce role permissions inside the service. This prevents an
    # unauthorised caller from bypassing the route-level restrictions.
    _assert_can_assign_role(actor, role_name)

    if role_name not in {"Student", "Staff", "Admin"}:
        raise InvitationError(
            "This account role cannot be created through invitations."
        )

    try:
        email = normalise_email(email)
        lookup_hash = generate_email_lookup_hash(email)
    except ValueError as error:
        raise InvitationError(str(error)) from None

    names = []
    for label, value in (("First name", first_name), ("Last name", last_name)):
        value = value.strip() if isinstance(value, str) else ""
        allowed_name_characters = all(
            char.isalnum() or char in " '-’." for char in value
        )
        if value and (
            len(value) > 80
            or not allowed_name_characters
            or not any(char.isalnum() for char in value)
        ):
            raise InvitationError(
                f"{label} must be at most 80 characters and contain only letters, numbers, spaces, apostrophes, hyphens or periods."
            )
        names.append(value or None)
    first_name, last_name = names
    contact_number = contact_number.strip() if isinstance(contact_number, str) else ""
    if contact_number and (
        len(contact_number) > 30
        or re.fullmatch(r"\+?[0-9 ()-]{7,30}", contact_number) is None
    ):
        raise InvitationError("Enter a valid contact number or leave it blank.")

    existing_user = db.session.scalar(
        select(User).where(User.email_lookup_hash == lookup_hash)
    )

    if existing_user is not None:
        raise InvitationError(
            "An account already exists for that university email."
        )

    role = db.session.scalar(
        select(Role).where(Role.name == role_name)
    )

    if role is None:
        raise InvitationError("The requested role is not configured.")

    now = utc_now()
    raw_token = secrets.token_urlsafe(32)
    otp = _new_otp()

    try:
        ciphertext, nonce, key_version = encrypt_email(email)

        user = User(
            email_ciphertext=ciphertext,
            email_nonce=nonce,
            email_key_version=key_version,
            email_lookup_hash=lookup_hash,
            password_hash=None,
            status="INVITED",
            first_name=first_name,
            last_name=last_name,
            contact_number=contact_number or None,
        )

        db.session.add(user)
        db.session.flush()

        db.session.add(
            UserRole(
                user_id=user.id,
                role_id=role.id,
                assigned_by=actor.id,
            )
        )

        invitation = Invitation(
            user_id=user.id,
            token_hash=_hash_token(raw_token),
            status="PENDING",
            created_by=actor.id,
            created_at=now,
            expires_at=now + INVITATION_LIFETIME,
        )

        db.session.add(invitation)
        db.session.flush()

        db.session.add(
            EmailVerificationOTP(
                user_id=user.id,
                invitation_id=invitation.id,
                otp_hash=_otp_digest(otp),
                purpose="ACTIVATION",
                attempts=0,
                resend_count=0,
                created_at=now,
                last_sent_at=now,
                expires_at=now + OTP_LIFETIME,
            )
        )

        _record_audit(
            actor,
            "INVITATION_CREATED",
            "User",
            user.id,
            "SUCCESS",
            reason=f"Role assigned: {role_name}",
            ip_address=ip_address,
        )

        db.session.commit()

    except Exception:
        db.session.rollback()
        raise

    # The account and invitation are already committed. Only a genuine
    # SMTP failure is recorded as a delivery failure; application errors
    # such as email decryption or URL construction errors are not mislabelled.
    try:
        _deliver_invitation(user, raw_token, otp)
    except EmailDeliveryError:
        _record_delivery_failure(
            actor,
            "INVITATION_EMAIL_FAILED",
            user.id,
            ip_address,
        )
        raise InvitationError(
            "The account was created, but the invitation email could not "
            "be delivered. Use the resend invitation action."
        ) from None

    return user.id


def resend_invitation(user_id, actor, ip_address=None):
    """Issue a replacement invitation after checking account permissions."""
    now = utc_now()
    user = db.session.get(User, user_id)

    if user is None or user.status != "INVITED":
        raise InvitationError(
            "This account cannot receive an invitation."
        )

    # Check the requesting user's authority over this specific account.
    # Admins cannot resend invitations for Admin or Superadmin accounts.
    _assert_can_manage_user(actor, user)

    recent_count = db.session.scalar(
        select(func.count(Invitation.id)).where(
            Invitation.user_id == user_id,
            Invitation.created_at >= now - INVITATION_RESEND_WINDOW,
        )
    ) or 0

    # The initial invitation counts as one; three further resends are allowed.
    if recent_count >= MAX_INVITATION_RESENDS + 1:
        raise InvitationError(
            "The invitation resend limit has been reached for this account."
        )

    raw_token = secrets.token_urlsafe(32)
    otp = _new_otp()

    try:
        _invalidate_pending_invitations(user_id, now)

        invitation = Invitation(
            user_id=user.id,
            token_hash=_hash_token(raw_token),
            status="PENDING",
            created_by=actor.id,
            created_at=now,
            expires_at=now + INVITATION_LIFETIME,
        )

        db.session.add(invitation)
        db.session.flush()

        db.session.add(
            EmailVerificationOTP(
                user_id=user.id,
                invitation_id=invitation.id,
                otp_hash=_otp_digest(otp),
                purpose="ACTIVATION",
                attempts=0,
                resend_count=0,
                created_at=now,
                last_sent_at=now,
                expires_at=now + OTP_LIFETIME,
            )
        )

        _record_audit(
            actor,
            "INVITATION_RESENT",
            "User",
            user.id,
            "SUCCESS",
            ip_address=ip_address,
        )

        # Send before commit so a failed SMTP delivery does not invalidate
        # the previously committed invitation.
        try:
            _deliver_invitation(user, raw_token, otp)
        except EmailDeliveryError:
            db.session.rollback()

            _record_delivery_failure(
                actor,
                "INVITATION_EMAIL_FAILED",
                user.id,
                ip_address,
            )

            raise InvitationError(
                "The new invitation could not be delivered. Any previously "
                "issued invitation remains available if it has not expired."
            ) from None

        db.session.commit()

    except InvitationError:
        raise
    except Exception:
        # Database and application errors must not be reported as SMTP
        # failures. Roll back staged changes and preserve the original error.
        db.session.rollback()
        raise

    return invitation.id


def get_pending_invitation(raw_token):
    """Resolve an invitation link without exposing stored token hashes."""
    if not isinstance(raw_token, str) or not raw_token:
        return None

    invitation = db.session.scalar(
        select(Invitation).where(
            Invitation.token_hash == _hash_token(raw_token),
            Invitation.status == "PENDING",
        )
    )

    if invitation is None:
        return None

    now = utc_now()

    if as_utc(invitation.expires_at) <= now:
        invitation.status = "EXPIRED"
        _invalidate_invitation_credentials(invitation, now)
        db.session.commit()
        return None

    if invitation.user is None or invitation.user.status != "INVITED":
        return None

    return invitation


def resend_activation_otp(invitation, ip_address=None):
    """Resend an OTP without losing the previous code if SMTP fails."""
    now = utc_now()
    user = _ensure_invitation_usable(invitation, now)

    latest = db.session.scalar(
        select(EmailVerificationOTP)
        .where(
            EmailVerificationOTP.invitation_id == invitation.id,
            EmailVerificationOTP.purpose == "ACTIVATION",
        )
        .order_by(EmailVerificationOTP.created_at.desc())
    )

    if latest is None or latest.consumed_at is not None:
        raise InvitationError("A verification code cannot be resent.")

    if latest.invalidated_at is not None:
        raise InvitationError("A verification code cannot be resent.")

    if as_utc(latest.expires_at) <= now:
        raise InvitationError("The verification code has expired.")

    if as_utc(latest.last_sent_at) + OTP_RESEND_COOLDOWN > now:
        # Base the cooldown on the last delivery time to prevent inbox flooding.
        raise InvitationError(
            "Please wait before requesting another verification code."
        )

    if latest.resend_count >= MAX_OTP_RESENDS:
        raise InvitationError(
            "The verification code resend limit has been reached."
        )

    # Decrypt before changing any OTP records. A decryption/configuration
    # failure must not leave the previous OTP invalidated in the session.
    recipient = decrypt_email(
        user.email_ciphertext,
        user.email_nonce,
        user.email_key_version,
    )

    new_resend_count = latest.resend_count + 1
    otp = _create_otp(
        user.id,
        invitation.id,
        now,
        resend_count=new_resend_count,
    )

    _record_audit(
        user,
        "ACTIVATION_OTP_RESENT",
        "User",
        user.id,
        "SUCCESS",
        ip_address=ip_address,
    )

    try:
        # The previous OTP is only invalidated in the uncommitted
        # transaction. If SMTP delivery fails, rollback restores it.
        send_activation_otp(recipient, otp)

    except EmailDeliveryError:
        db.session.rollback()

        _record_delivery_failure(
            user,
            "ACTIVATION_OTP_EMAIL_FAILED",
            user.id,
            ip_address,
        )

        raise InvitationError(
            "The verification code could not be delivered. "
            "The previous code remains usable if it has not expired."
        ) from None

    except Exception:
        # Do not misclassify unexpected application errors as SMTP failures.
        db.session.rollback()
        raise

    try:
        db.session.commit()
    except Exception:
        # SMTP has already accepted the message. A commit failure cannot
        # retract it, but the database session must still be rolled back.
        db.session.rollback()
        raise


def verify_activation_otp(invitation, submitted_otp, ip_address=None):
    """Verify the OTP and issue a short-lived activation authorisation."""
    now = utc_now()
    user = _ensure_invitation_usable(invitation, now)

    if not _valid_otp_format(submitted_otp):
        raise InvitationError(
            "The verification code is invalid or expired."
        )

    record = db.session.scalar(
        select(EmailVerificationOTP)
        .where(
            EmailVerificationOTP.invitation_id == invitation.id,
            EmailVerificationOTP.purpose == "ACTIVATION",
            EmailVerificationOTP.consumed_at.is_(None),
            EmailVerificationOTP.invalidated_at.is_(None),
        )
        .order_by(EmailVerificationOTP.created_at.desc())
    )

    if record is None or record.user_id != user.id:
        raise InvitationError(
            "The verification code is invalid or expired."
        )

    if as_utc(record.expires_at) <= now:
        raise InvitationError(
            "The verification code is invalid or expired."
        )

    if record.attempts >= MAX_OTP_ATTEMPTS:
        raise InvitationError(
            "The verification code is invalid or expired."
        )

    submitted_digest = _otp_digest(submitted_otp)
    code_is_valid = hmac.compare_digest(
        record.otp_hash,
        submitted_digest,
    )

    # Atomically claim one of the five permitted attempts. The database
    # condition prevents concurrent requests from exceeding the attempt
    # limit. A successful code is consumed in this same conditional update,
    # preventing two requests from using the same OTP.
    values = {
        "attempts": EmailVerificationOTP.attempts + 1,
    }

    if code_is_valid:
        values["consumed_at"] = now

    attempt_result = db.session.execute(
        update(EmailVerificationOTP)
        .where(
            EmailVerificationOTP.id == record.id,
            EmailVerificationOTP.attempts < MAX_OTP_ATTEMPTS,
            EmailVerificationOTP.consumed_at.is_(None),
            EmailVerificationOTP.invalidated_at.is_(None),
            EmailVerificationOTP.expires_at > now,
        )
        .values(**values)
        .execution_options(synchronize_session=False)
    )

    if attempt_result.rowcount != 1:
        db.session.rollback()
        raise InvitationError(
            "The verification code is invalid or expired."
        )

    if not code_is_valid:
        _record_audit(
            user,
            "ACTIVATION_OTP_REJECTED",
            "User",
            user.id,
            "FAILURE",
            reason="Invalid verification code.",
            ip_address=ip_address,
        )

        # Commit the failed attempt before returning the generic error.
        db.session.commit()

        raise InvitationError(
            "The verification code is invalid or expired."
        )

    raw_authorisation = secrets.token_urlsafe(32)

    authorisation = ActivationAuthorisation(
        user_id=user.id,
        invitation_id=invitation.id,
        authorisation_hash=_hash_token(raw_authorisation),
        created_at=now,
        expires_at=now + ACTIVATION_AUTH_LIFETIME,
    )

    db.session.add(authorisation)

    _record_audit(
        user,
        "ACTIVATION_OTP_VERIFIED",
        "User",
        user.id,
        "SUCCESS",
        ip_address=ip_address,
    )

    db.session.commit()

    return raw_authorisation


def complete_activation(
    invitation_id,
    raw_authorisation,
    password,
    privacy_acknowledged,
    ip_address=None,
):
    """Set the user's password and activate the invited account."""
    now = utc_now()

    if not privacy_acknowledged:
        raise InvitationError(
            "You must acknowledge the privacy notice to activate your account."
        )

    if not isinstance(raw_authorisation, str) or not raw_authorisation:
        raise InvitationError(
            "Your activation verification is invalid or expired."
        )

    if not validate_password(password):
        raise InvitationError(
            "Password must be 7-20 characters and contain at least "
            "one uppercase letter, one lowercase letter, one digit "
            "and one special character. Whitespace is not allowed."
        )

    invitation = db.session.get(Invitation, invitation_id)

    user = _ensure_invitation_usable(invitation, now)

    authorisation = db.session.scalar(
        select(ActivationAuthorisation).where(
            ActivationAuthorisation.invitation_id == invitation.id,
            ActivationAuthorisation.user_id == user.id,
            ActivationAuthorisation.authorisation_hash
            == _hash_token(raw_authorisation),
            ActivationAuthorisation.consumed_at.is_(None),
            ActivationAuthorisation.invalidated_at.is_(None),
        )
    )

    if (
        authorisation is None
        or as_utc(authorisation.expires_at) <= now
    ):
        raise InvitationError(
            "Your activation verification has expired. Verify your email again."
        )

    # Hash the password before changing account state. The shared password
    # policy has already been applied above.
    password_hash = hash_password(password)

    user.password_hash = password_hash
    user.password_changed_at = now
    user.email_verified_at = now
    user.status = "ACTIVE"

    invitation.status = "CONSUMED"
    invitation.consumed_at = now

    authorisation.consumed_at = now

    # Invalidate any other outstanding activation authorisations for this
    # invitation so only this successful activation can be used.
    other_authorisations = db.session.scalars(
        select(ActivationAuthorisation).where(
            ActivationAuthorisation.invitation_id == invitation.id,
            ActivationAuthorisation.id != authorisation.id,
            ActivationAuthorisation.consumed_at.is_(None),
            ActivationAuthorisation.invalidated_at.is_(None),
        )
    ).all()

    for other in other_authorisations:
        other.invalidated_at = now

    # The OTP is already consumed during successful verification.
    # This event records acknowledgement of the notice version; it does
    # not claim that acknowledgement is the GDPR lawful basis.
    notice_version = current_app.config.get(
        "PRIVACY_NOTICE_VERSION",
        "1.0",
    )

    _record_audit(
        user,
        "PRIVACY_NOTICE_ACKNOWLEDGED",
        "User",
        user.id,
        "SUCCESS",
        reason=f"Privacy notice version: {notice_version}",
        ip_address=ip_address,
    )

    _record_audit(
        user,
        "ACCOUNT_ACTIVATED",
        "User",
        user.id,
        "SUCCESS",
        ip_address=ip_address,
    )

    db.session.commit()

    return user.id
