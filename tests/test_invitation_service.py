
"""Tests for Support LTU invitation and account activation services."""

import base64
from datetime import timedelta

import pytest

from app import create_app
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
from app.services import invitation_service as service
from app.services.email_delivery import EmailDeliveryError
from app.services.email_security import (
    encrypt_email,
    generate_email_lookup_hash,
)


def _wrong_otp(correct_otp):
    """Return a valid six-digit OTP that differs from the correct OTP."""
    return "000000" if correct_otp != "000000" else "000001"


@pytest.fixture
def app():
    """Create an isolated application and in-memory database for each test."""
    test_config = {
        "TESTING": True,
        "SECRET_KEY": "test-secret-key",
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
        "EMAIL_ENCRYPTION_KEY": base64.b64encode(b"E" * 32).decode(),
        "EMAIL_LOOKUP_HMAC_KEY": base64.b64encode(b"H" * 32).decode(),
        "EMAIL_ENCRYPTION_KEY_VERSION": "v1",
        "MFA_ENCRYPTION_KEY": base64.b64encode(b"M" * 32).decode(),
        "MFA_ENCRYPTION_KEY_VERSION": "test-v1",
        "OTP_PEPPER": "test-otp-pepper",
        "PRIVACY_NOTICE_VERSION": "1.0-test",
        "SERVER_NAME": "localhost",
    }

    application = create_app(test_config)

    with application.app_context():
        db.create_all()

        yield application

        db.session.remove()
        db.drop_all()
        db.session.remove()


@pytest.fixture
def setup_accounts(app):
    """Create an active Admin and the standard invitation roles.

    Return primitive database IDs rather than ORM objects. ORM objects
    returned from a closed application context become detached and can
    raise DetachedInstanceError when their attributes are accessed later.
    """
    with app.app_context():
        admin_role = Role(name="Admin")
        student_role = Role(name="Student")
        staff_role = Role(name="Staff")
        superadmin_role = Role(name="Superadmin")

        db.session.add_all(
            [admin_role, student_role, staff_role, superadmin_role]
        )
        db.session.flush()

        admin_email = "admin@leedstrinity.ac.uk"
        ciphertext, nonce, key_version = encrypt_email(admin_email)

        admin = User(
            email_ciphertext=ciphertext,
            email_nonce=nonce,
            email_key_version=key_version,
            email_lookup_hash=generate_email_lookup_hash(admin_email),
            status="ACTIVE",
        )

        db.session.add(admin)
        db.session.flush()

        db.session.add(
            UserRole(
                user_id=admin.id,
                role_id=admin_role.id,
            )
        )

        db.session.commit()
        from app.services.access_control import seed_access_control
        seed_access_control()

        return {
            "admin_id": admin.id,
            "student_role_id": student_role.id,
            "staff_role_id": staff_role.id,
        }


@pytest.fixture
def delivered_invitation(app, setup_accounts, monkeypatch):
    """Create an invitation while capturing its link token and OTP."""
    captured = {}

    def fake_delivery(user, raw_token, otp):
        captured["user_id"] = user.id
        captured["token"] = raw_token
        captured["otp"] = otp

    monkeypatch.setattr(
        service,
        "_deliver_invitation",
        fake_delivery,
    )

    with app.app_context():
        admin = db.session.get(
            User,
            setup_accounts["admin_id"],
        )

        assert admin is not None

        user_id = service.create_invitation(
            "student@leedstrinity.ac.uk",
            "Student",
            admin,
            "127.0.0.1",
        )

        invitation = service.get_pending_invitation(
            captured["token"]
        )

        assert invitation is not None

        return {
            **captured,
            "user_id": user_id,
            "invitation_id": invitation.id,
        }


def test_create_invitation_creates_invited_account(
    app,
    delivered_invitation,
):
    """An invitation creates an account that cannot log in yet."""
    with app.app_context():
        user = db.session.get(
            User,
            delivered_invitation["user_id"],
        )
        invitation = db.session.get(
            Invitation,
            delivered_invitation["invitation_id"],
        )

        assert user is not None
        assert invitation is not None
        assert user.status == "INVITED"
        assert user.password_hash is None
        assert invitation.status == "PENDING"
        assert invitation.expires_at > invitation.created_at


def test_invitation_token_and_otp_are_not_stored_in_plaintext(
    app,
    delivered_invitation,
):
    """Only hashes of invitation credentials are persisted."""
    with app.app_context():
        invitation = db.session.get(
            Invitation,
            delivered_invitation["invitation_id"],
        )

        otp = db.session.scalar(
            db.select(EmailVerificationOTP).where(
                EmailVerificationOTP.invitation_id == invitation.id
            )
        )

        # The link token is a bearer credential; a database-only leak must not
        # hand out a usable link. The OTP is low entropy and is separately HMACed.
        assert invitation.token_hash != delivered_invitation["token"]
        assert otp.otp_hash != delivered_invitation["otp"]
        assert len(invitation.token_hash) == 64
        assert len(otp.otp_hash) == 64


def test_create_invitation_rejects_external_email(
    app,
    setup_accounts,
):
    """Invitation creation enforces the university email domain."""
    with app.app_context():
        admin = db.session.get(
            User,
            setup_accounts["admin_id"],
        )

        with pytest.raises(service.InvitationError):
            service.create_invitation(
                "student@example.com",
                "Student",
                admin,
            )


def test_create_invitation_rejects_unsupported_role(
    app,
    setup_accounts,
):
    """Administrators cannot invite users into privileged roles."""
    with app.app_context():
        admin = db.session.get(
            User,
            setup_accounts["admin_id"],
        )

        with pytest.raises(service.InvitationError):
            service.create_invitation(
                "student@leedstrinity.ac.uk",
                "Superadmin",
                admin,
            )


def test_create_invitation_rejects_duplicate_account(
    app,
    setup_accounts,
    delivered_invitation,
):
    """An existing university email cannot receive a second account."""
    with app.app_context():
        admin = db.session.get(
            User,
            setup_accounts["admin_id"],
        )

        with pytest.raises(service.InvitationError):
            service.create_invitation(
                "student@leedstrinity.ac.uk",
                "Student",
                admin,
            )


def test_invitation_email_failure_leaves_account_invited(
    app,
    setup_accounts,
    monkeypatch,
):
    """Failed initial delivery leaves the account available for resend."""

    def fail_delivery(*args, **kwargs):
        raise EmailDeliveryError("Simulated SMTP failure")

    monkeypatch.setattr(
        service,
        "_deliver_invitation",
        fail_delivery,
    )

    with app.app_context():
        admin = db.session.get(
            User,
            setup_accounts["admin_id"],
        )

        with pytest.raises(service.InvitationError):
            service.create_invitation(
                "student@leedstrinity.ac.uk",
                "Student",
                admin,
            )

        user = db.session.scalar(
            db.select(User).where(
                User.email_lookup_hash
                == generate_email_lookup_hash(
                    "student@leedstrinity.ac.uk"
                )
            )
        )
        assert user is not None
        assert user.status == "INVITED"
        assert user.password_hash is None

        pending_invitation = db.session.scalar(
            db.select(Invitation).where(
                Invitation.user_id == user.id,
                Invitation.status == "PENDING",
            )
        )
        assert pending_invitation is not None


def test_invitation_names_accept_letters_and_numbers_but_reject_markup(
    app,
    setup_accounts,
    monkeypatch,
):
    # Names are user supplied and later rendered in account tables, so normal
    # letters and digits are accepted while markup-like punctuation is rejected.
    monkeypatch.setattr(service, "_deliver_invitation", lambda *args, **kwargs: None)
    with app.app_context():
        admin = db.session.get(User, setup_accounts["admin_id"])
        user_id = service.create_invitation(
            "student42@leedstrinity.ac.uk", "Student", admin,
            first_name="Student42", last_name="LTU7",
        )
        invited = db.session.get(User, user_id)
        assert (invited.first_name, invited.last_name) == ("Student42", "LTU7")

        with pytest.raises(service.InvitationError, match="letters, numbers"):
            service.create_invitation(
                "student43@leedstrinity.ac.uk", "Student", admin,
                first_name="<script>", last_name="Student",
            )


def test_get_pending_invitation_rejects_invalid_token(app):
    """Unknown invitation tokens must not resolve to an account."""
    with app.app_context():
        assert service.get_pending_invitation("invalid-token") is None


def test_get_pending_invitation_expires_old_invitation(
    app,
    delivered_invitation,
):
    """An expired invitation is marked expired and its credentials invalidated."""
    with app.app_context():
        invitation = db.session.get(
            Invitation,
            delivered_invitation["invitation_id"],
        )

        otp = db.session.scalar(
            db.select(EmailVerificationOTP).where(
                EmailVerificationOTP.invitation_id == invitation.id
            )
        )

        invitation.expires_at = (
            service.utc_now() - timedelta(minutes=1)
        )
        db.session.commit()

        assert service.get_pending_invitation(
            delivered_invitation["token"]
        ) is None

        db.session.refresh(invitation)
        db.session.refresh(otp)

        assert invitation.status == "EXPIRED"
        assert otp.invalidated_at is not None


def test_resend_invitation_invalidates_previous_invitation(
    app,
    setup_accounts,
    delivered_invitation,
    monkeypatch,
):
    """A successfully delivered replacement invalidates the old invitation."""
    captured = {}

    def fake_delivery(user, raw_token, otp):
        captured["token"] = raw_token
        captured["otp"] = otp

    monkeypatch.setattr(
        service,
        "_deliver_invitation",
        fake_delivery,
    )

    with app.app_context():
        admin = db.session.get(
            User,
            setup_accounts["admin_id"],
        )

        user = db.session.get(
            User,
            delivered_invitation["user_id"],
        )

        service.resend_invitation(
            user.id,
            admin,
        )

        old_invitation = db.session.get(
            Invitation,
            delivered_invitation["invitation_id"],
        )

        new_invitation = service.get_pending_invitation(
            captured["token"]
        )

        assert old_invitation.status == "INVALIDATED"
        assert new_invitation is not None
        assert new_invitation.id != old_invitation.id

        assert service.get_pending_invitation(
            delivered_invitation["token"]
        ) is None


def test_resend_invitation_delivery_failure_preserves_old_invitation(
    app,
    setup_accounts,
    delivered_invitation,
    monkeypatch,
):
    """Failed replacement delivery must preserve the previous invitation."""

    def fail_delivery(*args, **kwargs):
        raise EmailDeliveryError("Simulated SMTP failure")

    monkeypatch.setattr(
        service,
        "_deliver_invitation",
        fail_delivery,
    )

    with app.app_context():
        admin = db.session.get(
            User,
            setup_accounts["admin_id"],
        )

        with pytest.raises(service.InvitationError):
            service.resend_invitation(
                delivered_invitation["user_id"],
                admin,
            )

        old_invitation = db.session.get(
            Invitation,
            delivered_invitation["invitation_id"],
        )

        assert old_invitation.status == "PENDING"
        assert service.get_pending_invitation(
            delivered_invitation["token"]
        ) is not None


def test_resend_invitation_enforces_three_resend_limit(
    app,
    setup_accounts,
    delivered_invitation,
    monkeypatch,
):
    """The initial invitation plus three resends are the maximum."""

    def fake_delivery(user, raw_token, otp):
        pass

    monkeypatch.setattr(
        service,
        "_deliver_invitation",
        fake_delivery,
    )

    with app.app_context():
        admin = db.session.get(
            User,
            setup_accounts["admin_id"],
        )

        user_id = delivered_invitation["user_id"]

        for _ in range(3):
            service.resend_invitation(
                user_id,
                admin,
            )

        with pytest.raises(service.InvitationError):
            service.resend_invitation(
                user_id,
                admin,
            )


def test_verify_activation_otp_rejects_invalid_format(
    app,
    delivered_invitation,
):
    """Only six ASCII digits are accepted as an OTP."""
    with app.app_context():
        invitation = db.session.get(
            Invitation,
            delivered_invitation["invitation_id"],
        )

        invalid_codes = (
            "12345",
            "1234567",
            "12ab56",
            "１２３４５６",
            None,
        )

        for invalid_otp in invalid_codes:
            with pytest.raises(service.InvitationError):
                service.verify_activation_otp(
                    invitation,
                    invalid_otp,
                )


def test_verify_activation_otp_rejects_incorrect_code(
    app,
    delivered_invitation,
):
    """Incorrect OTP submissions are counted and rejected."""
    with app.app_context():
        invitation = db.session.get(
            Invitation,
            delivered_invitation["invitation_id"],
        )

        incorrect_otp = _wrong_otp(
            delivered_invitation["otp"]
        )

        with pytest.raises(service.InvitationError):
            service.verify_activation_otp(
                invitation,
                incorrect_otp,
            )

        record = db.session.scalar(
            db.select(EmailVerificationOTP).where(
                EmailVerificationOTP.invitation_id == invitation.id
            )
        )

        assert record.attempts == 1


def test_verify_activation_otp_enforces_five_attempts(
    app,
    delivered_invitation,
):
    """Five failed guesses consume the attempt budget even with the right OTP.

    This prevents repeated online guessing of a six-digit activation code.
    """
    with app.app_context():
        invitation = db.session.get(
            Invitation,
            delivered_invitation["invitation_id"],
        )

        incorrect_otp = _wrong_otp(
            delivered_invitation["otp"]
        )

        for _ in range(service.MAX_OTP_ATTEMPTS):
            with pytest.raises(service.InvitationError):
                service.verify_activation_otp(
                    invitation,
                    incorrect_otp,
                )

        record = db.session.scalar(
            db.select(EmailVerificationOTP).where(
                EmailVerificationOTP.invitation_id == invitation.id
            )
        )

        assert record.attempts == service.MAX_OTP_ATTEMPTS

        with pytest.raises(service.InvitationError):
            service.verify_activation_otp(
                invitation,
                delivered_invitation["otp"],
            )


def test_verify_activation_otp_rejects_expired_code(
    app,
    delivered_invitation,
):
    """An expired OTP cannot authorise account activation."""
    with app.app_context():
        invitation = db.session.get(
            Invitation,
            delivered_invitation["invitation_id"],
        )

        record = db.session.scalar(
            db.select(EmailVerificationOTP).where(
                EmailVerificationOTP.invitation_id == invitation.id
            )
        )

        record.expires_at = (
            service.utc_now() - timedelta(seconds=1)
        )
        db.session.commit()

        with pytest.raises(service.InvitationError):
            service.verify_activation_otp(
                invitation,
                delivered_invitation["otp"],
            )


def test_verify_activation_otp_creates_authorisation(
    app,
    delivered_invitation,
):
    """A valid OTP is consumed and produces a short-lived authorisation."""
    with app.app_context():
        invitation = db.session.get(
            Invitation,
            delivered_invitation["invitation_id"],
        )

        raw_authorisation = service.verify_activation_otp(
            invitation,
            delivered_invitation["otp"],
        )

        record = db.session.scalar(
            db.select(EmailVerificationOTP).where(
                EmailVerificationOTP.invitation_id == invitation.id
            )
        )

        authorisation = db.session.scalar(
            db.select(ActivationAuthorisation).where(
                ActivationAuthorisation.invitation_id == invitation.id
            )
        )

        assert record.consumed_at is not None
        assert authorisation is not None
        assert authorisation.authorisation_hash != raw_authorisation
        assert (
            authorisation.expires_at
            > authorisation.created_at
        )


def test_otp_cannot_be_reused(
    app,
    delivered_invitation,
):
    """A consumed OTP cannot issue another activation authorisation.

    Consumption must be persisted with verification so parallel/repeated
    submissions cannot mint multiple activation credentials.
    """
    with app.app_context():
        invitation = db.session.get(
            Invitation,
            delivered_invitation["invitation_id"],
        )

        service.verify_activation_otp(
            invitation,
            delivered_invitation["otp"],
        )

        with pytest.raises(service.InvitationError):
            service.verify_activation_otp(
                invitation,
                delivered_invitation["otp"],
            )


def test_resend_activation_otp_obeys_cooldown(
    app,
    delivered_invitation,
):
    """An OTP cannot be resent before the 30-second cooldown expires."""
    with app.app_context():
        invitation = db.session.get(
            Invitation,
            delivered_invitation["invitation_id"],
        )

        with pytest.raises(service.InvitationError):
            service.resend_activation_otp(invitation)


def test_resend_activation_otp_failure_preserves_previous_code(
    app,
    delivered_invitation,
    monkeypatch,
):
    """Failed SMTP delivery must roll back replacement OTP changes."""

    def fail_delivery(*args, **kwargs):
        raise EmailDeliveryError("Simulated SMTP failure")

    monkeypatch.setattr(
        service,
        "send_activation_otp",
        fail_delivery,
    )

    with app.app_context():
        invitation = db.session.get(
            Invitation,
            delivered_invitation["invitation_id"],
        )

        original = db.session.scalar(
            db.select(EmailVerificationOTP).where(
                EmailVerificationOTP.invitation_id == invitation.id
            )
        )

        original.last_sent_at = (
            service.utc_now() - timedelta(seconds=31)
        )
        db.session.commit()

        original_id = original.id

        with pytest.raises(service.InvitationError):
            service.resend_activation_otp(invitation)

        db.session.expire_all()

        original = db.session.get(
            EmailVerificationOTP,
            original_id,
        )

        assert original.invalidated_at is None
        assert original.consumed_at is None


def test_complete_activation_rejects_unacknowledged_privacy_notice(
    app,
    delivered_invitation,
):
    """Activation requires acknowledgement of the privacy notice."""
    with app.app_context():
        invitation = db.session.get(
            Invitation,
            delivered_invitation["invitation_id"],
        )

        authorisation = service.verify_activation_otp(
            invitation,
            delivered_invitation["otp"],
        )

        with pytest.raises(service.InvitationError):
            service.complete_activation(
                invitation.id,
                authorisation,
                "SecurePass1!",
                False,
            )


def test_complete_activation_rejects_invalid_password(
    app,
    delivered_invitation,
):
    """Activation applies the shared password policy."""
    with app.app_context():
        invitation = db.session.get(
            Invitation,
            delivered_invitation["invitation_id"],
        )

        authorisation = service.verify_activation_otp(
            invitation,
            delivered_invitation["otp"],
        )

        with pytest.raises(service.InvitationError):
            service.complete_activation(
                invitation.id,
                authorisation,
                "weak",
                True,
            )


def test_complete_activation_activates_account_and_records_audit(
    app,
    delivered_invitation,
):
    """Successful activation consumes credentials and records audit events."""
    with app.app_context():
        invitation = db.session.get(
            Invitation,
            delivered_invitation["invitation_id"],
        )

        authorisation = service.verify_activation_otp(
            invitation,
            delivered_invitation["otp"],
        )

        user_id = service.complete_activation(
            invitation.id,
            authorisation,
            "SecurePass1!",
            True,
        )

        user = db.session.get(User, user_id)
        db.session.refresh(invitation)

        stored_authorisation = db.session.scalar(
            db.select(ActivationAuthorisation).where(
                ActivationAuthorisation.invitation_id == invitation.id
            )
        )

        actions = db.session.scalars(
            db.select(AuditLog.action).where(
                AuditLog.target_id == str(user_id)
            )
        ).all()

        assert user.status == "ACTIVE"
        assert user.password_hash is not None
        assert user.email_verified_at is not None

        assert invitation.status == "CONSUMED"
        assert invitation.consumed_at is not None

        assert stored_authorisation is not None
        assert stored_authorisation.consumed_at is not None

        assert "PRIVACY_NOTICE_ACKNOWLEDGED" in actions
        assert "ACCOUNT_ACTIVATED" in actions


def test_activation_authorisation_cannot_be_reused(
    app,
    delivered_invitation,
):
    """A successful activation authorisation is single-use."""
    with app.app_context():
        invitation = db.session.get(
            Invitation,
            delivered_invitation["invitation_id"],
        )

        authorisation = service.verify_activation_otp(
            invitation,
            delivered_invitation["otp"],
        )

        service.complete_activation(
            invitation.id,
            authorisation,
            "SecurePass1!",
            True,
        )

        with pytest.raises(service.InvitationError):
            service.complete_activation(
                invitation.id,
                authorisation,
                "AnotherPass1!",
                True,
            )
