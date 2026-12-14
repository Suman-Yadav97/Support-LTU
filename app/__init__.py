
import click
import re
from urllib.parse import urlsplit

from datetime import datetime, timezone

from flask import Flask
from flask import request, url_for
from flask_login import current_user
from sqlalchemy import inspect

from app.extensions import (
    csrf,
    db,
    limiter,
    login_manager,
    migrate,
    server_session,
)
from app.models import Role, User, UserRole


@login_manager.user_loader
def load_user(user_id):
    """Load only active accounts into authenticated sessions."""
    try:
        user = db.session.get(User, int(user_id))
    except (TypeError, ValueError):
        return None

    if user is None or user.status != "ACTIVE":
        return None

    return user


def _safe_portal_back_url():
    """Use an in-portal referrer only; external and control routes fall back.

    The allowlist prevents an attacker from turning a shared back link into an
    open redirect or returning the user to a login/MFA control endpoint.
    """
    fallback = url_for("auth.dashboard")
    referrer = request.referrer
    if not referrer:
        return fallback

    parsed = urlsplit(referrer)
    allowed_paths = (
        "/dashboard", "/profile", "/users", "/support-requests",
        "/settings", "/invitations/manage",
    )
    if (
        parsed.scheme != request.scheme
        or parsed.netloc.casefold() != request.host.casefold()
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path == request.path
        or not any(
            parsed.path == path or parsed.path.startswith(path + "/")
            for path in allowed_paths
        )
    ):
        return fallback

    return parsed.path + (f"?{parsed.query}" if parsed.query else "")


def create_app(test_config=None):
    """
    Create and configure the Support LTU Flask application.

    Optional test_config allows tests to configure an isolated database
    before Flask extensions initialise and create their database engines.
    """
    app = Flask(__name__)
    app.config.from_object("config.Config")

    # Apply overrides before initialising extensions. This is essential
    # for tests that use an isolated in-memory SQLite database.
    if test_config is not None:
        app.config.update(test_config)

    if not app.config.get("SECRET_KEY"):
        raise RuntimeError("SECRET_KEY is missing. Check your .env file.")

    # Privileged accounts must never reach an MFA route with a missing or
    # unsafe encryption key. Keep validation before extension/database setup.
    from app.services.mfa_security import validate_mfa_configuration

    validate_mfa_configuration(app.config)

    db.init_app(app)

    server_session.init_app(app)
    migrate.init_app(app, db)

    login_manager.session_protection = "strong"
    login_manager.login_view = "auth.login"
    login_manager.login_message = "Please log in to access this page."
    login_manager.login_message_category = "info"
    login_manager.init_app(app)

    csrf.init_app(app)
    limiter.init_app(app)

    # Register authentication and invitation routes after
    # extension initialisation.
    from app.routes.auth import auth_bp
    from app.routes.invitations import invitations_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(invitations_bp)
    from app.routes.profile import profile_bp
    from app.routes.system_users import system_users_bp
    from app.routes.access_groups import access_groups_bp
    from app.routes.support_requests import support_requests_bp
    from app.routes.settings import settings_bp

    app.register_blueprint(profile_bp)
    app.register_blueprint(system_users_bp)
    app.register_blueprint(access_groups_bp)
    app.register_blueprint(support_requests_bp)
    app.register_blueprint(settings_bp)

    @app.context_processor
    def inject_portal_permissions():
        """Share effective permissions with navigation; routes still recheck them."""
        permissions = set()
        if current_user.is_authenticated:
            from app.services.access_control import get_effective_permissions
            permissions = get_effective_permissions(current_user.id)
        return {
            "can_access": lambda permission: permission in permissions,
            "portal_back_url": _safe_portal_back_url(),
        }

    @app.cli.command("init-db")
    def init_db():
        """Seed fixed roles and access policy after Alembic has built the schema."""
        if not inspect(db.engine).has_table("users"):
            raise click.ClickException("Run 'flask db upgrade' before 'flask init-db'.")

        standard_roles = {
            "Student": "Access student support services and own requests.",
            "Staff": "Manage assigned student support requests.",
            "Admin": "Manage users, roles and support operations.",
            "Superadmin": "Full system administration and configuration.",
        }

        for role_name, description in standard_roles.items():
            existing_role = db.session.scalar(
                db.select(Role).where(Role.name == role_name)
            )

            if existing_role is None:
                db.session.add(
                    Role(
                        name=role_name,
                        description=description,
                    )
                )

        db.session.commit()
        from app.services.access_control import seed_access_control
        seed_access_control()
        click.echo("Database initialised and standard roles checked.")

    @app.cli.command("create-superadmin")
    def create_superadmin():
        """Provision the first Superadmin securely from the terminal."""
        from app.services.email_security import (
            encrypt_email,
            generate_email_lookup_hash,
            normalise_email,
        )
        from app.services.password_security import (
            hash_password,
            validate_password,
        )

        # Prevent this initial-provisioning command from creating
        # additional Superadmin accounts.
        superadmin_role = db.session.scalar(
            db.select(Role).where(Role.name == "Superadmin")
        )

        if superadmin_role is None:
            raise click.ClickException(
                "Roles are missing. Run the init-db command first."
            )

        existing_superadmin = db.session.scalar(
            db.select(UserRole)
            .join(Role, UserRole.role_id == Role.id)
            .where(Role.name == "Superadmin")
        )

        if existing_superadmin is not None:
            raise click.ClickException(
                "A Superadmin assignment already exists. "
                "This initial-provisioning command cannot create another."
            )

        email_input = click.prompt("Superadmin university email")
        first_name = click.prompt("Superadmin first name").strip()
        last_name = click.prompt("Superadmin last name").strip()
        contact_number = click.prompt("Contact number (optional)", default="").strip()
        if not first_name or not last_name or len(first_name) > 80 or len(last_name) > 80:
            raise click.ClickException("First and last name are required (maximum 80 characters each).")
        if contact_number and re.fullmatch(r"\+?[0-9 ()-]{7,30}", contact_number) is None:
            raise click.ClickException("Enter a valid contact number or leave it blank.")

        try:
            email = normalise_email(email_input)
            email_hash = generate_email_lookup_hash(email)
        except ValueError as error:
            raise click.ClickException(str(error)) from None

        duplicate_user = db.session.scalar(
            db.select(User).where(User.email_lookup_hash == email_hash)
        )

        if duplicate_user is not None:
            raise click.ClickException(
                "An account already exists with that university email."
            )

        password = click.prompt(
            "Superadmin password",
            hide_input=True,
            confirmation_prompt=True,
        )

        # Apply the shared password policy used by account activation.
        if not validate_password(password):
            raise click.ClickException(
                "Password must be 7–20 characters and contain at least "
                "one uppercase letter, one lowercase letter, one digit "
                "and one special character. Spaces are not allowed."
            )

        try:
            ciphertext, nonce, key_version = encrypt_email(email)

            now = datetime.now(timezone.utc)

            user = User(
                email_ciphertext=ciphertext,
                email_nonce=nonce,
                email_key_version=key_version,
                email_lookup_hash=email_hash,
                password_hash=hash_password(password),
                status="ACTIVE",
                first_name=first_name,
                last_name=last_name,
                contact_number=contact_number or None,
                email_verified_at=now,
                password_changed_at=now,
            )

            db.session.add(user)
            db.session.flush()

            db.session.add(
                UserRole(
                    user_id=user.id,
                    role_id=superadmin_role.id,
                    assigned_by=None,
                )
            )

            db.session.commit()

        except Exception:
            db.session.rollback()
            raise click.ClickException(
                "Superadmin provisioning failed. "
                "Check the application configuration and try again."
            ) from None

        click.echo("Initial Superadmin account created successfully.")

    return app
