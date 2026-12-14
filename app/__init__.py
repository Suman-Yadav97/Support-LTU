
import click

from datetime import datetime, timezone

from flask import Flask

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

    @app.cli.command("init-db")
    def init_db():
        """Create the initial database schema and standard roles."""
        db.create_all()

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
