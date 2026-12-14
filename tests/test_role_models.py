
import base64

import pytest
from sqlalchemy.exc import IntegrityError

from app import create_app
from app.extensions import db
from app.models import User, Role, Permission, UserRole, RolePermission


@pytest.fixture
def app():
    """
    Provide an isolated application and in-memory database.

    Test configuration is passed into the application factory before
    Flask-SQLAlchemy initialises its engine. This prevents tests from
    accidentally creating or deleting tables in the development database.
    """
    test_config = {
        "TESTING": True,
        "SECRET_KEY": "test-secret-key",
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
        "MFA_ENCRYPTION_KEY": base64.b64encode(b"M" * 32).decode(),
        "MFA_ENCRYPTION_KEY_VERSION": "test-v1",
    }

    test_app = create_app(test_config)

    with test_app.app_context():
        db.create_all()

        yield test_app

        # Remove the scoped session before dropping the test schema.
        db.session.remove()
        db.drop_all()


def create_test_user(suffix):
    """Create a user with the mandatory encrypted-email model fields."""
    return User(
        email_ciphertext=f"encrypted-email-{suffix}".encode(),
        email_nonce=b"123456789012",
        email_key_version="v1",
        email_lookup_hash=suffix.ljust(64, "0"),
    )


def test_role_name_must_be_unique(app):
    """The database must reject duplicate role names."""
    with app.app_context():
        db.session.add_all([
            Role(name="Student"),
            Role(name="Student"),
        ])

        with pytest.raises(IntegrityError):
            db.session.commit()

        db.session.rollback()


def test_permission_name_must_be_unique(app):
    """The database must reject duplicate permission names."""
    with app.app_context():
        db.session.add_all([
            Permission(name="view_own_profile"),
            Permission(name="view_own_profile"),
        ])

        with pytest.raises(IntegrityError):
            db.session.commit()

        db.session.rollback()


def test_user_cannot_receive_the_same_role_twice(app):
    """A user-role combination must be unique."""
    with app.app_context():
        user = create_test_user("a")
        role = Role(name="Student")

        db.session.add_all([user, role])
        db.session.commit()

        db.session.add_all([
            UserRole(user_id=user.id, role_id=role.id),
            UserRole(user_id=user.id, role_id=role.id),
        ])

        with pytest.raises(IntegrityError):
            db.session.commit()

        db.session.rollback()


def test_role_cannot_receive_the_same_permission_twice(app):
    """A role-permission combination must be unique."""
    with app.app_context():
        role = Role(name="Staff")
        permission = Permission(name="view_assigned_requests")

        db.session.add_all([role, permission])
        db.session.commit()

        db.session.add_all([
            RolePermission(
                role_id=role.id,
                permission_id=permission.id,
            ),
            RolePermission(
                role_id=role.id,
                permission_id=permission.id,
            ),
        ])

        with pytest.raises(IntegrityError):
            db.session.commit()

        db.session.rollback()


def test_user_role_relationships_work(app):
    """Role assignments must link the user, assigner and role correctly."""
    with app.app_context():
        user = create_test_user("b")
        admin = create_test_user("c")
        role = Role(name="Student")

        db.session.add_all([user, admin, role])
        db.session.commit()

        assignment = UserRole(
            user_id=user.id,
            role_id=role.id,
            assigned_by=admin.id,
        )

        db.session.add(assignment)
        db.session.commit()

        assert assignment.user.id == user.id
        assert assignment.assigner.id == admin.id
        assert assignment.role.name == "Student"
        assert assignment in role.user_assignments


def test_role_permission_relationships_work(app):
    """A role must correctly link to its assigned permissions."""
    with app.app_context():
        role = Role(name="Admin")
        permission = Permission(name="manage_user_accounts")

        db.session.add_all([role, permission])
        db.session.commit()

        assignment = RolePermission(
            role_id=role.id,
            permission_id=permission.id,
        )

        db.session.add(assignment)
        db.session.commit()

        assert assignment.role.name == "Admin"
        assert assignment.permission.name == "manage_user_accounts"
        assert assignment in role.permission_assignments
        assert assignment in permission.role_assignments


def test_user_role_rejects_nonexistent_user(app):
    """A role cannot be assigned to a user who does not exist."""
    with app.app_context():
        role = Role(name="Student")
        db.session.add(role)
        db.session.commit()

        invalid_assignment = UserRole(
            user_id=999,
            role_id=role.id,
        )

        db.session.add(invalid_assignment)

        # Database foreign-key enforcement protects assignments even when a
        # caller bypasses route and service validation.
        with pytest.raises(IntegrityError):
            db.session.commit()

        db.session.rollback()


def test_role_permission_rejects_nonexistent_permission(app):
    """A role cannot reference a permission that does not exist."""
    with app.app_context():
        role = Role(name="Admin")
        db.session.add(role)
        db.session.commit()

        invalid_assignment = RolePermission(
            role_id=role.id,
            permission_id=999,
        )

        db.session.add(invalid_assignment)

        # The mapping must not leave an orphaned permission reference.
        with pytest.raises(IntegrityError):
            db.session.commit()

        db.session.rollback()
