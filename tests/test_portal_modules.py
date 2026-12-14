"""Portal tests exercise fixed-role access boundaries and case confidentiality.

Negative cases matter because hiding a link alone cannot protect data from a
forged request that reaches another account's record or permission route.
"""

import base64
from datetime import datetime, timezone
import pyotp
import pytest
from sqlalchemy import select

from app import create_app
from app.extensions import db
from app.models import (
    AccessGroup,
    AccessGroupPermission,
    AuditLog,
    Permission,
    Role,
    RoleAccessGroup,
    SupportRequest,
    SupportRequestComment,
    SupportRequestStatusHistory,
    User,
    UserAccessGroup,
    UserRole,
)
from app.services.access_control import get_effective_permissions, seed_access_control
from app.services.access_group_service import AccessGroupError, set_group_assignment
from app.services.email_security import encrypt_email, generate_email_lookup_hash
from app.services.mfa_security import decrypt_totp_secret
from app.services.password_security import hash_password


PASSWORD = "SecurePassword123!"


@pytest.fixture
def portal_app():
    config = {
        "TESTING": True,
        "WTF_CSRF_ENABLED": False,
        "SECRET_KEY": "test-secret-key",
        "SQLALCHEMY_DATABASE_URI": "sqlite://",
        "EMAIL_ENCRYPTION_KEY": base64.b64encode(b"E" * 32).decode(),
        "EMAIL_LOOKUP_HMAC_KEY": base64.b64encode(b"H" * 32).decode(),
        "EMAIL_ENCRYPTION_KEY_VERSION": "v1",
        "MFA_ENCRYPTION_KEY": base64.b64encode(b"M" * 32).decode(),
        "MFA_ENCRYPTION_KEY_VERSION": "v1",
        "OTP_PEPPER": "portal-test-pepper",
        "PRIVACY_NOTICE_VERSION": "test-v1",
        "SERVER_NAME": "localhost",
    }
    app = create_app(config)
    with app.app_context():
        db.create_all()
        roles = {name: Role(name=name) for name in ("Superadmin", "Admin", "Staff", "Student")}
        db.session.add_all(roles.values())
        db.session.flush()
        accounts = {}
        for role_name, first_name, last_name in (
            ("Superadmin", "Sam", "Superadmin"),
            ("Admin", "Alex", "Admin"),
            ("Staff", "Robin", "Staff"),
            ("Student", "Taylor", "Student"),
            ("Student", "Jordan", "Student"),
        ):
            email = f"{first_name.lower()}.{last_name.lower()}@leedstrinity.ac.uk"
            encrypted, nonce, version = encrypt_email(email)
            user = User(
                email_ciphertext=encrypted,
                email_nonce=nonce,
                email_key_version=version,
                email_lookup_hash=generate_email_lookup_hash(email),
                password_hash=hash_password(PASSWORD),
                status="ACTIVE",
                email_verified_at=datetime.now(timezone.utc),
                first_name=first_name,
                last_name=last_name,
            )
            db.session.add(user)
            db.session.flush()
            db.session.add(UserRole(user_id=user.id, role_id=roles[role_name].id))
            accounts[role_name, first_name] = (user.id, email)
        db.session.commit()
        seed_access_control()
    yield app, accounts
    with app.app_context():
        db.session.remove()
        db.drop_all()


def login(client, app, accounts, role, first_name):
    user_id, email = accounts[role, first_name]
    response = client.post("/login", data={"email": email, "password": PASSWORD})
    if response.headers.get("Location", "").endswith("/dashboard"):
        return
    assert response.headers["Location"].endswith("/mfa/setup")
    assert client.get("/mfa/setup").status_code == 200
    with app.app_context():
        user = db.session.get(User, user_id)
        secret = decrypt_totp_secret(
            user.mfa_record.secret_ciphertext,
            user.mfa_record.secret_nonce,
            user.mfa_record.key_version,
        )
    verified = client.post("/mfa/verify", data={"code": pyotp.TOTP(secret).now()})
    assert verified.status_code == 302


def test_profile_uses_email_prefix_and_retains_account_status(portal_app):
    app, accounts = portal_app
    client = app.test_client()
    login(client, app, accounts, "Student", "Taylor")
    response = client.get("/profile")
    assert response.status_code == 200
    assert b"taylor.student" in response.data
    assert accounts["Student", "Taylor"][1].encode() in response.data
    assert b"Account status" in response.data
    assert b"ACTIVE" in response.data
    assert b"Contact number" not in response.data
    assert b"Session status" not in response.data


def test_sidebar_visibility_follows_effective_permissions(portal_app):
    app, accounts = portal_app
    student = app.test_client()
    login(student, app, accounts, "Student", "Taylor")
    student_page = student.get("/profile")
    assert b"Profile" in student_page.data
    assert b"Support Requests" in student_page.data
    assert b">System Users</a>" not in student_page.data
    assert b">Settings</a>" not in student_page.data

    admin = app.test_client()
    login(admin, app, accounts, "Admin", "Alex")
    admin_page = admin.get("/profile")
    assert b">System Users</a>" in admin_page.data
    assert b">Settings</a>" in admin_page.data


def test_system_users_search_scope_and_soft_deactivation_are_audited(portal_app):
    app, accounts = portal_app
    student = app.test_client()
    login(student, app, accounts, "Student", "Taylor")
    admin = app.test_client()
    login(admin, app, accounts, "Admin", "Alex")
    filtered = admin.get("/users?q=Taylor&status=ACTIVE")
    assert filtered.status_code == 200
    assert b"taylor.student" in filtered.data
    assert b"jordan.student" not in filtered.data
    assert b"Superadmin" not in filtered.data
    assert b"No Records Found" in admin.get("/users?q=NoSuchName").data

    jordan_id = accounts["Student", "Jordan"][0]
    assert admin.post(f"/users/{jordan_id}/action", data={"action": "disable"}).status_code == 302
    assert admin.post(f"/users/{jordan_id}/action", data={"action": "activate"}).status_code == 302
    with app.app_context():
        assert db.session.get(User, jordan_id).status == "ACTIVE"

    student_id = accounts["Student", "Taylor"][0]
    changed = admin.post(f"/users/{student_id}/action", data={"action": "disable"})
    assert changed.status_code == 302
    assert student.get("/profile").status_code == 302
    with app.app_context():
        assert db.session.get(User, student_id).status == "DISABLED"
        event = db.session.scalar(select(AuditLog).where(
            AuditLog.target_id == str(student_id), AuditLog.action == "USER_DISABLED",
        ))
        assert event is not None

    deactivated = admin.post(f"/users/{student_id}/action", data={"action": "delete"})
    assert deactivated.status_code == 302
    with app.app_context():
        user = db.session.get(User, student_id)
        assert user.status == "DEACTIVATED"
        assert db.session.get(User, student_id) is not None

    denied = admin.post(
        f"/users/{accounts['Superadmin', 'Sam'][0]}/action",
        data={"action": "delete"},
    )
    assert denied.status_code == 404


def test_superadmin_has_systemwide_user_listing(portal_app):
    app, accounts = portal_app
    superadmin = app.test_client()
    login(superadmin, app, accounts, "Superadmin", "Sam")
    page = superadmin.get("/users")
    assert page.status_code == 200
    assert b"alex.admin" in page.data
    assert b"robin.staff" in page.data
    assert b"taylor.student" in page.data


def test_student_cannot_open_system_users_even_by_direct_url(portal_app):
    # This checks server-side authorization rather than only sidebar visibility.
    app, accounts = portal_app
    student = app.test_client()
    login(student, app, accounts, "Student", "Taylor")
    assert student.get("/users").status_code == 403


def test_access_group_crud_assignment_and_admin_scope(portal_app):
    app, accounts = portal_app
    admin = app.test_client()
    login(admin, app, accounts, "Admin", "Alex")
    created = admin.post("/settings/access-groups/new", data={
        "name": "Student profile bundle",
        "description": "A limited profile bundle.",
        "permissions": ["profile.view"],
    })
    assert created.status_code == 302
    with app.app_context():
        group = db.session.scalar(select(AccessGroup).where(AccessGroup.name == "Student profile bundle"))
        group_id = group.id
        student_role_id = db.session.scalar(select(Role.id).where(Role.name == "Student"))

    assigned = admin.post(f"/settings/access-groups/{group_id}", data={
        "action": "assignment", "target_type": "role",
        "target_id": str(student_role_id), "assigned": "yes",
    })
    assert assigned.status_code == 302
    taylor_id = accounts["Student", "Taylor"][0]
    user_bundle = admin.post(f"/settings/access-groups/{group_id}", data={
        "action": "assignment", "target_type": "user",
        "target_id": str(taylor_id), "assigned": "yes",
    })
    assert user_bundle.status_code == 302
    with app.app_context():
        # A personal bundle adds permissions; it must not strip Student services.
        assert {"profile.view", "support_requests.submit"} <= get_effective_permissions(taylor_id)
    page = admin.get("/settings/access-groups")
    assert b"Student profile bundle" in page.data

    # Admin cannot target Admin or Superadmin even with a forged role ID.
    superadmin_role_id = accounts["Superadmin", "Sam"][0]
    with app.app_context():
        superadmin_role_id = db.session.scalar(select(UserRole.role_id).where(UserRole.user_id == superadmin_role_id))
    denied = admin.post(f"/settings/access-groups/{group_id}", data={
        "action": "assignment", "target_type": "role",
        "target_id": str(superadmin_role_id), "assigned": "yes",
    })
    assert denied.status_code == 200
    assert b"Admins may only manage Staff and Student" in denied.data
    with app.app_context():
        assert db.session.scalar(select(RoleAccessGroup.id).where(
            RoleAccessGroup.role_id == superadmin_role_id,
            RoleAccessGroup.access_group_id == group_id,
        )) is None

    still_assigned = admin.post(f"/settings/access-groups/{group_id}", data={
        "action": "delete",
    })
    assert still_assigned.status_code == 200
    assert b"Unassign this group before deleting it" in still_assigned.data
    admin.post(f"/settings/access-groups/{group_id}", data={
        "action": "assignment", "target_type": "role",
        "target_id": str(student_role_id), "assigned": "no",
    })
    admin.post(f"/settings/access-groups/{group_id}", data={
        "action": "assignment", "target_type": "user",
        "target_id": str(taylor_id), "assigned": "no",
    })
    deleted = admin.post(f"/settings/access-groups/{group_id}", data={
        "action": "delete",
    })
    assert deleted.status_code == 302
    with app.app_context():
        assert db.session.get(AccessGroup, group_id) is None
        assert db.session.scalar(select(AuditLog.id).where(
            AuditLog.action == "ACCESS_GROUP_DELETED",
            AuditLog.target_id == str(group_id),
        )) is not None

    with app.app_context():
        default_group = db.session.scalar(select(AccessGroup).where(AccessGroup.name == "Student Self Service"))
        default_group_id = default_group.id
    unassigned = admin.post(f"/settings/access-groups/{default_group_id}", data={
        "action": "assignment", "target_type": "role",
        "target_id": str(student_role_id), "assigned": "no",
    })
    assert unassigned.status_code == 302
    with app.app_context():
        assert get_effective_permissions(accounts["Student", "Jordan"][0]) == set()
    admin.post(f"/settings/access-groups/{default_group_id}", data={
        "action": "assignment", "target_type": "role",
        "target_id": str(student_role_id), "assigned": "yes",
    })


def test_admin_can_delegate_lower_role_permissions_without_gaining_them(portal_app):
    app, accounts = portal_app
    admin = app.test_client()
    login(admin, app, accounts, "Admin", "Alex")
    with app.app_context():
        admin_id = accounts["Admin", "Alex"][0]
        assert "support_requests.view_own" not in get_effective_permissions(admin_id)
        assert "support_requests.view_assigned" not in get_effective_permissions(admin_id)
        assert "system.security.manage" not in get_effective_permissions(admin_id)

    student_group = admin.post("/settings/access-groups/new", data={
        "name": "Student own requests",
        "description": "Allow students to view their own requests.",
        "permissions": ["support_requests.view_own"],
    }, follow_redirects=True)
    staff_group = admin.post("/settings/access-groups/new", data={
        "name": "Staff assigned requests",
        "description": "Allow staff to view assigned requests.",
        "permissions": ["support_requests.view_assigned"],
    })
    assert student_group.status_code == 200
    assert staff_group.status_code == 302
    with app.app_context():
        student_bundle = db.session.scalar(select(AccessGroup).where(AccessGroup.name == "Student own requests"))
        staff_bundle = db.session.scalar(select(AccessGroup).where(AccessGroup.name == "Staff assigned requests"))
        student_role = db.session.scalar(select(Role).where(Role.name == "Student"))
        staff_role = db.session.scalar(select(Role).where(Role.name == "Staff"))
        student_id, staff_id = accounts["Student", "Taylor"][0], accounts["Staff", "Robin"][0]
        assert {row.permission.name for row in student_bundle.permissions} == {"support_requests.view_own"}
        assert {row.permission.name for row in staff_bundle.permissions} == {"support_requests.view_assigned"}

    assert admin.post(f"/settings/access-groups/{student_bundle.id}", data={
        "action": "assignment", "target_type": "role",
        "target_id": str(student_role.id), "assigned": "yes",
    }).status_code == 302
    assert admin.post(f"/settings/access-groups/{staff_bundle.id}", data={
        "action": "assignment", "target_type": "role",
        "target_id": str(staff_role.id), "assigned": "yes",
    }).status_code == 302
    with app.app_context():
        assert "support_requests.view_own" in get_effective_permissions(student_id)
        assert "support_requests.view_assigned" in get_effective_permissions(staff_id)
        assert "support_requests.view_own" not in get_effective_permissions(admin_id)
        assert "support_requests.view_assigned" not in get_effective_permissions(admin_id)


def test_admin_cannot_grant_superadmin_permission_or_exceed_delegation(portal_app):
    app, accounts = portal_app
    admin = app.test_client()
    login(admin, app, accounts, "Admin", "Alex")
    response = admin.post("/settings/access-groups/new", data={
        "name": "System security override",
        "description": "This grant is reserved for Superadmin.",
        "permissions": ["system.security.manage"],
    }, follow_redirects=True)
    assert response.status_code == 200
    assert b"beyond your delegated authority" in response.data
    with app.app_context():
        assert db.session.scalar(select(AccessGroup.id).where(
            AccessGroup.name == "System security override"
        )) is None

    unknown = admin.post("/settings/access-groups/new", data={
        "name": "Uncatalogued system action",
        "description": "Unknown permission identifiers fail closed.",
        "permissions": ["superadmin.system_configure"],
    }, follow_redirects=True)
    assert unknown.status_code == 200
    assert b"unknown permission" in unknown.data


def test_superadmin_can_manage_system_security_access_group(portal_app):
    app, accounts = portal_app
    superadmin = app.test_client()
    login(superadmin, app, accounts, "Superadmin", "Sam")
    created = superadmin.post("/settings/access-groups/new", data={
        "name": "Security operations",
        "description": "A Superadmin-only system permission bundle.",
        "permissions": ["system.security.manage"],
    })
    assert created.status_code == 302
    with app.app_context():
        group = db.session.scalar(select(AccessGroup).where(
            AccessGroup.name == "Security operations"
        ))
        assert {row.permission.name for row in group.permissions} == {"system.security.manage"}


def test_multiple_user_groups_add_permissions_and_remove_independently(portal_app):
    app, accounts = portal_app
    student_id = accounts["Student", "Taylor"][0]
    admin_id = accounts["Admin", "Alex"][0]
    with app.app_context():
        student_role = db.session.scalar(select(Role).where(Role.name == "Student"))
        default_assignment = db.session.scalar(
            select(RoleAccessGroup)
            .join(AccessGroup, AccessGroup.id == RoleAccessGroup.access_group_id)
            .where(
                RoleAccessGroup.role_id == student_role.id,
                AccessGroup.name == "Student Self Service",
            )
        )
        # A small role bundle makes each user-group contribution observable;
        # retaining submit here verifies that per-user grants stay additive.
        db.session.delete(default_assignment)
        baseline = AccessGroup(name="Test student baseline", description="")
        visibility = AccessGroup(name="Test own-request visibility", description="")
        module = AccessGroup(name="Test support module", description="")
        db.session.add_all([baseline, visibility, module])
        db.session.flush()
        permission_ids = {
            row.name: row.id
            for row in db.session.scalars(
                select(Permission).where(Permission.name.in_([
                    "profile.view", "support_requests.submit",
                    "support_requests.view_own", "support_requests.module",
                ]))
            ).all()
        }
        db.session.add_all([
            RoleAccessGroup(role_id=student_role.id, access_group_id=baseline.id),
            AccessGroupPermission(access_group_id=baseline.id, permission_id=permission_ids["profile.view"]),
            AccessGroupPermission(access_group_id=baseline.id, permission_id=permission_ids["support_requests.submit"]),
            AccessGroupPermission(access_group_id=visibility.id, permission_id=permission_ids["support_requests.view_own"]),
            AccessGroupPermission(access_group_id=module.id, permission_id=permission_ids["support_requests.module"]),
        ])
        db.session.commit()
        visibility_id, module_id = visibility.id, module.id
        actor = db.session.get(User, admin_id)
        set_group_assignment(actor, visibility_id, "user", student_id, True)
        set_group_assignment(actor, module_id, "user", student_id, True)

        combined = get_effective_permissions(student_id)
        assert {
            "profile.view", "support_requests.submit",
            "support_requests.view_own", "support_requests.module",
        } <= combined

        # Removing one assignment must leave the role bundle and other user
        # group intact, rather than replacing the account's entire grant set.
        set_group_assignment(actor, visibility_id, "user", student_id, False)
        remaining = get_effective_permissions(student_id)
        assert "support_requests.submit" in remaining
        assert "support_requests.module" in remaining
        assert "support_requests.view_own" not in remaining


def test_role_ceiling_prevents_an_access_group_privilege_escalation(portal_app):
    app, accounts = portal_app
    student_id = accounts["Student", "Taylor"][0]
    with app.app_context():
        student_role = db.session.scalar(select(Role).where(Role.name == "Student"))
        group = AccessGroup(name="Unsafe test bundle", description="Adversarial test")
        permission = db.session.scalar(select(Permission).where(Permission.name == "system_users.delete"))
        db.session.add(group)
        db.session.flush()
        db.session.add_all([
            AccessGroupPermission(access_group_id=group.id, permission_id=permission.id),
            UserAccessGroup(user_id=student_id, access_group_id=group.id),
        ])
        db.session.commit()
        # Direct database tampering cannot override the Student role ceiling.
        effective = get_effective_permissions(student_id)
        assert "system_users.delete" not in effective
        assert "support_requests.submit" in effective

        actor = db.session.get(User, accounts["Admin", "Alex"][0])
        group.enabled = True
        with pytest.raises(AccessGroupError, match="beyond the selected role"):
            set_group_assignment(actor, group.id, "role", student_role.id, True)


def test_student_submission_owner_idor_and_staff_assignment_workflow(portal_app):
    # A forged case ID must never expose another student's support details.
    app, accounts = portal_app
    student = app.test_client()
    login(student, app, accounts, "Student", "Taylor")
    submitted = student.post("/support-requests/new", data={
        "support_type": "wellbeing",
        "details": "I would like to speak with someone about support options.",
    })
    assert submitted.status_code == 302
    with app.app_context():
        record = db.session.scalar(select(SupportRequest))
        request_id = record.id
        student_id = record.student_id
        assert record.status == "Active"
        assert record.history[0].new_status == "Active"

    assert student.get(f"/support-requests/{request_id}").status_code == 200
    other_student = app.test_client()
    login(other_student, app, accounts, "Student", "Jordan")
    assert other_student.get(f"/support-requests/{request_id}").status_code == 404
    assert other_student.post(f"/support-requests/{request_id}/comment", data={"comment": "IDOR"}).status_code == 403

    staff_id = accounts["Staff", "Robin"][0]
    admin = app.test_client()
    login(admin, app, accounts, "Admin", "Alex")
    staff_page = admin.get("/support-requests")
    assert b"taylor.student" in staff_page.data
    assert admin.post(f"/support-requests/{request_id}/assign", data={"staff_user_id": staff_id}).status_code == 302

    staff = app.test_client()
    login(staff, app, accounts, "Staff", "Robin")
    assert staff.get(f"/support-requests/{request_id}").status_code == 200
    assert staff.post(f"/support-requests/{request_id}/comment", data={"comment": "We can arrange a confidential conversation."}).status_code == 302
    changed = staff.post(f"/support-requests/{request_id}/status", data={
        "status": "In Progress", "comment": "Contacting the student to arrange support.",
    })
    assert changed.status_code == 302
    with app.app_context():
        record = db.session.get(SupportRequest, request_id)
        assert record.assigned_staff_id == staff_id
        assert record.status == "In Progress"
        assert db.session.query(SupportRequestComment).filter_by(support_request_id=request_id).count() == 1
        history = db.session.query(SupportRequestStatusHistory).filter_by(
            support_request_id=request_id, new_status="In Progress",
        ).one()
        assert history.actor_user_id == staff_id
        assert history.comment == "Contacting the student to arrange support."

    # The owner can read staff comments on their own case, but not another case.
    client = app.test_client()
    login(client, app, accounts, "Student", "Taylor")
    detail = client.get(f"/support-requests/{request_id}")
    assert b"confidential conversation" in detail.data
    assert detail.headers["Cache-Control"] == "no-store, no-cache, private"
    request_list = client.get("/support-requests?status=Active")
    assert b"<dialog" in request_list.data
    assert b"Search" in request_list.data and b"Cancel" in request_list.data
    assert b"No Records Found" in request_list.data
    assert b"In Progress" in client.get("/support-requests?status=In%20Progress").data


def test_unassigned_staff_cannot_access_or_change_request(portal_app):
    # Staff authority follows assignment, so a valid Staff login is insufficient.
    app, accounts = portal_app
    with app.app_context():
        record = SupportRequest(
            student_id=accounts["Student", "Taylor"][0],
            support_type="academic",
            details="A sufficiently long request description for the test case.",
        )
        db.session.add(record)
        db.session.flush()
        db.session.add(SupportRequestStatusHistory(
            support_request_id=record.id,
            actor_user_id=record.student_id,
            new_status="Active",
            comment="Request submitted by the student.",
        ))
        db.session.commit()
        request_id = record.id
    staff = app.test_client()
    login(staff, app, accounts, "Staff", "Robin")
    assert staff.get(f"/support-requests/{request_id}").status_code == 404
    assert staff.post(f"/support-requests/{request_id}/status", data={
        "status": "Closed", "comment": "Unauthorised status attempt.",
    }).status_code == 404


def test_dashboard_filters_use_the_same_role_scoped_case_query(portal_app):
    app, accounts = portal_app
    with app.app_context():
        requests = []
        for index in range(12):
            requests.append(SupportRequest(
                student_id=accounts["Student", "Taylor"][0],
                support_type="academic",
                details=f"Dashboard visibility test request {index}.",
                status="Active",
            ))
        other_student_request = SupportRequest(
            student_id=accounts["Student", "Jordan"][0],
            support_type="wellbeing",
            details="This request belongs to a different student account.",
            status="Resolved",
        )
        db.session.add_all([*requests, other_student_request])
        db.session.commit()
        hidden_id = other_student_request.id

    admin = app.test_client()
    login(admin, app, accounts, "Admin", "Alex")
    combined = admin.get("/dashboard?total_support=10&support_status=Active")
    assert combined.status_code == 200
    assert b"12 accessible support requests match your filters" in combined.data
    assert combined.data.count(b"Request #") == 10

    status_only = admin.get("/dashboard?support_status=Resolved")
    assert b"1 accessible support request match your filters" in status_only.data
    size_only = admin.get("/dashboard?total_support=10")
    assert b"13 accessible support requests match your filters" in size_only.data
    assert size_only.data.count(b"Request #") == 10

    student = app.test_client()
    login(student, app, accounts, "Student", "Taylor")
    own_requests = student.get("/dashboard")
    assert b"12 accessible support requests match your filters" in own_requests.data
    assert f"Request #{hidden_id}".encode() not in own_requests.data


def test_system_user_filters_are_server_rendered_in_a_modal(portal_app):
    app, accounts = portal_app
    admin = app.test_client()
    login(admin, app, accounts, "Admin", "Alex")
    page = admin.get("/users?q=TaYlOr&status=ACTIVE")
    assert page.status_code == 200
    assert b"<dialog" in page.data
    assert b"name=\"q\"" in page.data
    assert b"name=\"status\"" in page.data
    assert b"Search" in page.data and b"Cancel" in page.data
    assert b"taylor.student" in page.data
    assert b"jordan.student" not in page.data


def test_only_students_can_open_or_submit_support_requests(portal_app):
    app, accounts = portal_app
    for role, first_name in (("Staff", "Robin"), ("Admin", "Alex"), ("Superadmin", "Sam")):
        client = app.test_client()
        login(client, app, accounts, role, first_name)
        listing = client.get("/support-requests")
        assert b"New request" not in listing.data
        assert client.get("/support-requests/new").status_code == 403
        assert client.post("/support-requests/new", data={
            "support_type": "academic",
            "details": "A forged request from a non-student role.",
        }).status_code == 403

    student = app.test_client()
    login(student, app, accounts, "Student", "Taylor")
    assert b"New request" in student.get("/support-requests").data
    assert student.get("/support-requests/new").status_code == 200


def test_role_module_settings_are_delegated_and_enforced_server_side(portal_app):
    app, accounts = portal_app
    admin = app.test_client()
    login(admin, app, accounts, "Admin", "Alex")
    page = admin.get("/settings/manage")
    assert page.status_code == 200
    assert b"Staff" in page.data and b"Student" in page.data
    assert b"Superadmin" not in page.data and b"Admin</h2>" not in page.data
    with app.app_context():
        student_role_id = db.session.scalar(select(Role.id).where(Role.name == "Student"))
        admin_role_id = db.session.scalar(select(Role.id).where(Role.name == "Admin"))

    disabled = admin.post("/settings/manage", data={
        "role_id": str(student_role_id),
        "module_key": "support_requests",
    })
    assert disabled.status_code == 302
    with app.app_context():
        assert "support_requests.module" not in get_effective_permissions(accounts["Student", "Taylor"][0])
        event = db.session.scalar(select(AuditLog).where(
            AuditLog.action == "ROLE_MODULE_ACCESS_DISABLED",
            AuditLog.target_id == f"{student_role_id}:support_requests",
        ))
        assert event is not None

    student = app.test_client()
    login(student, app, accounts, "Student", "Taylor")
    assert student.get("/support-requests").status_code == 403

    # Admin's authority is limited to the two lower roles even when a role ID is forged.
    rejected = admin.post("/settings/manage", data={
        "role_id": str(admin_role_id), "module_key": "system_users", "enabled": "yes",
    }, follow_redirects=True)
    assert b"Admins may only configure Staff and Student" in rejected.data

    restored = admin.post("/settings/manage", data={
        "role_id": str(student_role_id),
        "module_key": "support_requests",
        "enabled": "yes",
    })
    assert restored.status_code == 302
    with app.app_context():
        assert "support_requests.module" in get_effective_permissions(accounts["Student", "Taylor"][0])


def test_settings_sidebar_and_direct_access_are_limited_to_administrators(portal_app):
    app, accounts = portal_app
    for role, first_name in (("Staff", "Robin"), ("Student", "Taylor")):
        client = app.test_client()
        login(client, app, accounts, role, first_name)
        page = client.get("/profile")
        assert b">Settings</a>" not in page.data
        assert client.get("/settings/manage").status_code == 403


def test_superadmin_manages_all_roles_but_cannot_disable_recovery_access(portal_app):
    app, accounts = portal_app
    superadmin = app.test_client()
    login(superadmin, app, accounts, "Superadmin", "Sam")
    page = superadmin.get("/settings/manage")
    assert page.status_code == 200
    assert all(role.encode() in page.data for role in ("Admin", "Staff", "Student", "Superadmin"))
    with app.app_context():
        superadmin_role_id = db.session.scalar(select(Role.id).where(Role.name == "Superadmin"))

    blocked = superadmin.post("/settings/manage", data={
        "role_id": str(superadmin_role_id), "module_key": "settings",
    }, follow_redirects=True)
    assert b"Superadmin recovery access must remain enabled" in blocked.data
    with app.app_context():
        permissions = get_effective_permissions(accounts["Superadmin", "Sam"][0])
        assert {"settings.manage_role_access", "system.security.manage"} <= permissions
        assert db.session.scalar(select(AuditLog.id).where(
            AuditLog.action == "ROLE_MODULE_ACCESS_DISABLED",
            AuditLog.target_id == f"{superadmin_role_id}:settings",
        )) is None


def test_existing_account_filter_uses_display_name_and_has_no_contact_field(portal_app):
    app, accounts = portal_app
    admin = app.test_client()
    login(admin, app, accounts, "Admin", "Alex")
    page = admin.get("/invitations/manage?account_q=TaYlOr&account_status=ACTIVE")
    assert page.status_code == 200
    assert b"taylor.student" in page.data
    assert b"jordan.student" not in page.data
    assert b"contact_number" not in page.data
    assert b"Contact number" not in page.data
    assert b"Search and filter existing accounts" in page.data
