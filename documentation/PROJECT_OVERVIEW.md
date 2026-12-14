
# Support LTU – Project Overview

## 1. Project Introduction

Support LTU is a Student Support Management System being developed for Leeds Trinity University.

The system aims to provide a central platform for students and university staff to manage student support requests, communication, and related administrative activities.

## 2. Project Objectives

- Provide a structured platform for student support requests.
- Allow authorised staff to manage and respond to support cases.
- Provide role-based access for different user types.
- Maintain appropriate records of support-related activities.
- Protect confidential student information.
- Improve visibility and coordination of support activities.

## 3. User Roles

The system is planned to support four user roles:

1. Student
2. Staff
3. Admin
4. Superadmin

Each role will have permissions appropriate to its responsibilities.

## 4. Technology Stack

| Component | Technology |
|---|---|
| Backend | Python and Flask |
| Frontend | HTML, CSS and JavaScript |
| Relational database | SQLite |
| Document database | MongoDB |
| ORM | Flask-SQLAlchemy |
| Testing | Pytest |
| Version control | Git and GitHub |

## 5. Current Development Status

### Implemented

The current application includes:

- Flask application factory, environment-based configuration, CSRF protection and server-side sessions.
- Invitation-based account activation with hashed invitation and OTP credentials.
- Argon2id password verification, encrypted email storage and keyed email lookup.
- Required TOTP MFA for Staff, Admin and Superadmin, with encrypted secrets and replay prevention.
- Four fixed roles with server-side permission checks and permission-bounded Access Groups.
- Profile and role-scoped System Users pages, including audited soft deactivation.
- Student support request submission, staff assignment, comments visible to the request owner and authorised caseworkers, and status history.
- SQLite/Alembic schema management and automated tests for the implemented workflows.
- A local Mailpit Compose service for development email capture.
- A role-scoped dashboard summary, consistent email-prefix display names, and searchable account-management views.
- Modal server-side filters for System Users and Support Requests, with pagination retained.
- Audited module availability controls for fixed roles, enforced by the permission service as well as navigation.

### Remaining Planned Work

- Password reset and self-service MFA recovery.
- Role-specific session expiry, concurrent-session management and persistent shared rate-limit storage.
- Production email provider, HTTPS deployment, protected backups and operational monitoring.
- Additional modules such as file management, notifications, and the separately planned MongoDB content services.

### Development Approach

Implemented modules are documented and tested. Features still marked as planned are not represented as available portal functionality.

### Current access and portal behaviour — 14 December 2026

Support-request counts and rows use the same owner/assignment scope as the request routes. The dashboard can show only records available to the signed-in role and Access Groups. Module controls can remove a module from a role's existing access; they cannot extend the fixed role permission ceiling. Admin can manage Staff and Student module access, while Superadmin can manage all four fixed roles. Superadmin Settings and System Security recovery access cannot be disabled.

Account interfaces display the prefix of an `@leedstrinity.ac.uk` email address without changing the stored name fields. The invitation form no longer asks for a contact number; the database field remains for existing records and compatibility.
