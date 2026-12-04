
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
| Frontend | HTML, CSS, JavaScript, Bootstrap 5 |
| Relational database | SQLite |
| Document database | MongoDB |
| ORM | Flask-SQLAlchemy |
| Testing | Pytest |
| Version control | Git and GitHub |

## 5. Current Development Status

### Implemented

The initial project foundation has been established:

- Flask application factory structure.
- Application configuration through environment variables.
- Secret-key loading and validation.
- Flask-SQLAlchemy extension initialisation.
- SQLite database connection configuration.
- Development entry point.
- Initial automated tests covering application creation, secret-key configuration and database configuration.
- Git repository and project structure.

### Documented and Planned

The following designs and requirements have been documented but are not yet fully implemented:

- System architecture and application structure.
- SQLite and MongoDB data separation.
- Database design and proposed schemas.
- Role-Based Access Control and Superadmin permissions.
- Authentication, invitation onboarding and password recovery.
- Password hashing and email encryption.
- Multi-Factor Authentication.
- Session management, account lockout and concurrent-session controls.
- Audit logging and security notifications.
- Persistent daily cache snapshots and database-outage handling.
- Support-case management and other application modules.

### Development Approach

Development will proceed incrementally, with each module implemented, explained, tested and documented before moving to the next stage. Features will be considered complete only after their implementation and relevant tests have been verified.