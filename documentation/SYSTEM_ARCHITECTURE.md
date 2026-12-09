# System Architecture

## 1. Introduction

Support LTU is a Flask-based Student Support Management System designed to support the management of student support requests, communication, resources and administrative activities at Leeds Trinity University.

The system will provide a centralised platform for Students, Staff, Admin and Superadmin users while protecting confidential information through authentication, role-based access control, secure data storage and controlled access to system functions.

The architecture is designed to be modular, maintainable, secure and extensible. Individual components will be developed incrementally so that future changes can be introduced without requiring major restructuring.

This document describes the intended system architecture. It distinguishes the initial application foundation from features that remain planned for implementation.

## 2. Architectural Approach

The application will use a modular Flask architecture supported by clear separation of responsibilities.

The main architectural principles are:

- Separation of presentation, application logic and data access.
- Modular development using Flask Blueprints.
- Reusable business logic through service components.
- Centralised authentication and authorisation.
- Separation of confidential operational data from general content.
- Secure handling of personal information and authentication credentials.
- Controlled database access through dedicated data-access components.
- Automated testing and database migrations.
- Configurable security and application settings.

The architecture should avoid placing database queries, authentication rules and business logic directly inside route handlers.

## 3. High-Level System Architecture

The system will consist of the following logical layers:

### 3.1 Presentation Layer

The presentation layer provides the user interface through which users interact with Support LTU.

Technologies:

- HTML
- CSS
- JavaScript
- Bootstrap 5
- Jinja2 templates

Responsibilities:

- Login and account activation pages.
- Password recovery pages.
- Role-specific dashboards.
- Student support request interfaces.
- Staff support management interfaces.
- Administrative interfaces.
- Knowledge-base and resource pages.
- Notifications and announcements.

The presentation layer will display only information and actions permitted for the authenticated user.

Hiding an interface element does not constitute security enforcement. All access restrictions must also be checked on the server.

### 3.2 Application Layer

The application layer manages incoming requests and coordinates the relevant application components.

It will use Flask Blueprints to separate application modules.

Planned modules include:

- Authentication.
- User management.
- Role and permission management.
- Student management.
- Staff management.
- Support case management.
- Communication and notes.
- Notifications.
- Announcements.
- Knowledge base and resources.
- Administration.
- Audit and security monitoring.

Route handlers should validate incoming requests, apply relevant access controls and delegate business operations to service components.

### 3.3 Business Logic Layer

The business logic layer contains the application's core rules and workflows.

Planned service components include:

- Authentication service.
- Account invitation and activation service.
- Password recovery service.
- Email encryption service.
- Role and permission service.
- Student and staff management service.
- Support case service.
- Notification service.
- Audit logging service.
- File management service.
- Cache management service.

Services will coordinate business operations and apply validation and security requirements independently of the user interface.

### 3.4 Data Access Layer

The data access layer manages communication between application services and the underlying storage systems.

It will provide separate access components for:

- SQLite through Flask-SQLAlchemy.
- MongoDB through PyMongo.
- File storage.
- Persistent cache storage.

The separation of data access responsibilities will reduce direct database dependencies within business logic and make future changes easier to manage.

### 3.5 Data Storage Layer

The storage layer consists of the databases and supporting storage mechanisms.

**SQLite – Primary operational database**

Stores:

- User accounts and profiles.
- Encrypted email addresses and lookup hashes.
- Password hashes.
- Roles and permissions.
- Invitations and activation records.
- Password-reset records.
- MFA settings and recovery codes.
- Server-side session records.
- Support cases and confidential information.
- Case messages, notes and assignments.
- File metadata.
- Audit logs.
- Notifications and delivery records.
- Privacy acknowledgements and consent records.
- System settings.

SQLite will be the authoritative source for operational and confidential application data.

**MongoDB – Content database**

Stores:

- Knowledge-base articles.
- General student resources.
- FAQs.
- Public announcements.
- Notification templates.
- Help content.
- Content categories.
- Content revision information.

MongoDB will not store passwords, authentication secrets, confidential support-case descriptions, private staff notes or authoritative audit records.

**File storage**

Uploaded files will be stored separately from both databases.

SQLite will maintain file metadata and secure storage references. File access will be controlled through application-level authorisation.

**Persistent cache**

A separate persistent caching mechanism will maintain selected support-request information for read-only fallback access when the primary database is unavailable.

The cache will not replace the authoritative SQLite database.

## 4. Authentication and Account Lifecycle Architecture

Authentication will be centralised so that all protected modules use the same account and session controls.

### 4.1 Account Creation

- Public self-registration will not be available.
- Admin users will create Student and Staff accounts and assign their roles.
- The initial Superadmin account will be provisioned through a restricted setup process.
- Newly created Student and Staff accounts will initially have the `INVITED` status.

### 4.2 Invitation and Account Activation Workflow

The account activation process will follow this sequence:

1. An administrator creates a Student or Staff account and assigns the appropriate role.
2. The system generates a cryptographically secure invitation token.
3. Only a hash of the invitation token is stored in SQLite.
4. The invitation link is sent to the registered email address.
5. The invited user opens the link.
6. The system validates the invitation token, expiry and usage status.
7. A valid invitation directs the user to the email OTP verification page.
8. The system generates a six-digit OTP and sends it to the registered email address.
9. The user enters the OTP.
10. After successful verification, the system generates a short-lived, single-use activation authorisation.
11. The user is redirected to the password setup page.
12. The user creates and confirms a password.
13. The user acknowledges the applicable privacy notice.
14. The system stores the Argon2id password hash, records the privacy acknowledgement, consumes the invitation and activation authorisation, records email verification and changes the account status to `ACTIVE`.
15. The user is redirected to the login page.

The activation authorisation is required to complete password setup. An invitation link alone must not provide access to the password creation process.

Expired invitations will direct users to an invitation-expired page where they can request a replacement. Invalid, consumed or invalidated invitations will be rejected.

Invitation renewal will be available through student self-service and authorised administrative actions. Shared rate limits will apply across both routes.

The invitation and OTP verification process confirms access to the registered email mailbox. It does not independently verify university identity or enrolment.

### 4.3 Login Workflow

1. User submits their registered email address and password.
2. The system identifies the account using the email lookup hash.
3. The stored password hash is verified using Argon2id.
4. The system checks account status and applicable security restrictions.
5. If MFA is required or enabled, the user completes the additional verification step.
6. On successful authentication, the system creates a secure server-side session.
7. The user is redirected to the appropriate role-based dashboard.

The system will apply account lockout, rate limiting and security monitoring to authentication requests.

### 4.4 Password Recovery

Password recovery will use a separate registered-email OTP workflow.

1. User requests a password reset.
2. The system generates and sends a single-use OTP.
3. The user verifies the OTP.
4. The user creates a new password.
5. The system stores the new Argon2id password hash.
6. Existing authenticated sessions are revoked.
7. The password-reset event is recorded and the account owner is notified.

Password-reset OTPs and activation OTPs will use separate records and verification logic. An OTP issued for one purpose must never authorise the other process.

### 4.5 Account Status Management

The system will use the following account statuses:

| Status | Meaning |
|---|---|
| `INVITED` | Account created but activation not completed |
| `ACTIVE` | Account activated and permitted to authenticate |
| `LOCKED` | Temporarily locked following repeated failed login attempts |
| `DISABLED` | Restricted by an authorised administrator |
| `DEACTIVATED` | Account closed or no longer active |

Temporary lockout will expire automatically according to the configured lockout period.

An administratively disabled account will remain unable to authenticate until an authorised administrator re-enables it.

## 5. Authorisation and Role-Based Access Control

Support LTU will use Role-Based Access Control (RBAC).

The four roles are:

- Student.
- Staff.
- Admin.
- Superadmin.

Permissions will be defined centrally and checked on the server side.

The system will apply the principle of least privilege. A user must not gain access to another user's information simply by changing a URL, request parameter or record identifier.

Superadmin will have the highest administrative privileges for system management. Access to confidential student case information will remain purpose-based, explicitly authorised and audited.

Changes to roles, permissions and privileged account settings will trigger appropriate security checks, audit events and notifications.

## 6. Session and Security Architecture

The application will use server-side session management and will not use refresh tokens in the initial implementation.

Session controls will include:

- Secure session-cookie configuration.
- HttpOnly cookies.
- Secure cookies in HTTPS deployments.
- SameSite protection.
- CSRF protection.
- Session identifier regeneration after login.
- Role-based idle timeouts.
- An eight-hour proposed absolute session lifetime.
- Concurrent session limits.
- Centralised session revocation.

Proposed idle timeouts:

| Role | Idle timeout |
|---|---:|
| Student | 30 minutes |
| Staff | 15 minutes |
| Admin | 10 minutes |
| Superadmin | 10 minutes |

Proposed concurrent session limits:

| Role | Maximum active sessions |
|---|---:|
| Student | 3 |
| Staff | 2 |
| Admin | 1 |
| Superadmin | 1 |

Sessions must be revoked after logout, password reset, account disabling or deactivation, role changes, MFA reset and other relevant security events.

MFA will be mandatory for Staff, Admin and Superadmin. Students may enable it voluntarily.

The initial MFA implementation will use TOTP-compatible authenticator applications with securely stored recovery codes.

## 7. Email Encryption and Secret Management

Email addresses will be encrypted at rest using AES-256-GCM.

A separate HMAC-SHA256 lookup hash will support email lookup and uniqueness checks without storing plaintext email addresses.

The encryption and HMAC keys must be separate and must not be stored in the database or committed to source control.

Application secrets will be loaded from environment-based configuration during local development. Production deployment should use an appropriate secrets-management solution.

Passwords will be stored using Argon2id password hashing.

Invitation tokens, OTPs, activation authorisations and MFA recovery codes will be stored as secure hashes where applicable. TOTP secrets will be encrypted at rest.

## 8. Caching and Availability Architecture

The system will include a persistent, read-only fallback cache for selected support-request information.

The purpose of this cache is to allow authorised users to view the most recent successfully retrieved snapshot when the primary SQLite database is temporarily unavailable.

### 8.1 Cache Refresh

- Selected support-request information will be retrieved from SQLite.
- A successful refresh will update the cached snapshot once per day.
- The snapshot will contain only the approved fields required for fallback viewing.
- The cache will record the last successful refresh timestamp.
- If a refresh fails, the previous successful snapshot will be retained.

### 8.2 Database Unavailability

If SQLite becomes unavailable:

- The application may display the last successful cached snapshot.
- Access must remain subject to the user's role and permissions.
- The interface must identify cached information as potentially outdated.
- The last successful refresh timestamp must be displayed.
- The cache must not be treated as the authoritative source of current case information.
- New or modified records will not initially be accepted through the fallback cache.

### 8.3 Data Integrity

The cache will be read-only in the initial implementation.

It must never overwrite live SQLite records with stale information.

The cache technology and storage mechanism will be selected during implementation based on deployment and security requirements.

## 9. Notifications and Audit Logging

The system will maintain separate mechanisms for audit logging and notifications.

### 9.1 Audit Logging

Security-relevant and administrative actions will be recorded in SQLite.

Audit events may include:

- Authentication successes and failures.
- Account creation and activation.
- Invitation generation, renewal and invalidation.
- OTP generation, resend and verification outcomes.
- Password changes and resets.
- Account lockouts and administrative disabling.
- Role and permission changes.
- MFA configuration changes.
- Session revocation.
- Access to sensitive administrative functions.
- Important support-case access and modifications.

Audit records will include relevant actor, action, target, timestamp and outcome information.

Raw passwords, OTPs, invitation tokens and activation authorisations must never be recorded.

### 9.2 Notifications

Notifications will be generated for relevant user and security events.

Examples include:

- Account invitations.
- Successful account activation.
- Password resets.
- Suspicious login activity.
- Account lockouts.
Administrative account changes.

Role and permission changes.

Support-case assignments and status updates.

Relevant announcements.

Email notifications must not disclose confidential support-case descriptions, private notes or authentication secrets.

Notification delivery will be tracked separately from the authoritative audit record. Failed deliveries may be retried through a controlled process.

10. File Management Architecture

Uploaded files will be stored separately from SQLite and MongoDB.

The application will validate files before accepting them.

Planned controls include:

Permitted file-type validation.

File-size limits.

Secure internal storage identifiers.

Storage outside the public web directory.

Access checks before file retrieval.

Association with the relevant support case and uploader.

Controlled deletion and retention.

SQLite will store the metadata needed to identify, manage and authorise access to each file.

11. Technology Stack

The planned technology stack is:

Component

Technology

Backend framework

Flask

Programming language

Python 3.12

Relational database

SQLite

ORM

Flask-SQLAlchemy

Database migrations

Flask-Migrate / Alembic

Document database

MongoDB

MongoDB integration

PyMongo

Authentication support

Flask-Login

Server-side sessions

Flask-Session

Form handling and CSRF

Flask-WTF

Rate limiting

Flask-Limiter

Password hashing

Argon2id through argon2-cffi

Encryption

AES-256-GCM through cryptography

Email lookup

HMAC-SHA256

Frontend

HTML, CSS, JavaScript

UI framework

Bootstrap 5

Templates

Jinja2

Testing

pytest

Version control

Git and GitHub

Additional infrastructure components, such as the persistent cache backend, production session store and email delivery provider, will be selected when their deployment requirements are established.

12. Project Structure

The application will follow a modular project structure.

Planned structure:

Support-LTU/
│
├── app/
│   ├── models/
│   ├── routes/
│   ├── services/
│   ├── repositories/
│   ├── templates/
│   ├── static/
│   ├── utils/
│   ├── extensions.py
│   └── __init__.py
│
├── documentation/
│
├── instance/
│
├── migrations/
│
├── tests/
│
├── config.py
├── requirements.txt
├── run.py
├── .env
├── .env.example
└── .gitignore

The exact structure may evolve as modules are implemented.

Responsibilities:

models/: SQLAlchemy models and database entities.

routes/: Flask Blueprint route handlers.

services/: Business logic and application workflows.

repositories/: Database access and data retrieval operations.

templates/: Jinja2 HTML templates.

static/: CSS, JavaScript and static assets.

utils/: Shared helper functions and security utilities.

extensions.py: Initialisation of Flask extensions.

migrations/: Database schema migration files.

tests/: Automated tests.

documentation/: Project, architecture, security and development documentation.

13. Testing Architecture

Automated tests will be used to verify individual components and their interactions.

Planned testing areas include:

Application creation and configuration.

Database connectivity and model relationships.

Authentication and password hashing.

Invitation and account activation.

OTP expiry, attempt limits and single-use behaviour.

Password recovery.

Role and permission enforcement.

Account lockout.

Session creation and revocation.

MFA configuration and verification.

Email encryption and lookup.

Support-case access restrictions.

File upload and retrieval controls.

Audit logging.

Notification processing.

Cache refresh and stale-data handling.

Security-related tests must verify both authorised and unauthorised scenarios.

The application must not be considered production-ready merely because individual unit tests pass. Integration, security and deployment testing will also be required.

14. Development and Deployment Considerations

Development will follow an incremental, module-based approach.

Each module will be implemented, tested and documented before moving to the next major stage.

Database schema changes will be managed through migrations.

Sensitive configuration values, local databases, virtual environments and confidential test data must not be committed to GitHub.

The Flask development server will be used only for local development. Production deployment will require a suitable production WSGI server and secure infrastructure configuration.

Production deployment must also establish:

HTTPS.

Secure secret management.

Persistent session storage.

Appropriate rate-limit storage.

Protected database and file backups.

Monitoring and error handling.

Data-retention procedures.

Recovery and maintenance procedures.

15. Current Implementation Status

The following foundation components have been implemented:

Flask application factory.

Initial Flask application configuration.

SQLAlchemy extension initialisation.

SQLite connection configuration.

Environment-based secret configuration.

Application entry point.

Initial automated application tests.

Initial project documentation.

The following architectural components are designed but have not yet been fully implemented:

Authentication and account activation.

Password hashing and recovery.

Email encryption.

Role-based access control.

MFA.

Server-side session enforcement and concurrent session control.

User and support-case management.

MongoDB integration.

File management.

Audit logging and notifications.

Persistent fallback caching.

Production deployment infrastructure.

## Database Migration Management

Flask-Migrate, built on Alembic, is integrated into the Flask
application factory.

The migration extension is initialised using the shared SQLAlchemy
database instance.

Database schema changes are generated as migration scripts and
stored in the repository under `migrations/versions/`.

This provides version-controlled schema evolution and allows
database changes to be reviewed before application.

The initial database migration was successfully generated and
applied on 9 December 2026.
The architecture will be refined as implementation and testing reveal additional requirements. Any changes must be reflected in the relevant project documentation.