# Support LTU – System Architecture

## 1. Architecture Overview

Support LTU follows a modular application architecture using Flask.

The application is designed to separate presentation, application logic, business operations, data access and data storage.

The architecture aims to provide maintainability, security, reliability and flexibility for future development.

## 2. High-Level Architecture

The intended system consists of the following layers:

1. **Presentation Layer:** HTML, CSS, JavaScript and Bootstrap 5.
2. **Application Layer:** Flask application, routes and Blueprints.
3. **Business Logic Layer:** Services responsible for application operations and business rules.
4. **Data Access Layer:** Repositories responsible for database operations.
5. **Data Storage Layer:** SQLite, MongoDB and secure file storage.
6. **Caching Layer:** A separate persistent fallback mechanism for previously retrieved support-request information.

## 3. Backend Architecture

The Flask backend uses the application factory pattern.

The `create_app()` function creates and configures the Flask application. This separates application configuration from application startup and supports automated testing.

Flask Blueprints will organise application functionality into separate modules.

The planned backend structure includes:

- `app/models/` – Database models.
- `app/routes/` – Application routes and Blueprints.
- `app/services/` – Business logic and application operations.
- `app/repositories/` – Database access operations.
- `app/templates/` – HTML templates.
- `app/static/` – CSS, JavaScript and static assets.

## 4. User Roles and Access Control

The system is designed around four roles:

### Student
- Submit and monitor support requests.
- Communicate with authorised support staff.
- Access relevant resources and announcements.

### Staff
- View and manage assigned support requests.
- Record appropriate case updates and internal notes.
- Communicate with students within their permissions.

### Admin
- Manage student and staff accounts.
- Assign roles and manage administrative activities.
- Monitor relevant operational information.

### Superadmin
- Manage system-wide administration and permissions.
- Manage administrative accounts and system settings.
- Perform authorised privileged operations.

Access to confidential student information will follow least-privilege principles. Administrative privileges will not automatically provide unrestricted access to confidential support-case content. Sensitive access will require appropriate authorisation and audit logging.

## 5. Database Architecture

The system will use two databases with separate responsibilities.

### 5.1 SQLite – Primary Operational Database

SQLite will store structured application records and confidential information, including:

- User accounts and authentication records.
- Student and staff details.
- Roles and permissions.
- Support cases and confidential case information.
- Case assignments, messages and internal notes.
- Invitation and password-reset records.
- Session and MFA records.
- Audit records.
- Notification events and delivery tracking.
- Privacy acknowledgements and relevant consent records.

Flask-SQLAlchemy will manage relational database operations.

### 5.2 MongoDB – Content Database

MongoDB will store suitable non-sensitive document-oriented content, including:

- Knowledge-base articles.
- General student resources.
- Frequently asked questions.
- Public and general announcements.
- Notification templates.
- Contextual help content.

Confidential student support information and private staff notes will not be stored in MongoDB.

### 5.3 Secure File Storage

Uploaded documents and attachments will be stored separately from the databases using an appropriately secured file-storage mechanism.

SQLite will maintain the associated metadata, ownership, storage references and access permissions.

## 6. Caching and Availability Architecture

The system will include a persistent fallback mechanism for previously retrieved support-request information.

The proposed design includes:

- SQLite remains the authoritative source of support-case information.
- A separate persistent cache stores an authorised snapshot of selected support-request data.
- The snapshot is refreshed once daily after a successful retrieval.
- If the primary database becomes unavailable, the application can display the last successfully retrieved snapshot where permitted.
- Failed refreshes will not overwrite the previous successful snapshot.
- Cached information will display its last-updated timestamp.
- Cached data will be read-only and will not overwrite newer live records.

The cache will require appropriate encryption and access controls because it may contain confidential student information.

The exact cache technology and deployment arrangement will be selected during implementation after considering the hosting environment and recovery requirements.

## 7. Security Architecture

Security will be integrated throughout the application.

The planned controls include:

- Argon2id password hashing.
- AES-256-GCM encryption for sensitive email addresses.
- Separate HMAC-SHA256 lookup hashes for email searches.
- Role-based access control and least-privilege permissions.
- Mandatory MFA for Staff, Admin and Superadmin, with optional MFA for Students.
- Secure invitation and password-reset processes.
- Server-side session management without refresh tokens.
- Role-based idle session expiry and an absolute session lifetime.
- Temporary account lockout and login rate limiting.
- CSRF protection.
- Secure cookie configuration and HTTPS in production.
- Session revocation after relevant security events.
- Audit logging of privileged and security-sensitive activities.
- Security-related email notifications without exposing confidential information.
- Secure file-upload and access controls.
- Protected encryption keys and appropriate backup procedures.

Detailed security requirements and implementation decisions will be maintained in `SECURITY_IMPLEMENTATION.md`.

## 8. Reliability and Data Protection

The application will follow these principles:

- Maintain a clear authoritative source for operational data.
- Protect confidential information in databases, caches and backups.
- Retain the last successful cached snapshot when refresh operations fail.
- Prevent stale information from overwriting current records.
- Record important administrative and security events.
- Use controlled database migrations when schemas change.
- Test backup restoration and recovery procedures.
- Apply appropriate data-retention and privacy requirements.

## 9. Architecture Principles

The system will follow these principles:

- Separation of concerns.
- Modular development.
- Least-privilege access.
- Secure handling of confidential information.
- Separation of business logic and data access.
- Reusable application components.
- Testability and maintainability.
- Clear database responsibilities.
- Resilience and controlled recovery from failures.
- Flexibility for future architectural changes.

## 10. Current Implementation Status
Implemented

Flask application factory.

Centralised application configuration.

Environment variable loading using python-dotenv.

Flask-SQLAlchemy extension initialisation.

SQLite database URI configuration.

Application entry point.

Initial automated application tests.

Planned

Flask Blueprints.

Service and repository layers.

SQLite models and database tables.

MongoDB integration.

Authentication and role-based authorisation.

MFA and secure session management.

Security and audit controls.

Support-case management.

Persistent caching and fallback functionality.

Secure file storage.

Frontend templates and user interfaces.
