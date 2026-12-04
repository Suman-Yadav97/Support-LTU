# Support LTU – Database Design

## 1. Introduction

Support LTU is designed to use SQLite and MongoDB for different data requirements.

SQLite will act as the primary operational database for structured and confidential application records. MongoDB will manage suitable non-sensitive document-oriented content.

A separate persistent caching mechanism will support limited read-only access to previously retrieved information when the primary database is unavailable.

Uploaded files will be stored separately from both databases.

## 2. SQLite – Primary Relational Database

SQLite will store structured application records, confidential information and operational data.

Flask-SQLAlchemy will be used to manage database models and operations.

### 2.1 Planned Tables

| Table | Purpose |
|---|---|
| users | User accounts, encrypted email references and password hashes. |
| student_profiles | Student-specific information. |
| staff_profiles | Staff details and responsibilities. |
| roles | Student, Staff, Admin and Superadmin roles. |
| permissions | Individual system permissions. |
| role_permissions | Relationships between roles and permissions. |
| invitations | Secure account invitation records. |
| login_attempts | Failed login attempts and temporary lockout information. |
| password_resets | Password-reset verification records. |
| user_sessions | Active session information and revocation status. |
| mfa_settings | MFA configuration and activation status. |
| recovery_codes | Hashed MFA recovery codes. |
| support_cases | Student support requests and confidential case information. |
| case_assignments | Staff assignments to support cases. |
| case_status_history | Historical support-case status changes. |
| case_messages | Student and staff communication. |
| case_notes | Confidential internal staff notes. |
| case_attachments | File metadata and secure storage references. |
| audit_logs | Important application and administrative activities. |
| notifications | Notification events and recipient information. |
| notification_deliveries | Delivery status, attempts and timestamps. |
| privacy_acknowledgements | Privacy notice versions and acknowledgement records. |
| consent_records | Separate optional consent records where applicable. |
| system_settings | Important operational and security settings. |

The final schema will be refined during implementation.

### 2.2 User Accounts and Roles

The application will support four distinct roles:

- Student
- Staff
- Admin
- Superadmin

Role assignments and permissions will be maintained through relational tables.

Superadmin will have system-wide administrative privileges, while access to confidential student case information will remain subject to appropriate authorisation and audit requirements.

The application will prevent accidental removal or disabling of the last active Superadmin.

### 2.3 Password Storage

Passwords will never be stored in plaintext or reversibly encrypted.

The application will use Argon2id password hashing. SQLite will store only the resulting password hash and relevant password-security metadata.

### 2.4 Sensitive Email Storage

Email addresses will be encrypted before storage using AES-256-GCM.

A separate HMAC-SHA256 lookup hash will be generated from the normalised email address to support equality and uniqueness checks.

Encryption and HMAC keys will be separate and stored outside the database and source repository.

Key versioning and controlled key rotation will be considered during implementation.

## 3. MongoDB – Document Database

MongoDB will store suitable non-sensitive content that benefits from flexible document structures.

### 3.1 Planned Collections

| Collection | Purpose |
|---|---|
| knowledge_base | General support articles and guidance. |
| resources | Student resources, university services and useful links. |
| announcements | General announcements and publication information. |
| faqs | Frequently asked questions and answers. |
| notification_templates | Reusable email and in-app notification templates. |
| help_content | Contextual guidance displayed throughout the application. |
| content_categories | Categories, tags and content groupings. |
| content_revisions | Previous versions of published content where required. |

### 3.2 MongoDB Data Restrictions

The following information will not be stored in MongoDB:

- Passwords and authentication credentials.
- Confidential student support-case descriptions.
- Private staff notes.
- Sensitive student–staff communications.
- MFA secrets and recovery credentials.
- Authoritative audit records.

These records will remain within the protected operational database or an appropriately secured storage system.

## 4. Persistent Caching and Data Availability

The system will include a persistent fallback mechanism for selected support-request information.

### 4.1 Caching Requirements

- SQLite remains the authoritative source.
- The cache stores a snapshot of selected authorised support-request information.
- The snapshot is refreshed once daily after a successful retrieval.
- The last successful snapshot is retained if a refresh fails.
- If SQLite becomes unavailable, authorised users may access the available cached information in read-only mode.
- The application will display the last successful refresh timestamp.
- Cached data must never overwrite newer live records.

### 4.2 Cache Security

Because cached information may contain confidential student data:

- Cached records must be protected through encryption and access controls.
- Access must follow the user's authorised role and case permissions.
- Cached information must not expose records to unauthorised users.
- Retention and deletion rules must be defined.
- Cache failure must not compromise the primary database.

The cache technology and storage location will be selected during implementation after evaluating deployment requirements.

### 4.3 Cache Limitations

The cache is a fallback for viewing previously retrieved information. It is not a replacement for SQLite.

Creating or updating support cases during a database outage will require a separate durable write-queue design. The initial implementation will not treat cached data as writable operational data.

## 5. Secure File Storage

Uploaded documents and images will be stored outside SQLite and MongoDB.

SQLite will maintain associated metadata, including:

- File identifier.
- Related support-case identifier.
- Uploading user.
- Original filename.
- Storage reference.
- File size and detected file type.
- Upload timestamp.
- Access and retention information.

The storage mechanism must enforce authorised access, file validation and appropriate protection against unauthorised downloads.

## 6. Database Separation and Responsibilities

### SQLite

- User accounts and profiles.
- Authentication and MFA records.
- Roles and permissions.
- Support cases and assignments.
- Messages and confidential notes.
- Case history and audit records.
- Notification tracking.
- Privacy and consent records.
- Security settings.

### MongoDB

- Knowledge-base articles.
- General student resources.
- FAQs.
- Announcements.
- Notification templates.
- Contextual help content.
- Content categories and revisions.

### Separate Storage

- Uploaded files and attachments.
- Persistent cached snapshots of selected support-request information.

The service and repository layers will manage access to these storage components.

## 7. Data Protection and Integrity

The database design will follow these principles:

- Store only information required for the system's purpose.
- Encrypt sensitive information at rest.
- Hash passwords using a secure password-hashing algorithm.
- Apply access controls to confidential records.
- Maintain appropriate audit records.
- Keep encryption keys outside databases and source control.
- Use controlled database migrations for schema changes.
- Maintain secure backups and test restoration.
- Apply suitable data-retention and deletion requirements.
- Prevent stale cached data from replacing authoritative records.

## 8. Implementation Status

### Implemented

- SQLite database URI configuration.
- Flask-SQLAlchemy extension initialisation.
- Application configuration for the database connection.

### Planned

- SQLAlchemy database models and tables.
- User, role and permission relationships.
- Support-case relationships.
- Authentication and MFA records.
- Email encryption and lookup hashing.
- MongoDB connection and collections.
- Secure file storage.
- Persistent caching and fallback functionality.
- Database migrations.
- Data integrity and recovery testing.
