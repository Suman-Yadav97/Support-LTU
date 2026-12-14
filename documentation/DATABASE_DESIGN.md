# Database Design

## 1. Purpose

This document defines the planned database structure for Support LTU, a Flask-based Student Support Management System for Leeds Trinity University.

The system will use two databases with separate responsibilities:

- **SQLite:** Primary operational database for user accounts, authentication, permissions, support cases, confidential information, audit records and other structured operational data.
- **MongoDB:** Database for non-sensitive, document-oriented content such as knowledge-base articles, general resources, FAQs and announcements.

Uploaded files will be stored separately from both databases. SQLite will maintain the associated file metadata and access references.

The design aims to protect confidential student information, maintain data integrity, support role-based access control and allow future changes without requiring major architectural restructuring.

This document describes the planned schema. Tables, collections, relationships and constraints will be implemented incrementally during development.

## 2. Database Architecture

### 2.1 SQLite – Primary Operational Database

SQLite will store structured and confidential application data, including:

- User accounts and account status.
- Encrypted email addresses and email lookup hashes.
- Student and staff profile information.
- Roles and permissions.
- Invitations and account activation records.
- Authentication and password-reset records.
- MFA configuration and recovery codes.
- Server-side session records.
- Support cases and case assignments.
- Case messages, notes and status history.
- File metadata and access information.
- Audit logs.
- Notification records and delivery tracking.
- Privacy notice acknowledgements and consent records.
- Application configuration and security settings.

SQLite will act as the authoritative source for these operational records.

### 2.2 MongoDB – Content Database

MongoDB will store non-sensitive content that benefits from a flexible document structure, including:

- Knowledge-base articles.
- General student resources.
- Public announcements.
- Frequently asked questions.
- Notification templates.
- Help content.
- Content categories.
- Content revision information.

MongoDB must not be used to store passwords, authentication secrets, confidential support-case descriptions, private staff notes or authoritative audit records.

### 2.3 File Storage

Uploaded files will be stored separately from the databases.

SQLite will store metadata and references required to manage and retrieve files securely.

Files must not be made publicly accessible by default. Access must be checked against the user's permissions and the associated support case.

### 2.4 Caching and Availability

The application will use a separate persistent caching mechanism for selected support-request information.

The cache will:

- Store a read-only snapshot of approved and authorised support-request information.
- Refresh once per day after successful retrieval from the primary database.
- Retain the last successful snapshot if a refresh fails.
- Display the last successful refresh timestamp.
- Remain subject to access controls and appropriate encryption.
- Never overwrite authoritative SQLite records with cached data.

The cache technology and storage mechanism will be selected during implementation based on deployment requirements.

The cache is not a replacement for SQLite and will not initially support writing new or modified records while the primary database is unavailable.

## 3. SQLite Database Schema

The following tables are planned for the primary operational database.

### 3.1 User and Profile Management

#### `users`

Stores the core account and authentication information for all system users.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| email_ciphertext | BLOB | AES-256-GCM encrypted email address |
| email_nonce | BLOB | Nonce required for email decryption |
| email_lookup_hash | VARCHAR(64) | HMAC-SHA256 hash used for email lookup and uniqueness |
| email_key_version | VARCHAR(50) | Identifies the encryption key version |
| password_hash | VARCHAR(255), NULL | Argon2id password hash; NULL until the user creates a password |
| status | VARCHAR(20) | Account status: INVITED, ACTIVE, LOCKED, DISABLED or DEACTIVATED |
| email_verified_at | DATETIME, NULL | Timestamp of successful email verification |
| locked_until | DATETIME, NULL | Expiry timestamp for a temporary account lockout |
| created_at | DATETIME | Account creation timestamp |
| updated_at | DATETIME | Last account modification timestamp |
| last_login_at | DATETIME, NULL | Last successful login timestamp |
| password_changed_at | DATETIME, NULL | Last password change timestamp |

**Constraints and security requirements:**

- `id` is the primary key.
- `email_lookup_hash` must be unique and indexed to prevent duplicate accounts using the same normalised email address.
- `email_ciphertext`, `email_nonce` and `email_key_version` are mandatory.
- The raw email address must never be stored in plaintext.
- The `password_hash` field must contain only an Argon2id password hash, never the original password.
- `password_hash` is nullable because invited users do not create their password until completing account activation.
- The `status` field must only accept the five approved account states: INVITED, ACTIVE, LOCKED, DISABLED and DEACTIVATED.
- New accounts default to INVITED.
- `email_verified_at` remains NULL until email verification is successfully completed.
- `locked_until` remains NULL when no temporary login lockout is active.
- All application timestamps must be handled consistently using UTC.

**Implementation note:**

The initial SQLAlchemy User model has been implemented in `app/models/user.py`. Its field definitions, default account status, required encrypted-email fields, unique email lookup hash and account-status constraint are covered by automated unit tests.

The actual database table has not yet been created through a migration.
#### `student_profiles`

Stores student-specific profile information.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| user_id | INTEGER | Foreign key referencing users.id |
| student_reference | VARCHAR | University student reference, where applicable |
| first_name | VARCHAR | Student first name |
| last_name | VARCHAR | Student last name |
| course | VARCHAR | Course or programme |
| department | VARCHAR | Relevant academic department |
| created_at | DATETIME | Profile creation timestamp |
| updated_at | DATETIME | Last profile update |

Each student profile must reference one user account.

The student reference should be unique where it is provided and required by university policy.

#### `staff_profiles`

Stores staff-specific profile information.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| user_id | INTEGER | Foreign key referencing users.id |
| staff_reference | VARCHAR | University staff reference, where applicable |
| first_name | VARCHAR | Staff first name |
| last_name | VARCHAR | Staff last name |
| department | VARCHAR | Staff department |
| job_title | VARCHAR | Staff job title |
| created_at | DATETIME | Profile creation timestamp |
| updated_at | DATETIME | Last profile update |

Each staff profile must reference one user account.

### 3.2 Roles and Permissions

#### `roles`

Stores the available system roles.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| name | VARCHAR | Unique role name |
| description | TEXT | Role description |
| created_at | DATETIME | Creation timestamp |

Initial roles:

- Student
- Staff
- Admin
- Superadmin

#### `permissions`

Stores individual system permissions.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| name | VARCHAR | Unique permission identifier |
| description | TEXT | Permission description |
| created_at | DATETIME | Creation timestamp |

Examples include:

- View own profile.
- Update own profile.
- Create support request.
- View assigned support requests.
- Assign support requests.
- Manage student accounts.
- Manage staff accounts.
- Manage roles and permissions.
- View audit logs.
- Manage system settings.

#### `user_roles`

Links user accounts to their assigned roles.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| user_id | INTEGER | Foreign key referencing users.id |
| role_id | INTEGER | Foreign key referencing roles.id |
| assigned_by | INTEGER | User ID of the assigning administrator |
| assigned_at | DATETIME | Role assignment timestamp |

A unique constraint must prevent duplicate assignments of the same role to the same user.

The initial application may assign one primary role to each user. The relationship structure allows future support for multiple roles if required.

#### `role_permissions`

Links roles to their permitted actions.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| role_id | INTEGER | Foreign key referencing roles.id |
| permission_id | INTEGER | Foreign key referencing permissions.id |
| created_at | DATETIME | Permission assignment timestamp |

A unique constraint must prevent duplicate role-permission assignments.

All permission checks must be performed on the server side.

### 3.3 Invitation and Account Activation

#### `invitations`

Stores invitation information for newly created accounts.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| user_id | INTEGER | Foreign key referencing users.id |
| token_hash | VARCHAR | Hash of the invitation token |
| status | VARCHAR | Invitation status |
| created_by | INTEGER | User ID of the administrator who created the invitation |
| created_at | DATETIME | Invitation creation timestamp |
| expires_at | DATETIME | Invitation expiry timestamp |
| consumed_at | DATETIME | Timestamp when the invitation was successfully consumed |
| invalidated_at | DATETIME | Timestamp when the invitation was invalidated |

The invitation token must be cryptographically secure, random and single-use.

Only its hash will be stored in the database.

The initial invitation validity period will be 24 hours.

Possible invitation statuses include:

- `PENDING`
- `CONSUMED`
- `EXPIRED`
- `INVALIDATED`

A replacement invitation must invalidate the previous pending invitation.

Invitation renewal limits must be enforced across both student self-service and administrative renewal routes.

#### `email_verification_otps`

Stores OTP verification records used during account activation.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| user_id | INTEGER | Foreign key referencing users.id |
| invitation_id | INTEGER | Foreign key referencing invitations.id |
| otp_hash | VARCHAR | Hash of the six-digit OTP |
| purpose | VARCHAR | Verification purpose |
| attempts | INTEGER | Number of verification attempts |
| resend_count | INTEGER | Number of OTP resends |
| created_at | DATETIME | OTP generation timestamp |
| expires_at | DATETIME | OTP expiry timestamp |
| consumed_at | DATETIME | Successful verification timestamp |
| invalidated_at | DATETIME | Timestamp when the OTP was invalidated |

Activation OTP requirements:

- Six-digit cryptographically secure OTP.
- Five-minute validity.
- Maximum five verification attempts per issued OTP.
- Single-use verification.
- A newly issued OTP invalidates the previous OTP.
- Thirty-second resend cooldown.
- Maximum three resends per activation attempt.
- Rate limiting on OTP generation, resend and verification.

Only the OTP hash will be stored. The raw OTP must never be written to application logs or audit records.

This table is exclusively for account activation. Password-reset OTPs must use a separate table and verification process.

#### `activation_authorisations`

Stores short-lived authorisations generated after successful activation OTP verification.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| user_id | INTEGER | Foreign key referencing users.id |
| invitation_id | INTEGER | Foreign key referencing invitations.id |
| authorisation_hash | VARCHAR | Hash of the activation authorisation |
| created_at | DATETIME | Authorisation creation timestamp |
| expires_at | DATETIME | Authorisation expiry timestamp |
| consumed_at | DATETIME | Timestamp when successfully used |
| invalidated_at | DATETIME | Timestamp when invalidated |

The activation authorisation must:

- Be generated using a cryptographically secure random value.
- Be stored as a hash.
- Be valid for a proposed 10 minutes.
- Be single-use.
- Be bound to the relevant account and invitation.
- Be invalidated after successful password setup or expiry.

It must be required before the password setup process can be completed.

### 3.4 Authentication and Password Recovery

#### `login_attempts`

Stores login attempt information for account security and lockout enforcement.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| user_id | INTEGER | Nullable foreign key referencing users.id |
| identifier_hash | VARCHAR | Hash of the submitted login identifier where appropriate |
| ip_address | VARCHAR | Source IP address where appropriate |
| successful | BOOLEAN | Indicates whether authentication succeeded |
| attempted_at | DATETIME | Attempt timestamp |
| failure_reason | VARCHAR | Generalised failure category |

This table supports consecutive failed-attempt tracking, rate limiting and security monitoring.

Sensitive authentication details must not be stored unnecessarily.

#### `password_resets`

Stores password-reset OTP verification and recovery information.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| user_id | INTEGER | Foreign key referencing users.id |
| otp_hash | VARCHAR | Hash of the password-reset OTP |
| attempts | INTEGER | Number of verification attempts |
| resend_count | INTEGER | Number of OTP resends |
| created_at | DATETIME | OTP generation timestamp |
| expires_at | DATETIME | OTP expiry timestamp |
| consumed_at | DATETIME | Successful consumption timestamp |
| invalidated_at | DATETIME | Timestamp when invalidated |

Password-reset requirements:

- OTP generated using a cryptographically secure random generator.
- Five-minute validity.
- OTP stored as a hash.
- Single-use verification.
- Limited verification attempts.
- A newly issued OTP invalidates the previous OTP.
- Resend cooldown and rate limiting.
- No disclosure of whether an account exists.

Password-reset OTPs must never be accepted as account activation OTPs.

Successful password reset must revoke existing authenticated sessions and trigger appropriate audit and notification events.

#### `user_sessions`

Stores server-side session information for authenticated users.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| user_id | INTEGER | Foreign key referencing users.id |
| session_id_hash | VARCHAR | Hash or secure representation of the session identifier |
| created_at | DATETIME | Session creation timestamp |
| last_activity_at | DATETIME | Last recorded activity |
| expires_at | DATETIME | Session expiry timestamp |
| revoked_at | DATETIME | Session revocation timestamp |
| revocation_reason | VARCHAR | Reason for revocation |

Session management will enforce:

- Role-based idle timeouts.
- Eight-hour proposed absolute session lifetime.
- Maximum concurrent session limits.
- Session revocation on logout and relevant security events.
- Session revocation following password reset, account disabling, deactivation or privilege changes.

The session storage implementation must be compatible with Flask-Session. The exact session identifier storage and hashing approach will be finalised during implementation.

### 3.5 Multi-Factor Authentication

#### `mfa_settings`

Stores MFA configuration for individual users.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| user_id | INTEGER | Foreign key referencing users.id |
| method | VARCHAR | MFA method |
| secret_encrypted | BLOB | Encrypted TOTP secret |
| is_enabled | BOOLEAN | Indicates whether MFA is enabled |
| enabled_at | DATETIME | MFA activation timestamp |
| updated_at | DATETIME | Last configuration update |

TOTP secrets must be encrypted at rest and must never be stored as plaintext.

MFA will be mandatory for Staff, Admin and Superadmin accounts. Students may enable it voluntarily.

#### `recovery_codes`

Stores MFA recovery-code records.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| user_id | INTEGER | Foreign key referencing users.id |
| code_hash | VARCHAR | Hash of the recovery code |
| created_at | DATETIME | Code generation timestamp |
| used_at | DATETIME | Timestamp when used |

Recovery codes must be securely generated, stored as hashes and invalidated after use.

### 3.6 Support Case Management

#### `support_cases`

Stores student support requests.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| student_id | INTEGER | Foreign key referencing users.id |
| category_id | INTEGER | Relevant support category reference |
| subject | VARCHAR | Short case subject |
| description | TEXT | Confidential support request description |
| status | VARCHAR | Current case status |
| priority | VARCHAR | Case priority |
| created_at | DATETIME | Case creation timestamp |
| updated_at | DATETIME | Last update timestamp |
| closed_at | DATETIME | Case closure timestamp |

Support-case descriptions are confidential operational data and must remain in SQLite.

#### `case_assignments`

Stores staff assignment information.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| case_id | INTEGER | Foreign key referencing support_cases.id |
| staff_id | INTEGER | Foreign key referencing users.id |
| assigned_by | INTEGER | User ID of the assigning person |
| assigned_at | DATETIME | Assignment timestamp |
| unassigned_at | DATETIME | Unassignment timestamp |

Assignment history should be retained rather than overwritten without a record.

#### `case_status_history`

Maintains a history of support-case status changes.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| case_id | INTEGER | Foreign key referencing support_cases.id |
| changed_by | INTEGER | User ID responsible for the change |
| previous_status | VARCHAR | Previous case status |
| new_status | VARCHAR | New case status |
| reason | TEXT | Reason for the change, where required |
| changed_at | DATETIME | Change timestamp |

#### `case_messages`

Stores communication associated with support cases.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| case_id | INTEGER | Foreign key referencing support_cases.id |
| sender_id | INTEGER | Foreign key referencing users.id |
| message | TEXT | Message content |
| created_at | DATETIME | Message creation timestamp |
| updated_at | DATETIME | Last edit timestamp |

Messages must be accessible only to authorised users.

#### `case_notes`

Stores private internal notes associated with support cases.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| case_id | INTEGER | Foreign key referencing support_cases.id |
| author_id | INTEGER | Foreign key referencing users.id |
| note | TEXT | Confidential internal note |
| created_at | DATETIME | Note creation timestamp |
| updated_at | DATETIME | Last update timestamp |

Private staff notes must not be visible to students unless an explicitly authorised feature is introduced.

### 3.7 File Metadata

#### `case_attachments`

Stores metadata for files associated with support cases.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| case_id | INTEGER | Foreign key referencing support_cases.id |
| uploaded_by | INTEGER | Foreign key referencing users.id |
| original_filename | VARCHAR | Original filename |
| stored_filename | VARCHAR | Internal storage filename or identifier |
| storage_reference | VARCHAR | Secure storage location reference |
| mime_type | VARCHAR | Detected file type |
| file_size | INTEGER | File size in bytes |
| uploaded_at | DATETIME | Upload timestamp |
| deleted_at | DATETIME | Deletion timestamp, where applicable |

Files must be stored outside the publicly accessible web directory.

The application must validate file type, size and access permissions before accepting or serving an attachment.

### 3.8 Audit Logging

#### `audit_logs`

Stores security-relevant and administrative activity.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| actor_user_id | INTEGER | User ID performing the action, nullable for system events |
| actor_role | VARCHAR | Actor role at the time of the event |
| action | VARCHAR | Action performed |
| target_type | VARCHAR | Type of affected entity |
| target_id | VARCHAR | Identifier of affected entity |
| result | VARCHAR | Operation result |
| reason | TEXT | Reason for sensitive actions, where applicable |
| ip_address | VARCHAR | Source IP address where appropriate |
| created_at | DATETIME | Event timestamp |
| metadata | TEXT | Structured non-secret event details |

Audit logs must not contain passwords, OTPs, raw invitation tokens, activation authorisations or other authentication secrets.

Audit records should be append-only at the application level. Access to audit records must also be audited.

### 3.9 Notifications

#### `notifications`

Stores application notification events.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| user_id | INTEGER | Foreign key referencing users.id |
| notification_type | VARCHAR | Type of notification |
| title | VARCHAR | Notification title |
| message | TEXT | Notification message |
| related_entity_type | VARCHAR | Related entity type, where applicable |
| related_entity_id | VARCHAR | Related entity identifier |
| is_read | BOOLEAN | Indicates whether notification has been read |
| created_at | DATETIME | Notification creation timestamp |
| read_at | DATETIME | Timestamp when notification was read |

#### `notification_deliveries`

Tracks delivery attempts for email notifications.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| notification_id | INTEGER | Foreign key referencing notifications.id, where applicable |
| recipient_reference | VARCHAR | Recipient identifier or protected email reference |
| notification_type | VARCHAR | Delivery type |
| delivery_status | VARCHAR | Current delivery status |
| attempt_count | INTEGER | Number of delivery attempts |
| last_attempt_at | DATETIME | Last delivery attempt |
| delivered_at | DATETIME | Successful delivery timestamp |
| failure_reason | TEXT | Generalised delivery failure information |

Notification delivery records must not contain passwords, OTPs, invitation tokens or confidential case descriptions.

Failed delivery attempts should be eligible for controlled retry processing.

### 3.10 Privacy and Consent Records

#### `privacy_acknowledgements`

Records acknowledgement of the privacy notice during onboarding or other applicable processes.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| user_id | INTEGER | Foreign key referencing users.id |
| notice_version | VARCHAR | Version of the privacy notice |
| acknowledged_at | DATETIME | Acknowledgement timestamp |
| process_type | VARCHAR | Process during which acknowledgement occurred |

#### `consent_records`

Stores optional consent decisions separately from mandatory privacy notice acknowledgements.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| user_id | INTEGER | Foreign key referencing users.id |
| consent_type | VARCHAR | Purpose of consent |
| consent_given | BOOLEAN | Whether consent was given |
| notice_version | VARCHAR | Relevant notice version |
| recorded_at | DATETIME | Decision timestamp |
| withdrawn_at | DATETIME | Withdrawal timestamp, where applicable |

Acknowledgement of a privacy notice must not automatically be treated as GDPR consent.

The lawful basis for each processing purpose must be determined through the university's data-protection requirements.

### 3.11 System Settings

#### `system_settings`

Stores configurable application settings.

| Field | Proposed type | Description |
|---|---|---|
| id | INTEGER | Primary key |
| setting_key | VARCHAR | Unique setting identifier |
| setting_value | TEXT | Setting value |
| description | TEXT | Setting description |
| updated_by | INTEGER | User ID of the person making the change |
| updated_at | DATETIME | Last update timestamp |

Sensitive secrets and encryption keys must not be stored in this table.

Security-sensitive setting changes must be restricted and recorded in the audit log.

## 4. MongoDB Collections

MongoDB will be used for non-sensitive content and document-oriented information.

### 4.1 `knowledge_base`

Stores knowledge-base articles.

Proposed fields:

- `_id`
- `title`
- `slug`
- `content`
- `summary`
- `category_id`
- `tags`
- `status`
- `created_by`
- `updated_by`
- `created_at`
- `updated_at`

### 4.2 `resources`

Stores general student resources.

Proposed fields:

- `_id`
- `title`
- `description`
- `resource_type`
- `content_reference`
- `category_id`
- `tags`
- `status`
- `created_at`
- `updated_at`

Resources must not contain confidential individual student support information.

### 4.3 `announcements`

Stores general announcements.

Proposed fields:

- `_id`
- `title`
- `content`
- `audience`
- `status`
- `published_at`
- `expires_at`
- `created_by`
- `updated_at`

### 4.4 `faqs`

Stores frequently asked questions.

Proposed fields:

- `_id`
- `question`
- `answer`
- `category_id`
- `tags`
- `status`
- `created_at`
- `updated_at`

### 4.5 `notification_templates`

Stores reusable notification templates.

Proposed fields:

- `_id`
- `template_name`
- `subject`
- `body`
- `notification_type`
- `status`
- `created_at`
- `updated_at`

Templates must not contain actual passwords, OTPs, invitation tokens or confidential student information.

### 4.6 `help_content`

Stores general help and guidance content.

Proposed fields:

- `_id`
- `title`
- `content`
- `content_type`
- `category_id`
- `status`
- `created_at`
- `updated_at`

### 4.7 `content_categories`

Stores categories used to organise non-sensitive content.

Proposed fields:

- `_id`
- `name`
- `description`
- `content_type`
- `created_at`
- `updated_at`

### 4.8 `content_revisions`

Stores revision information for managed content.

Proposed fields:

- `_id`
- `content_id`
- `content_type`
- `revision_number`
- `changed_by`
- `change_summary`
- `created_at`

MongoDB content access must still be controlled through application-level permissions.

## 5. Database Relationships

The main SQLite relationships are:

- One user may have one student profile or one staff profile, depending on their account type.
- One user may have one or more role assignments through `user_roles`.
- One role may have multiple permissions through `role_permissions`.
- One user may have multiple invitations over time, but only one valid pending invitation should be active at a time.
- One invitation may have multiple OTP records over an activation attempt because OTPs can be resent.
- One invitation may have one or more activation-authorisation records over its lifecycle, subject to invalidation and expiry.
- One user may have multiple password-reset records over time.
- One user may have multiple session records.
- One user may have MFA settings and multiple recovery codes.
- One student may create multiple support cases.
- One support case may have multiple assignments over time.
- One support case may have multiple status-history records.
- One support case may have multiple messages, internal notes and attachments.
- One user may generate multiple audit events.
- One user may receive multiple notifications.
- One notification may have associated delivery records.
- One user may have multiple privacy acknowledgements and consent records.

## 6. Data Integrity and Constraints

The database design will apply appropriate constraints to maintain data consistency.

Planned controls include:

- Primary keys for all relational tables.
- Foreign keys for relationships between records.
- Unique constraints for email lookup hashes and role-permission assignments.
- Unique constraints for other identifiers where required.
- Non-null constraints for mandatory fields.
- Appropriate status values and validation rules.
- Timestamp fields for important lifecycle events.
- Indexes for frequently searched and joined fields.
- Controlled deletion and retention policies for confidential records.

SQLite foreign-key enforcement must be enabled.

The application must use database transactions for related changes that must succeed or fail together.

For example, successful account activation should update the account status, consume the invitation and activation authorisation, record email verification and save the privacy acknowledgement as one coordinated operation.

## 7. Indexing Strategy

Indexes will be introduced based on query patterns and performance requirements.

Initial candidates include:

**SQLite:**

- `users.email_lookup_hash`
- `users.status`
- `student_profiles.user_id`
- `staff_profiles.user_id`
- `roles.name`
- `permissions.name`
- `user_roles.user_id`
- `user_roles.role_id`
- `invitations.user_id`
- `invitations.token_hash`
- `email_verification_otps.user_id`
- `activation_authorisations.user_id`
- `password_resets.user_id`
- `login_attempts.user_id`
- `login_attempts.attempted_at`
- `user_sessions.user_id`
- `user_sessions.expires_at`
- `support_cases.student_id`
- `support_cases.status`
- `case_assignments.case_id`
- `case_assignments.staff_id`
- `case_status_history.case_id`
- `case_messages.case_id`
- `case_notes.case_id`
- `case_attachments.case_id`
- `audit_logs.actor_user_id`
- `audit_logs.created_at`
- `notifications.user_id`
- `notification_deliveries.delivery_status`

MongoDB indexes will be selected based on actual content retrieval and search requirements.

Indexes must be reviewed during implementation rather than created without considering their query and storage costs.

## 8. Data Security and Protection

The database design will support the following security controls:

- Argon2id password hashing.
- AES-256-GCM encryption for email addresses.
- Separate HMAC-SHA256 lookup hashes for email searching.
- Encryption of MFA secrets.
- Hash-only storage of invitation tokens, OTPs, activation authorisations and recovery codes.
- Server-side permission checks.
- Restricted access to confidential support information.
- Controlled file storage and retrieval.
- Audit logging for security-relevant actions.
- Protected database backups.
- Secure management of encryption keys and application secrets.

Encryption keys must be stored outside the databases and source repository.

Database backups must receive protection appropriate to the sensitivity of the stored information.

## 9. Database Migration and Maintenance

Flask-Migrate and Alembic will be used to manage SQLite schema changes.

Database schema changes must be version-controlled through migrations.

Changes to existing tables should be introduced through migrations rather than manual alterations to an active database.

Before applying migrations to important environments, appropriate backups must be available.

MongoDB collection structures and indexes will be managed through controlled application setup and maintenance procedures.

## 10. Data Retention and Deletion

The system must follow the university's applicable data-retention and data-protection requirements.

The implementation should define retention rules for:

- Inactive and deactivated accounts.
- Invitations and activation records.
- Login attempts and security events.
- Password-reset records.
- Expired sessions.
- Support cases and associated attachments.
- Audit logs.
- Notifications and delivery records.
- Privacy acknowledgements and consent records.

Expired authentication records should be removed or archived according to the approved retention policy.

Audit records must not be deleted simply to hide previous actions. Any retention or deletion process must follow an authorised policy and preserve required accountability.

## 11. Current Implementation Status

The current database and application foundation includes the following implemented components.

### 11.1 Application and Database Foundation

- Flask application factory.
- SQLAlchemy extension initialisation.
- SQLite database configuration.
- Environment-based application secret configuration.
- SQLAlchemy model registration through the `app.models` package.

### 11.2 Implemented User Model

The initial SQLAlchemy `User` model has been implemented in `app/models/user.py`.

Implemented fields and constraints include:

- Primary key for user identification.
- Encrypted-email storage structure, including ciphertext, nonce and encryption key version.
- Unique email lookup hash with a database-level uniqueness constraint.
- Password hash field that permits `NULL` for invited accounts.
- Account status field restricted to the approved values: `INVITED`, `ACTIVE`, `LOCKED`, `DISABLED` and `DEACTIVATED`.
- `INVITED` as the default account status.
- Email verification timestamp.
- Account lockout expiry timestamp.
- Account creation and modification timestamps.
- Last successful login and password-change timestamps.
- Safe model representation that does not expose email data.

### 11.3 Implemented Role-Based Access Control Models

The following four SQLAlchemy models have been implemented in `app/models/role.py`:

- `Role`: Stores role names, descriptions and creation timestamps.
- `Permission`: Stores permission identifiers, descriptions and creation timestamps.
- `UserRole`: Associates users with assigned roles and records the assigning user and assignment timestamp.
- `RolePermission`: Associates roles with their permitted actions.

Implemented database constraints and relationships include:

- Unique role names.
- Unique permission names.
- Unique user-role combinations to prevent duplicate role assignments.
- Unique role-permission combinations to prevent duplicate permission assignments.
- Foreign-key definitions connecting user-role assignments to users and roles.
- Foreign-key definitions connecting role-permission assignments to roles and permissions.
- Explicit relationship configuration for the user receiving a role and the user assigning it.
- SQLAlchemy relationships between roles, users, permissions and their association models.

The database structure supports multiple role assignments for a user, although the application's role assignment and authorisation workflows have not yet been implemented.

### 11.4 SQLite Foreign-Key Enforcement

SQLite foreign-key enforcement has been enabled through a SQLAlchemy engine connection event in `app/extensions.py`.

The connection listener executes `PRAGMA foreign_keys=ON` whenever a SQLite connection is established.

The setting was verified using SQLite's `PRAGMA foreign_keys` command, which returned `1`.

Automated tests also verify that invalid references are rejected for:
- A user-role assignment referencing a nonexistent user.
- A role-permission assignment referencing a nonexistent permission.

### 11.5 Automated Testing Status

The following automated tests have been implemented and executed successfully:

- Three application foundation tests.
- Five User model tests.
- Eight RBAC model tests.

The latest complete regression execution passed all 16 tests.

Detailed execution history and test outcomes are maintained in `documentation/TEST_EXECUTION_LOG.md`.

### 11.6 Implementation Limitations and Remaining Work

The current implementation establishes the initial SQLAlchemy models and their tested database constraints. It does not yet represent a complete operational database or an implemented access-control system.

The following components remain to be implemented or verified:

- Persistent database schema creation and version-controlled migrations.
- Role and permission initialisation and controlled assignment workflows.
- Server-side permission checking and route protection.
- User-to-role and role-to-permission authorisation behaviour.
- Remaining database entities and relationships described in this document.
- MongoDB integration and document collections.
- Actual AES-256-GCM email encryption and decryption.
- HMAC-SHA256 email lookup generation and verification.
- Argon2id password hashing and verification workflows.
- Authentication, invitation, password-reset and session-management workflows.
- Additional foreign-key and deletion-policy tests.
- Integration and security testing.

The model definitions have been tested using isolated in-memory SQLite databases. The successful `db.create_all()` verification confirmed that SQLAlchemy could create the five registered tables in that temporary database. It did not create or migrate the persistent project database.
---

# 12. Authentication and Security Implementation Update — 7 December 2026

This section supplements the earlier database design and implementation records. It records the additional authentication and security functionality implemented during the authentication development milestone.

Earlier sections describe the database design and implementation status at their respective development stages. Where an earlier status statement differs from this update, this dated update represents the more recent implementation status.

## 12.1 User Model Updates

The User model now includes a failed-login counter to support temporary account lockout.

| Field | Data type | Purpose |
|---|---|---|
| `failed_login_attempts` | Integer | Records consecutive failed password attempts for an account |

The field:

- Defaults to `0`.
- Must not contain a negative value.
- Increments following an unsuccessful password verification.
- Resets to `0` after successful authentication.
- Is used to determine when the account reaches the temporary lockout threshold.

A database check constraint enforces the non-negative value requirement.

The existing `locked_until` field stores the temporary lockout expiry timestamp.

## 12.2 Authentication and Account Status

The authentication implementation uses the existing User model and its account status.

The supported account statuses are:

- `INVITED`
- `ACTIVE`
- `LOCKED`
- `DISABLED`
- `DEACTIVATED`

Only accounts with `ACTIVE` status can authenticate.

The login implementation:

1. Normalises and validates the submitted university email address.
2. Generates an HMAC lookup hash to locate the account.
3. Verifies the submitted password against its stored Argon2id hash.
4. Increments the failed-login counter after an unsuccessful password attempt.
5. Locks the account after five consecutive failed attempts.
6. Sets the temporary lockout duration to 15 minutes.
7. Allows another login attempt after the temporary lockout expires.
8. Resets the failed-login counter following successful authentication.
9. Records the last successful login timestamp.

Authentication failures use generic messages to avoid disclosing whether an account exists or is eligible to authenticate.

## 12.3 Password Security

Passwords are stored using Argon2id hashing.

The database stores the password hash rather than the original password.

The password security service provides:

- Password hashing.
- Password verification.
- Password hash re-evaluation through a rehash-checking function.

The initial Superadmin provisioning command also uses the password hashing service rather than storing plaintext credentials.

## 12.4 Email Security

The email security service provides:

- Email normalisation and university-domain validation.
- AES-256-GCM authenticated encryption.
- Email decryption with authentication verification.
- HMAC-SHA256 lookup hash generation.
- Separate configuration for encryption and lookup keys.
- Encryption key-version storage.

Email addresses are encrypted before storage. The separate lookup hash supports account lookup without storing plaintext email addresses.

Only the exact `@leedstrinity.ac.uk` domain is accepted after normalisation.

## 12.5 Session Management

The application uses Flask-Login and Flask-Session.

The current configuration includes:

- Server-side session storage through CacheLib filesystem storage.
- HttpOnly session cookies.
- SameSite=Lax cookie configuration.
- Configurable Secure cookie behaviour.
- A configured 30-minute session lifetime.
- Session identifier regeneration after successful login.
- Session clearing during logout.
- Active-account validation through the Flask-Login user loader.

The application does not use refresh tokens.

Role-specific idle timeouts, absolute session lifetime enforcement and concurrent-session management remain future requirements.

## 12.6 Security-Related Database and Application Components

The authentication implementation uses the following components:

| Component | Responsibility | Status |
|---|---|---|
| User model | Stores account and authentication information | Implemented |
| Role model | Defines standard application roles | Implemented |
| UserRole model | Associates users with roles | Implemented |
| Password security service | Argon2id hashing and verification | Implemented |
| Email security service | Email encryption and lookup hashing | Implemented |
| Authentication routes | Login, logout and dashboard access | Implemented |
| Failed-login counter | Tracks consecutive unsuccessful attempts | Implemented |
| Temporary account lockout | Restricts authentication after repeated failures | Implemented |
| Server-side sessions | Stores authenticated session state | Implemented |
| Audit logging | Records security-relevant events | Planned |
| Password-reset records | Supports secure account recovery | Planned |
| Invitation records | Supports account invitation and activation | Planned |
| MFA records | Supports TOTP and recovery codes | Planned |
| Concurrent-session records | Supports role-based session limits | Planned |

## 12.7 Current Database Implementation Limitations

The current application uses SQLite through Flask-SQLAlchemy.

The initial database schema is created through the Flask CLI database initialisation command. The application currently uses `db.create_all()` for initial table creation rather than a completed database migration workflow.

The automated tests use an isolated testing database. A passing test suite does not establish that the persistent local database has been initialised or that every planned database component is operational.

The following database-related work remains outstanding:

- Complete invitation and activation data models.
- Password-reset and OTP data models.
- MFA and recovery-code data models.
- Complete audit-log implementation.
- Server-side concurrent-session tracking.
- Database migration management.
- Production backup and recovery procedures.
- Integration with the planned MongoDB content services.

## 12.8 Implementation Status Summary

At the 7 December 2026 checkpoint, the following authentication-related database and application functionality had been implemented:

- Initial User, Role and UserRole models.
- Failed-login counter and temporary lockout support.
- Argon2id password hashing.
- AES-256-GCM email encryption.
- HMAC-SHA256 email lookup hashing.
- University email-domain validation.
- Login and logout routes.
- Active-account authentication checks.
- Server-side session configuration.
- Initial Superadmin provisioning through a CLI command.

The remaining security and account-management features at that checkpoint were recorded as planned. Current portal status is documented in the later sections below.


## Database Migration Implementation — 9 December 2026

Flask-Migrate and Alembic have been integrated to manage database
schema changes through version-controlled migrations.

The initial migration revision is:

- Revision: `e47958a1894f`
- Description: Initial database schema
- Database: SQLite

The initial migration creates the following tables:

- `users`
- `roles`
- `permissions`
- `user_roles`
- `role_permissions`

The `alembic_version` table tracks the currently applied migration.

The initial migration includes primary keys, foreign keys, unique
constraints, indexes and user account validation constraints.

The migration was successfully applied and verified using
`flask db current` and direct SQLite schema inspection.

The four standard roles were also successfully initialised:

- Student
- Staff
- Admin
- Superadmin

Database migration verification at the initial-schema checkpoint:
- Migration revision: `e47958a1894f`
- All six expected tables present.
- No existing application tables were overwritten.
Further database components will be introduced incrementally during their relevant development modules. Implementation status will be updated as each component is developed and tested.

## Current Portal Schema Additions — 14 December 2026

The latest portal migration is `7d2c91a4b6e8` (down revision
`5e8d2f9c41a7`). It adds nullable `first_name`, `last_name`, and
`contact_number` fields to existing user accounts. New invited accounts can
capture a name and optional contact number; older accounts show `Name not
recorded` or `Not provided` rather than fabricated values.

The migration adds:

| Table | Purpose |
|---|---|
| `access_groups` | Named, enabled/disabled permission bundles, including protected system baselines |
| `access_group_permissions` | Links bundles to the fixed permission catalog |
| `role_access_groups` | Assigns bundles to one of the four fixed roles |
| `user_access_groups` | Adds an individual bundle within that user's role ceiling |
| `role_module_access` | Stores audited enabled/disabled module availability for each fixed role |
| `support_requests` | Student-owned requests with optional Staff assignment and one of four defined statuses |
| `support_request_comments` | Staff comments associated with a request and visible to its owner |
| `support_request_status_history` | Chronological status transitions and required explanatory comments |

The migration seeds the explicit permission catalog, the `RolePermission`
ceilings, and protected baseline groups. Application services intersect
editable group grants with the fixed role ceiling; the UI cannot create roles
or permissions. Support request owner, assignee and actor foreign keys use
`RESTRICT` so account records cannot be physically removed while case history
depends on them. Administrative Delete actions use the existing
`DEACTIVATED` account status instead.

Effective permissions combine enabled role and individual bundles, then
intersect those grants with the fixed role ceiling. Admin's own ceiling covers
personal administration. A separate service allowlist permits configuration
only within Staff and Student ceilings; those delegated permissions never
become Admin's personal access. Superadmin retains the full catalog.

The upgrade adds nullable profile columns and new tables without rewriting
existing account rows. A downgrade drops the newly introduced request and
Access Group tables, so it would discard data entered after this migration.

`SupportRequest.details` and staff comments are stored in the authoritative
SQLite database. They are not copied into audit reasons, application flash
messages, or cached responses. Protect the database file and its backups using
deployment-level access controls; application-level encryption of case text
is not implemented.

### Role module access

Migration `a81c6e3f90b2` creates `role_module_access` with a unique
`(role_id, module_key)` constraint, a fixed module-key check, a `RESTRICT`
reference to the role and a nullable updater reference. Initial module states
are derived from the existing role permission rows, so the migration preserves
current grants while adding a control that can only remove them. Each update is
audited; the protected Superadmin Settings and System Security modules remain
enabled to preserve a recovery path.
