# Security Implementation Plan

## 1. Purpose

This document defines the security requirements, design decisions and implementation status of Support LTU, a Flask-based Student Support Management System developed for Leeds Trinity University.

The system handles user accounts, personal information, support requests and potentially confidential student information. Security must therefore be considered throughout the application rather than added as a separate feature.

This document records the agreed security design and distinguishes between:

- **Implemented:** The functionality or configuration exists in the application.
- **Implemented and tested:** The functionality exists and has corresponding automated test coverage.
- **Planned:** The requirement has been agreed but has not yet been implemented.
- **Partially implemented:** Some elements exist, but the complete requirement is not yet satisfied.

A security control must not be considered complete merely because it has been documented. Each implemented feature should have appropriate testing evidence.

## 2. User Roles and Access Control

Support LTU will have four user roles:

- **Student:** Access their own account, support requests, relevant resources and permitted communications.
- **Staff:** Access assigned support requests and perform authorised support-related activities.
- **Admin:** Manage users, staff, student accounts and approved administrative functions.
- **Superadmin:** Manage system-level configuration, roles, permissions and administrative operations.

### 2.1 Role-Based Access Control (RBAC)

The application uses a Role-Based Access Control model to associate users with roles and determine the permissions they should receive.

Access must follow the principle of least privilege. Users should receive only the permissions required for their responsibilities.

Permissions must be enforced on the server side, not only by hiding interface elements.

Superadmin has the highest administrative privileges. However, access to confidential student case information should remain purpose-based, explicitly authorised and recorded in audit logs rather than automatically granted for every administrative task.

The system must also prevent accidental removal or deactivation of the final active Superadmin account.

**Implementation status:**

- The initial Role and UserRole database models have been implemented.
- The four standard roles are created through the database initialisation command.
- The initial Superadmin can be provisioned through a restricted Flask CLI command.
- The role-permission ceiling and server-side Access Group checks are implemented for Profile, System Users, Access Groups and Support Requests.
- Final active Superadmin protection is enforced by account-management actions; broader controls remain necessary as future modules are added.

## 3. Authentication and Password Security

### 3.1 Account Access Policy

Public self-registration is not permitted.

The intended account-provisioning process is:

- Admin users create Student and Staff accounts and assign the appropriate role.
- The initial Superadmin account is provisioned through a restricted setup process.
- Newly created Student and Staff accounts are assigned the `INVITED` status.
- An invited account cannot authenticate until its activation process is completed.
- Account creation and role assignment must be recorded in the audit log.

All user roles must use an email address belonging to the exact `@leedstrinity.ac.uk` domain. The comparison is case-insensitive after normalisation. External domains and lookalike domains must be rejected.

### 3.2 Password Storage

Passwords must never be stored as plaintext or reversibly encrypted values.

The application uses Argon2id password hashing. Only the resulting password hash is stored in the SQLite database.

Administrators must not be able to view or retrieve users' original passwords.

Password hashing must use an appropriate work factor and support rehashing when the configured parameters change.

The initial Superadmin provisioning command requires a password of at least 12 characters and requests the password through a hidden terminal prompt with confirmation.

### 3.3 Invitation and Account Activation

The following is the agreed design for account activation.

#### 3.3.1 Account Creation

- Public self-registration is not permitted.
- Admin users can create Student and Staff accounts and assign the appropriate role.
- The initial Superadmin account must be provisioned through a restricted setup process.
- Newly created Student and Staff accounts are assigned the `INVITED` status.
- An invited account cannot authenticate until the activation process is completed.
- Account creation and role assignment must be recorded in the audit log.

#### 3.3.2 Invitation Generation

- The system generates a cryptographically secure, random invitation token.
- Only a secure hash of the invitation token is stored in SQLite.
- The raw invitation token is sent to the registered email address through an invitation link.
- Each invitation is single-use and valid for 24 hours from its creation.
- The invitation record must identify the account, creation timestamp, expiry timestamp and initiating administrator or system process.
- A replacement invitation immediately invalidates the previous invitation.
- An expired invitation does not delete the account or change its `INVITED` status.

#### 3.3.3 Invitation Renewal

Invitation renewal must be available through two routes.

**Student self-service:**

- The login page must provide a "Resend invitation" option.
- The student enters their registered email address to request a replacement invitation.
- The system must display a generic response regardless of whether an eligible account exists, preventing account enumeration.
- If the account is eligible and the request passes rate-limit checks, a replacement invitation is generated and sent to the registered email address.

**Administrative renewal:**

- Admin users must have the ability to resend an invitation from the account-management area.
- The administrator must be able to identify whether an invitation is pending, expired or previously invalidated.
- Administrative resending must invalidate the previous invitation and generate a new one.
- All renewal actions must be recorded in the audit log.

Invitation renewal must be subject to a shared rate limit across student self-service and administrative requests. The initial proposed limit is three invitation sends per account within a rolling 24-hour period.

An authorised administrative override may be permitted when necessary. Such overrides must require an appropriate reason and be recorded in the audit log.

#### 3.3.4 Invitation Verification and Account Activation

Account activation must follow this sequence:

1. The student opens the invitation link received by email.
2. The system validates the invitation token, including its validity, expiry and usage status.
3. If the invitation is valid, the student is directed to the email OTP verification page.
4. A six-digit OTP is generated and sent to the registered email address.
5. The student enters the OTP to verify access to the registered email address.
6. Following successful OTP verification, the system generates a short-lived, single-use activation authorisation.
7. The student is redirected to the password setup page.
8. The student creates and confirms a password.
9. The student reviews and acknowledges the applicable privacy notice.
10. The system securely stores the password hash, records the privacy acknowledgement, consumes the invitation and activation authorisation, records email verification, and changes the account status from `INVITED` to `ACTIVE`.
11. Following successful activation, the student is redirected to the login page.

The activation authorisation must:

- Be generated using a cryptographically secure random value.
- Be stored as a hash rather than a raw token.
- Expire after a proposed 10 minutes.
- Be single-use.
- Be invalidated immediately after successful activation or expiry.
- Be bound to the relevant user account and activation process.

Password setup must not be accessible through an invitation link alone. Successful OTP verification and valid activation authorisation are required.

#### 3.3.5 Invitation and Activation Error Handling

The system must handle invitation states as follows:

- Valid invitation: redirect to OTP verification.
- Expired invitation: display an invitation-expired page with an option to request a replacement invitation.
- Invalid invitation: display an invalid-invitation message.
- Previously consumed or invalidated invitation: reject the link and provide an appropriate message.
- Already active account: direct the user to the login page.
- Disabled account: display an account-disabled information message without permitting activation.

An expired invitation must not automatically redirect the user to password setup or authenticate the user.

#### 3.3.6 Email OTP Verification During Activation

- OTPs must contain six digits and be generated using a cryptographically secure random generator.
- Each OTP is valid for five minutes.
- Only a secure hash of the OTP is stored.
- Each OTP is single-use.
- A maximum of five verification attempts is permitted per issued OTP.
- A new OTP immediately invalidates the previous OTP.
- The OTP verification page must provide a "Resend OTP" option.
- The resend option becomes available after a 30-second cooldown.
- A maximum of three OTP resends is permitted per activation attempt.
- OTP generation, resend and verification must be rate-limited.
- OTPs must never be included in application logs or audit records.

The initial OTP resend and verification limits must be configurable.

#### 3.3.7 Separation of OTP Purposes

Account activation OTPs and password-reset OTPs must be treated as separate security processes.

- An activation OTP must only be usable for account activation.
- A password-reset OTP must only be usable for password recovery.
- OTPs must be associated with their intended user account and purpose.
- An OTP issued for one purpose must never authorise another operation.
- Activation and password-reset OTP records must be maintained separately.

#### 3.3.8 Email Verification Security Considerations

The invitation link and activation OTP are both delivered through the registered email address. They provide separate verification steps but do not constitute independent authentication factors.

The process verifies access to the registered mailbox. It does not independently establish the student's university identity or enrolment status.

The university must maintain an appropriate account-provisioning and identity-verification process before an account is created.

## 4. Email Encryption and Key Management

Email addresses are encrypted at rest using AES-256-GCM authenticated encryption.

Because encrypted values cannot be reliably compared directly when encryption uses random nonces, the system also maintains a separate HMAC-SHA256 lookup hash of the normalised email address.

This supports account lookup and uniqueness checks without requiring plaintext email storage.

Encryption and HMAC keys must be separate.

Keys must be kept outside the database and source control. Local development uses environment variables loaded through a `.env` file, which must remain excluded from Git.

Production deployment should use an appropriate secrets-management solution.

The encryption implementation records a key-version value with the encrypted email. Key rotation and support for multiple active encryption-key versions remain future requirements.

### 4.1 Email Domain Validation

The application validates email addresses before encryption or lookup-hash generation.

The current validation requires:

- A string input.
- Exactly one `@` symbol.
- A non-empty local part.
- No whitespace.
- The exact `leedstrinity.ac.uk` domain after lowercasing and trimming.

Addresses using external domains, subdomains or lookalike domains are rejected.

This is a basic application-level domain validation rule. It is not a complete RFC email-address validation implementation and does not independently prove mailbox ownership.

### 4.2 Implementation Status

- AES-256-GCM email encryption has been implemented.
- Authenticated email decryption has been implemented.
- Separate HMAC-SHA256 email lookup hashing has been implemented.
- Base64 key decoding and 32-byte key-length validation have been implemented.
- Email-domain validation has been implemented.
- Automated tests for the security services and email-domain validation are included in the test suite.
- Automated key rotation and multi-version key migration remain planned.

## 5. Multi-Factor Authentication (MFA)

MFA will provide an additional authentication layer.

The agreed initial policy is:

- Students: Password-only for now; optional MFA is a future enhancement.
- Staff: Mandatory.
- Admin: Mandatory.
- Superadmin: Mandatory.

Staff, Admin and Superadmin accounts use time-based one-time passwords (TOTP) from a compatible authenticator application. A privileged account must enrol before its first successful login and verify a fresh code on subsequent logins.

MFA secrets are encrypted at rest with AES-256-GCM using a dedicated 32-byte key. The application validates the key and active key version during startup. Existing records retain their stored key version; key rotation and multi-version migration remain separate planned work.

Email OTP will not be treated as the sole MFA mechanism because access to the registered email account may itself be compromised.

The pending MFA session expires after five minutes. TOTP verification accepts the current time step and one adjacent step on either side. A conditional database update consumes each accepted time step once, including when requests arrive concurrently.

MFA setup and verification responses are marked no-store. Invalid or replayed codes are limited to five failures in a fixed one-minute window per account, in addition to the existing IP-based route limits. The counter is stored per account, so changing IP addresses does not reset it. A correct, unused TOTP remains valid during the window and clears the counter after successful verification. The account is never locked or disabled by this throttle, so invalid attempts cannot block a legitimate user who has the correct authenticator code.

MFA account recovery remains administrator-controlled under the agreed recovery procedure. This implementation does not add self-service recovery, reset routes or recovery codes. Student MFA opt-in is also outside the current implementation.

**Implementation status:** Mandatory TOTP enrollment and verification for Staff, Admin and Superadmin are implemented. Encryption configuration checks, atomic replay prevention, short-lived pending sessions, no-store response headers, MFA attempt throttling and audit events for MFA verification outcomes are implemented. Recovery remains administrator-controlled; no self-service reset or recovery-code workflow exists.

## 6. Failed Login Attempts and Account Lockout

The initial account-lockout policy is:

- Lock an account after five consecutive failed login attempts.
- Apply a temporary lockout of 15 minutes.
- Automatically allow another login attempt after the lockout expires.
- Reset the consecutive failure count after successful authentication.

Repeated lockouts may trigger progressively longer delays, subject to configurable limits.

Login attempts must also be rate-limited using account identifiers and IP addresses.

The login interface must not reveal whether an email address is registered in the system.

Temporary login lockout is separate from administrative account disabling. An administrator may disable an account where compromise or misuse is suspected.

A disabled account must remain unable to authenticate until an authorised administrator re-enables it.

### 6.1 Current Implementation

The login route currently implements:

- A maximum of five consecutive failed password attempts.
- A 15-minute temporary account lockout.
- Automatic release of an expired temporary lockout when the account attempts to log in again.
- Resetting the failed-attempt counter after successful authentication.
- Generic login error messages for unknown accounts, incorrect passwords and accounts that cannot authenticate.
- Rejection of accounts that are not in the `ACTIVE` state.
- A failed-login counter stored on the User record.

The login endpoint currently has a limit of 10 requests per minute using the Flask-Limiter extension.

### 6.2 Current Limitations

The current rate limiter uses the remote IP address and an in-memory storage backend. It is not yet a combined per-account and per-IP rate-limiting implementation. In-memory rate-limit data is not shared between application workers and does not persist across process restarts.

A persistent shared rate-limit backend, such as Redis, should be configured for production.

The current failed-login counter is stored on the User record. A separate detailed login-attempt history and security-event audit trail remain planned.

## 7. Password Reset and Account Recovery

All user roles will use a secure registered-email verification process for forgotten-password recovery.

The planned process will include:

1. User submits a password-reset request.
2. System generates a cryptographically secure, single-use OTP.
3. OTP is sent to the registered email address.
4. The OTP is stored as a hash rather than plaintext.
5. OTP expires after a proposed five-minute period.
6. Verification attempts are limited and rate-controlled.
7. Issuing a new OTP invalidates the previous one.
8. After successful verification, the user creates a new password.

The system must not disclose whether the submitted email address belongs to an existing account.

Password-reset OTP records and verification processes must remain separate from account activation OTP records.

An activation OTP must never authorise a password reset, and a password-reset OTP must never authorise account activation.

Password-reset requests must be subject to appropriate resend cooldowns, attempt limits and rate limiting.

After a successful password reset:

- Store the new Argon2id password hash.
- Invalidate the OTP and reset credentials.
- Revoke all existing authenticated sessions.
- Record the event in the audit log.
- Notify the account owner.

An administrative account disabling must not be automatically removed by a password reset.

**Implementation status:** The password hashing service exists, but the complete forgot-password workflow, OTP generation and verification, session revocation after reset, audit events and notification process remain planned.

## 8. Session Management

The initial system will not use refresh tokens.

Server-side session management is used to support session control and future session revocation.

Session cookies must use appropriate security settings:

- HttpOnly.
- Secure in HTTPS deployments.
- SameSite protection.

CSRF protection must be enabled for relevant state-changing requests.

Session identifiers must be regenerated after successful login and relevant privilege changes.

### 8.1 Proposed Session Timeouts

| User role | Idle timeout |
|---|---:|
| Student | 30 minutes |
| Staff | 15 minutes |
| Admin | 10 minutes |
| Superadmin | 10 minutes |

An absolute session lifetime of eight hours is proposed for all roles.

These values should remain configurable and may be adjusted following security review.

### 8.2 Session Revocation

Sessions must be revoked when:

- A user logs out.
- A password is reset.
- An account is disabled or deactivated.
- An account is suspected of compromise.
- A user's role or permissions change.
- MFA is reset or disabled.
- The registered email address changes.
- Another relevant security-sensitive event occurs.

Sensitive changes should require reauthentication where appropriate.

### 8.3 Current Implementation

The application currently uses Flask-Session with a CacheLib filesystem backend for server-side session storage.

The following controls have been configured or implemented:

- Server-side session storage.
- HttpOnly session cookies.
- SameSite=Lax cookie configuration.
- Configurable Secure cookie behaviour, disabled for local development and intended to be enabled in HTTPS production deployment.
- A configured 30-minute session lifetime.
- Flask-Login authentication.
- Session identifier regeneration after successful login.
- Logout through Flask-Login followed by clearing session data.
- A user loader that only loads accounts with `ACTIVE` status.
- CSRF protection through Flask-WTF.

### 8.4 Current Limitations

The current session lifetime is a global 30-minute setting. Role-specific idle timeouts and the proposed eight-hour absolute session lifetime have not yet been implemented.

Server-side session revocation across all active sessions, concurrent-session limits and session termination following password reset or account-security changes remain planned.

The current filesystem session backend is suitable for local development. A production deployment must use appropriately secured and managed session storage.

## 9. Concurrent Session Control

The system will use server-side session records rather than relying on browser fingerprinting.

The proposed maximum number of active sessions is:

| User role | Maximum active sessions |
|---|---:|
| Student | 3 |
| Staff | 2 |
| Admin | 1 |
| Superadmin | 1 |

For Students and Staff, the system should allow users to terminate an existing session when the maximum is reached.

For Admin and Superadmin, a new successful login will revoke the previous active session and trigger an appropriate security notification.

Session revocation must be enforced by the server on subsequent authenticated requests.

**Implementation status:** Concurrent-session tracking, role-based session limits, session-management screens and automatic revocation of older privileged sessions remain planned.

## 10. Audit Logging and Security Monitoring

Security-relevant actions will be recorded in the SQLite audit log.

The audit record should contain, where applicable:

- Actor user ID.
- Actor role at the time of the action.
- Action performed.
- Target type and target ID.
- Timestamp.
- IP address where appropriate.
- Operation result.
- Reason for sensitive administrative actions.

Examples of events to record include:

- Successful and failed authentication events.
- Account creation and activation.
- Invitation generation and delivery outcome.
- Invitation expiry and invalidation.
- Student-requested invitation renewal.
- Administrator-requested invitation renewal and any authorised override.
- Invitation acceptance.
- OTP generation, resend and verification outcome.
- Failed activation attempts.
- Activation authorisation generation and consumption.
- Password creation during activation.
- Privacy notice acknowledgement.
- Password changes and resets.
- Account lockouts, disabling and reactivation.
- Role and permission changes.
- MFA configuration changes.
- Session revocation.
- Access to sensitive administrative functions.
- Important support-case access and modification events.

Audit records must never contain raw passwords, invitation tokens, OTPs, activation authorisations or other authentication secrets.

Audit records should be append-only at the application level. Access to audit records must itself be controlled and audited.

**Implementation status:** The audit-log model and complete audit-recording workflow are not yet implemented. The current authentication implementation must not be described as having a complete audit trail.

Application-level append-only behaviour does not, by itself, make records tamper-proof. Stronger protection would require additional controls, such as restricted database access, integrity verification and protected external backups or centralised logging.

## 11. Security Notifications

Audit logging and email notifications will be treated as separate functions.

Audit logs provide the authoritative record of system activity. Email notifications communicate relevant events to users or designated personnel.

Security notifications may be generated for:

- New account creation.
- Account activation.
- Invitation delivery and relevant invitation events.
- Password changes or resets.
- Suspicious login activity.
- Account lockouts.
- Account disabling or reactivation.
- Role and permission changes.
- MFA changes.
- Privileged system-setting changes.
- Administrative actions affecting user accounts.

Notifications will be sent only to relevant recipients or designated security contacts.

Emails must not contain passwords, OTPs, invitation tokens, confidential support-case descriptions or private staff notes.

Notification delivery status and retry attempts will be tracked separately from the audit record.

**Implementation status:** Automated security email notifications, delivery tracking and retry handling remain planned.

## 12. Application-Level Security Controls

The application will incorporate the following controls:

- CSRF protection for state-changing requests.
- Server-side input validation.
- Output escaping to reduce cross-site scripting (XSS) risks.
- Parameterised database operations through the ORM or safe database interfaces.
- Secure session-cookie configuration.
- Rate limiting for sensitive endpoints.
- Secure handling of uploaded files.
- Access control for confidential records.
- Protection against unauthorised direct-object access.
- Safe error handling without exposing secrets or internal implementation details.
- HTTPS in production.
- Secure handling of environment variables and cryptographic keys.

File uploads will require validation of permitted file types and sizes. Files must not be made publicly accessible by default.

### 12.1 Current Implementation

The following application-level controls are currently configured or implemented:

- Flask-WTF CSRF protection.
- Flask-SQLAlchemy ORM for database operations.
- Flask-Limiter for login-route rate limiting.
- Environment-based secret configuration.
- Server-side session storage.
- HttpOnly and SameSite cookie configuration.
- Argon2id password hashing.
- AES-256-GCM email encryption.
- HMAC-SHA256 email lookup hashing.
- Exact university email-domain validation.
- SQLite foreign-key enforcement.
- Generic authentication failure messages.

### 12.2 Remaining Security Work

The following controls require further implementation or production configuration:

- Complete server-side RBAC enforcement across protected routes.
- Object-level authorisation for student records and support requests.
- Secure file-upload validation and storage.
- Persistent shared rate-limit storage.
- Production HTTPS and secure cookie configuration.
- Comprehensive security-event audit logging.
- Role-specific session timeouts and concurrent-session controls.
- Administrator-controlled MFA recovery and multi-version key rotation.
- Password-reset and invitation workflows.
- Production secrets management and key rotation.

## 13. Privacy and Data Protection

Support LTU will handle personal and potentially sensitive student information.

The system will provide an appropriate privacy notice explaining how information is collected, used and protected.

The application will record the relevant notice version and acknowledgement details.

Acknowledgement of a privacy notice must not automatically be treated as GDPR consent. The lawful basis for each processing purpose must be determined through the university's applicable data-protection policies and, where necessary, consultation with the Data Protection Officer.

Optional communications consent must be separate from acknowledgement of mandatory privacy information.

The system must avoid collecting unnecessary personal information and should restrict access to confidential information according to role and purpose.

Confidential support-case information must be stored and accessed according to the agreed data architecture and authorisation rules. It must not be exposed through public resources, email notifications or unauthorised administrative interfaces.

## 14. Security Configuration and Deployment

Sensitive configuration values must not be committed to GitHub.

The `.env` file must remain excluded from source control. The `.env.example` file may be committed only when it contains placeholders and no actual credentials or secrets.

The application must not run in debug mode in production.

Production deployment should use:

- HTTPS.
- Restricted database and file-storage access.
- Appropriate backup protection.
- Controlled administrative access.
- Security monitoring and logging.
- Regular dependency updates.
- A documented recovery process.
- A production-grade secrets-management solution.
- Secure, persistent storage for server-side sessions and rate-limit data.

### 14.1 Current Development Configuration

The current development configuration uses:

- Environment variables for application and cryptographic secrets.
- A local SQLite database.
- Flask-Session with a CacheLib filesystem backend.
- Local development cookie settings.
- An in-memory Flask-Limiter storage backend.

The `.gitignore` file excludes the `.env` file, Python virtual environments, local database files, Python cache files and the local Flask session directory.

Local development settings must not be treated as production deployment settings.

## 15. Implementation and Testing Status

This section records the actual implementation status of the security controls as of **14 December 2026**.

### 15.1 Implemented and Tested

| Security feature | Current status |
|---|---|
| Flask application factory | Implemented |
| Environment-based application secret configuration | Implemented |
| SQLite connection through Flask-SQLAlchemy | Implemented |
| SQLite foreign-key enforcement | Implemented and tested |
| Initial User database model | Implemented and tested |
| Initial Role and UserRole models | Implemented and tested |
| Four standard role definitions | Implemented through database initialisation command |
| Initial Superadmin provisioning CLI command | Implemented |
| University email-domain validation | Implemented and tested |
| AES-256-GCM email encryption and decryption | Implemented; security-service tests included |
| HMAC-SHA256 email lookup hashing | Implemented; security-service tests included |
| Argon2id password hashing and verification | Implemented; security-service tests included |
| Login and logout routes | Implemented and tested |
| Active-account authentication check | Implemented |
| Generic authentication error messages | Implemented |
| Five-attempt account lockout | Implemented and tested |
| Fifteen-minute temporary lockout | Implemented and tested |
| Automatic handling of expired temporary lockout | Implemented and tested |
| Failed-attempt counter reset after successful login | Implemented |
| Server-side session configuration | Implemented |
| Session identifier rotation after successful password verification and after MFA completion | Implemented and tested |
| Logout session clearing | Implemented and tested |
| CSRF protection configuration | Implemented |
| Login-route IP-based rate limiting | Implemented |
| Dedicated MFA encryption-key validation | Implemented and tested at application startup |
| AES-256-GCM TOTP secret encryption and key-version check | Implemented and tested |
| Mandatory TOTP for Staff, Admin and Superadmin | Implemented and tested |
| Atomic TOTP step consumption and replay rejection | Implemented and tested, including concurrent requests |
| MFA no-store responses and temporary per-account throttle | Implemented and tested |
| Access Group permission catalog and role ceilings | Implemented and tested |
| Server-side permissions on implemented portal routes | Implemented and tested |
| Student ownership and Staff assignment scoping for support cases | Implemented and tested |
| Soft account deactivation and administrative audit events | Implemented and tested |
| Support status history with required transition notes | Implemented and tested |

### 15.2 Partially Implemented

| Security feature | Remaining work |
|---|---|
| RBAC | Portal modules enforce permissions and role ceilings; future routes must use the same policy checks |
| Session management | Server-side sessions exist, but role-specific idle timeouts, absolute lifetime and comprehensive revocation remain outstanding |
| Rate limiting | Login-route IP-based limiting exists, but persistent shared storage and combined account/IP controls remain outstanding |
| Superadmin security | Initial provisioning, mandatory MFA and portal administration protections exist; review remains necessary as future privileged operations are added |
| MFA | Mandatory TOTP, atomic replay prevention and temporary account-level throttling are implemented; recovery remains administrator-controlled |
| Email key management | Key version is recorded, but automated key rotation and multi-version migration remain outstanding |

### 15.3 Planned Features

The following features have not yet been implemented as complete workflows:

- Password-reset OTP and password-recovery workflow.
- Administrator-controlled MFA recovery remains an operational procedure; self-service recovery is not implemented.
- Complete audit logging and security monitoring.
- Automated security email notifications.
- Concurrent-session limits and management.
- Role-specific session timeouts.
- Permission checks and object-level authorisation for future modules outside the implemented portal.
- Secure file-upload validation and storage.
- Production deployment configuration.

### 15.4 Automated Testing Evidence

The authentication and security implementation has been tested through the project's automated pytest suite.

The latest recorded full test execution on **14 December 2026** was:

```text
Command:
.\.venv\Scripts\python.exe -m pytest -q

Result:
144 passed, 2 warnings in 30.00s
```

The full suite completed with no failing tests. Pytest reported two Flask-SQLAlchemy deprecation warnings from `migrations/env.py` using `get_engine()`. This is the latest full-suite result and supersedes the earlier 140-, 118- and 46-test results.

The suite includes tests for MFA startup-key validation, key-version mismatch and ciphertext tampering, the existing one-step TOTP clock window, repeated and concurrent replay prevention, failure throttling across changing IPs, valid-code access during the throttle window, response cache headers, CSRF and IP limits, pre-MFA session-ID rotation and rejection of the prior session ID, pending-session expiry, privileged-role enforcement, login timestamp handling and migration of a fresh temporary database.

The authentication-route tests include:

- Rejection of unauthenticated dashboard access.
- Successful login by an active account.
- Failed-password attempt tracking.
- Account lockout after five failed attempts.
- Login after an expired temporary lockout.
- Logout and session termination.
- Rejection of an invited account.

The test suite uses a testing configuration and an isolated database. A passing test suite does not establish that all planned security requirements are complete or that production deployment has been security-assessed.

### 15.5 Testing Limitations

The following areas still require further testing:

- Live SMTP delivery against a production mail provider; local development uses Mailpit and automated tests replace SMTP delivery with a test double.
- Password-reset and OTP security.
- MFA recovery remains administrator-controlled; self-service recovery is not implemented. Multi-version key rotation remains unimplemented.
- Review and extend RBAC when future application modules are introduced.
- Object-level authorisation testing for future record types.
- Role-specific session expiry and concurrent-session enforcement.
- Session revocation after password resets and account changes.
- Persistent rate-limiting behaviour across application workers.
- Audit-log completeness and access control.
- Secure file-upload handling.
- Production HTTPS and deployment configuration.
- Database backup and recovery.
- Integration with the planned MongoDB content services and external email delivery.

### 15.6 Completion Criteria

A security feature should only be marked as complete when:

1. Its agreed requirements have been implemented.
2. Its behaviour has been tested.
3. Relevant failure and invalid-input scenarios have been considered.
4. Security-sensitive data is handled appropriately.
5. The implementation and test evidence are documented.
6. Any remaining limitations are clearly recorded.

The implementation status in this document must be updated as features are completed. Planned functionality must not be represented as implemented functionality in the project report or demonstration.

### 15.8 Role-based portal and support request controls

The four fixed roles are unchanged. Access Groups bundle identifiers from a
fixed permission catalog and may be assigned to roles or individual accounts.
Role ceilings are seeded through Alembic and are intersected with group
grants on every permission calculation:
`(enabled role-group grants UNION enabled user-group grants) INTERSECT fixed-role ceiling`.
An individual assignment adds access and cannot remove the role baseline.
Unknown permissions and groups exceeding any assigned role's ceiling are
rejected.

Admin's personal permission set is distinct from its delegation authority.
Admin may configure bundles containing its own permitted actions or the
explicit Staff/Student permission sets, but delegated grants are not added to
Admin's effective permissions. Admin cannot assign bundles to Admin or
Superadmin roles or include Superadmin-only system security configuration.
Superadmin retains the full catalog, and its access is not dependent on a
mutable group. This includes `support_requests.view_all`; the current case
routes enforce that permission and audit case changes, but do not yet record
an audit event for every case read or ask the reader for a purpose. That
remains a limitation against the broader confidentiality and access-audit
policy stated earlier in this document.

Profile, user-management, Access Group and support-request routes enforce
permissions server-side. System-user queries are scoped to the operator's
permitted roles. User Delete is a soft transition to `DEACTIVATED`; audit and
case foreign keys are retained. Support-request list and detail queries scope
Students to their own records, Staff to assigned records, and administrators
to all records only when their permission grants it. Assignment accepts only
an active account with the fixed Staff role. Status changes require a note
and write a chronological history row; staff comments are visible to the
request owner and authorised caseworkers. Sensitive profile, user, invitation
and support-request responses use `no-store` cache headers.

The Support LTU security boundary does not encrypt support request details or
staff comments within SQLite. Filesystem permissions and protected backups
remain important deployment controls. See the current schema notes in
[`DATABASE_DESIGN.md`](DATABASE_DESIGN.md) and the role model in
[`SYSTEM_ARCHITECTURE.md`](SYSTEM_ARCHITECTURE.md).

### 15.7 MFA enrollment and local invitation email

Privileged users receive a locally generated QR code for the `Support LTU`
TOTP issuer. The provisioning URI is rendered in the application process and
is not sent to an external QR service. A successful, unused six-digit code is
still required before MFA becomes enabled. If QR rendering is unavailable, the
setup page offers the manual secret as a fallback. Cancelling or expiring an
incomplete setup removes its disabled MFA record; active authenticator records
are not affected.

Local invitation and verification email can be captured in Mailpit. See
[`LOCAL_DEVELOPMENT.md`](LOCAL_DEVELOPMENT.md) for the loopback-only Compose
configuration and SMTP settings. Automated tests stub the delivery boundary,
including a route-level invitation, OTP, password activation, privacy
acknowledgement and mandatory Staff MFA flow. A production email provider has
not been selected.

### 15.8 Fixed-role module availability

The `/settings/manage` route is limited to Admin and Superadmin both by a
permission check and a fixed-role check. Admin can change Staff and Student
module availability only; Superadmin can manage all four fixed roles. The
permission service intersects role and Access Group grants with the fixed role
ceiling, then removes permissions for disabled modules, so a hidden sidebar
link cannot leave its endpoints usable. Module identifiers and target roles are
validated by the service, and successful changes create an audit event.
Superadmin Settings and System Security access is protected from being turned
off so the installation retains a way to recover from configuration mistakes.

Admin's authority to configure Staff and Student does not add those delegated
permissions to Admin's own effective permissions. User groups remain additive
to role groups and remain bounded by the same role ceiling.
