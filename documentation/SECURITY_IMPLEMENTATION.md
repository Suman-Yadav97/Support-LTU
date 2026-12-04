  # Security Implementation Plan

## 1. Purpose

This document defines the security requirements and planned security controls for Support LTU, a Flask-based Student Support Management System.

The system will handle user accounts, personal information, support requests and potentially confidential student information. Security must therefore be considered throughout the application rather than added as a separate feature.

This document records the agreed security design. Individual controls will be implemented and tested during the relevant development modules.

## 2. User Roles and Access Control

Support LTU will have four user roles:

- **Student:** Access their own account, support requests, relevant resources and permitted communications.
- **Staff:** Access assigned support requests and perform authorised support-related activities.
- **Admin:** Manage users, staff, student accounts and approved administrative functions.
- **Superadmin:** Manage system-level configuration, roles, permissions and administrative operations.

### Role-Based Access Control (RBAC)

The application will use Role-Based Access Control to determine which actions each user can perform.

Access will follow the principle of least privilege. Users should receive only the permissions required for their responsibilities.

Permissions will be enforced on the server side, not only by hiding interface elements.

Superadmin will have the highest administrative privileges. However, access to confidential student case information should remain purpose-based, explicitly authorised and recorded in audit logs rather than automatically granted for every administrative task.

The system must also prevent accidental removal or deactivation of the final active Superadmin account.

## 3. Authentication and Password Security

### Password Storage

Passwords must never be stored as plaintext or reversibly encrypted values.

The application will use Argon2id password hashing. Only the resulting password hash will be stored in the SQLite database.

Administrators will not be able to view or retrieve users' original passwords.

### Account Creation and Invitations

Public self-registration will not be available in the initial system.

Admin users will create accounts and assign appropriate roles through an invitation process.

The invited user will:

1. Receive an invitation through their registered email address.
2. Open a secure, time-limited invitation link.
3. Complete the required verification.
4. Create their own password.
5. Review and acknowledge the applicable privacy information.
6. Activate their account.

Invitation tokens will be generated securely, stored as hashes and designed for single use. An initial expiry period of 24 hours is proposed, subject to configuration.

The initial Superadmin account will be provisioned through a restricted setup process rather than public registration.

## 4. Email Encryption and Key Management

Email addresses will be encrypted at rest using AES-256-GCM authenticated encryption.

Because encrypted values cannot be reliably compared directly when encryption uses random nonces, the system will also maintain a separate HMAC-SHA256 lookup hash of the normalised email address.

This will support account lookup and uniqueness checks without requiring plaintext email storage.

Encryption and HMAC keys must be separate.

Keys will be kept outside the database and source control. Local development may use environment variables loaded through a `.env` file, which must remain excluded from Git.

Production deployment should use an appropriate secrets-management solution.

Key rotation and encryption-version management should be considered as part of the implementation.

## 5. Multi-Factor Authentication (MFA)

MFA will provide an additional authentication layer.

The initial policy will be:

- Students: Optional but encouraged.
- Staff: Mandatory.
- Admin: Mandatory.
- Superadmin: Mandatory.

Time-based One-Time Password (TOTP) authentication through a compatible authenticator application will be the preferred initial implementation.

Users will receive recovery codes when configuring MFA. Recovery codes must be stored securely and should be single-use.

Email OTP will not be treated as the sole MFA mechanism because access to the registered email account may itself be compromised.

Sensitive account-security operations will require reauthentication where appropriate.

Enabling, disabling, resetting or recovering MFA must be recorded in the audit log and may trigger security notifications.

## 6. Failed Login Attempts and Account Lockout

The initial account-lockout policy will be:

- Lock an account after five consecutive failed login attempts.
- Apply a temporary lockout of 15 minutes.
- Automatically allow another login attempt after the lockout expires.
- Reset the consecutive failure count after successful authentication.

Repeated lockouts may trigger progressively longer delays, subject to configurable limits.

Login attempts will also be rate-limited using account identifiers and IP addresses.

The login interface must not reveal whether an email address is registered in the system.

Temporary login lockout will be separate from an administrative account suspension. An administrator may suspend an account where compromise or misuse is suspected.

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

After a successful password reset:

- Store the new Argon2id password hash.
- Invalidate the OTP and reset credentials.
- Revoke all existing authenticated sessions.
- Record the event in the audit log.
- Notify the account owner.

An administrative account suspension must not be automatically removed by a password reset.

## 8. Session Management

The initial system will not use refresh tokens.

Server-side session management will be used to support session revocation and centralised control.

Session cookies will use appropriate security settings:

- HttpOnly
- Secure in HTTPS deployments
- SameSite protection

CSRF protection will be enabled for relevant state-changing requests.

Session identifiers will be regenerated after successful login and relevant privilege changes.

### Proposed Session Timeouts

| User role | Idle timeout |
|---|---:|
| Student | 30 minutes |
| Staff | 15 minutes |
| Admin | 10 minutes |
| Superadmin | 10 minutes |

An absolute session lifetime of eight hours is proposed for all roles.

These values should remain configurable and may be adjusted following security review.

### Session Revocation

Sessions must be revoked when:

- A user logs out.
- A password is reset.
- An account is suspended.
- An account is suspected of compromise.
- A user's role or permissions change.
- MFA is reset or disabled.
- The registered email address changes.
- Another relevant security-sensitive event occurs.

Sensitive changes should require reauthentication where appropriate.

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
- Password changes and resets.
- Account lockouts and suspensions.
- Role and permission changes.
- MFA configuration changes.
- Session revocation.
- Access to sensitive administrative functions.
- Important support-case access and modification events.

Audit records should be append-only at the application level. Access to audit records must itself be controlled and audited.

## 11. Security Notifications

Audit logging and email notifications will be treated as separate functions.

Audit logs provide the authoritative record of system activity. Email notifications communicate relevant events to users or designated personnel.

Security notifications may be generated for:

- New account creation.
- Account activation.
- Password changes or resets.
- Suspicious login activity.
- Account lockouts.
- Account suspension or reactivation.
- Role and permission changes.
- MFA changes.
- Privileged system-setting changes.
- Administrative actions affecting user accounts.

Notifications will be sent only to relevant recipients or designated security contacts.

Emails must not contain passwords, OTPs, confidential support-case descriptions or private staff notes.

Notification delivery status and retry attempts will be tracked separately from the audit record.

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

## 13. Privacy and Data Protection

Support LTU will handle personal and potentially sensitive student information.

The system will provide an appropriate privacy notice explaining how information is collected, used and protected.

The application will record the relevant notice version and acknowledgement details.

Acknowledgement of a privacy notice must not automatically be treated as GDPR consent. The lawful basis for each processing purpose must be determined through the university's applicable data-protection policies and, where necessary, consultation with the Data Protection Officer.

Optional communications consent must be separate from acknowledgement of mandatory privacy information.

The system must avoid collecting unnecessary personal information and should restrict access to confidential information according to role and purpose.

## 14. Security Configuration and Deployment

Sensitive configuration values must not be committed to GitHub.

The `.env` file must remain excluded from source control.

The application must not run in debug mode in production.

Production deployment should use:

- HTTPS.
- Secure secret management.
- Restricted database and file-storage access.
- Appropriate backup protection.
- Controlled administrative access.
- Security monitoring and logging.
- Regular dependency updates.
- A documented recovery process.

## 15. Implementation and Testing Status

The security controls described in this document represent the agreed design and implementation requirements.

At the current development stage, the project has an initial Flask application foundation, environment-based secret configuration and a configured SQLite connection.

The authentication, password hashing, email encryption, MFA, RBAC, session management, account lockout, audit logging and security notification features have not yet been implemented and tested.

These controls will be introduced incrementally during the relevant development modules.

Each implemented security feature must have corresponding tests before it is considered complete.