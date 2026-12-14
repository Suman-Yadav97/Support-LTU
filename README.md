# Support LTU

Support LTU is a student support management system being built for Leeds Trinity University. It gives students and university staff one place to raise and manage support requests and to handle the related admin work. Its accounts are protected by invitation-only sign-up, encrypted personal data and multi-factor authentication.

It is a Flask application backed by SQLite, with Alembic migrations and a pytest suite.

## Features

- **Invitation-based accounts.** Users can't register themselves. An authorised user invites them by university email, and they activate their account with a one-time email code, a password that meets the policy, and acknowledgement of the privacy notice.
- **Four fixed roles.** Student, Staff, Admin and Superadmin. Permissions are checked on the server, not only hidden in the navigation.
- **Access Groups.** Named groups of permissions that can be given to roles or users, but never beyond what a role is allowed.
- **Module availability controls.** Admins can switch portal modules on or off for each role, and every change is audited.
- **Support requests.** Students submit requests. Staff are assigned and move them through the statuses `Active` → `In Progress` → `Resolved` → `Closed`. Comments are visible to the request owner and the assigned caseworkers, and every status change is kept in a history.
- **System Users.** Searchable, filterable account management, scoped by role, with audited soft deactivation.
- **Dashboard and profile.** A dashboard summary for each role and a user profile page.

### Security highlights

- Passwords are hashed with Argon2id. The policy is 7–20 characters with upper case, lower case, a digit and a special character, and no spaces.
- Email addresses are stored encrypted, with a separate keyed hash (HMAC) for lookups. Only `@leedstrinity.ac.uk` addresses are accepted.
- TOTP multi-factor authentication is required for Staff, Admin and Superadmin. MFA secrets are encrypted under their own key, and codes can't be replayed.
- Invitation tokens and one-time codes are hashed. One-time codes are also peppered.
- Sessions are stored on the server, forms are protected against CSRF, cookies are `HttpOnly` and `SameSite=Lax`, and authentication endpoints are rate-limited.
- Security-relevant actions are written to an audit log.

## Tech stack

| Area | Technology |
|---|---|
| Backend | Python 3.12, Flask 3 |
| Database | SQLite via Flask-SQLAlchemy / SQLAlchemy 2 |
| Migrations | Alembic via Flask-Migrate |
| Auth | Flask-Login, Argon2 (`argon2-cffi`), `pyotp` + `qrcode` for TOTP |
| Security | Flask-WTF (CSRF), Flask-Limiter, Flask-Session, `cryptography` |
| Frontend | Jinja2 templates, HTML/CSS |
| Dev email | [Mailpit](https://github.com/axllent/mailpit), run locally as a standalone application or via Docker Compose |
| Tests | pytest |

## Project structure

```text
Support-LTU/
├── app/
│   ├── __init__.py          # Application factory and CLI commands (init-db, create-superadmin)
│   ├── extensions.py        # db, login manager, sessions, CSRF, rate limiter, migrations
│   ├── models/              # User, Role/Permission, AccessGroup, Invitation, UserMFA,
│   │                        # SupportRequest, AuditLog
│   ├── routes/              # Blueprints: auth, invitations, profile, system_users,
│   │                        # access_groups, support_requests, settings
│   ├── services/            # Business and security logic (access control, encryption,
│   │                        # MFA, passwords, invitations, email delivery, ...)
│   ├── templates/           # Jinja2 templates
│   └── static/              # CSS and images
├── migrations/              # Alembic migration scripts
├── tests/                   # pytest suite
├── documentation/           # Design, security and testing documents
├── config.py                # Configuration, loaded from environment / .env
├── run.py                   # Development entry point
├── compose.yaml             # Local Mailpit SMTP service
├── requirements.txt
└── .env.example             # Template for local environment variables
```

## Getting started

### Prerequisites

- Python 3.12 (the development environment used for this project).
- Docker, optional, to run Mailpit using Docker Compose. Mailpit can also be run directly on Windows without Docker.

### 1. Create a virtual environment and install dependencies

```bash
python -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Configure the environment

Copy the example file:

```bash
cp .env.example .env             # Windows: Copy-Item .env.example .env
```

Then replace each placeholder in `.env` with a real secret. Each key must be different from the others.

| Variable | What it is |
|---|---|
| `SECRET_KEY` | Flask signing secret (any long random string) |
| `EMAIL_ENCRYPTION_KEY` | Base64 encoding of 32 random bytes, used to encrypt stored email addresses |
| `EMAIL_LOOKUP_HMAC_KEY` | Base64 encoding of 32 random bytes, used for email lookup hashes |
| `MFA_ENCRYPTION_KEY` | Base64 encoding of 32 random bytes, used to encrypt TOTP secrets |
| `OTP_PEPPER` | Secret pepper for one-time codes. **Required**: it is blank in `.env.example`, and invitations fail until it is set |
| `MAIL_*` | SMTP settings. The defaults point to local Mailpit |
| `SESSION_COOKIE_SECURE` | Set to `true` when serving over HTTPS |

To generate a suitable Base64 key:

```bash
python -c "import base64, os; print(base64.b64encode(os.urandom(32)).decode())"
```

The app won't start if `SECRET_KEY` is missing or the MFA key is missing, invalid, or reused from another key.

> Never commit `.env`. It is already listed in `.gitignore`.

### 3. Set up the database

```bash
export FLASK_APP=run.py          # Windows PowerShell: $env:FLASK_APP="run.py"
flask db upgrade                 # build the schema in instance/support_ltu.db
flask init-db                    # seed the four roles and the access-control policy
flask create-superadmin          # create the first Superadmin (interactive, one-time)
```

`create-superadmin` asks for a `@leedstrinity.ac.uk` email, a name, an optional contact number and a password. It only works while no Superadmin exists.

### 4. Start Mailpit (optional but recommended)

Mailpit was installed and tested locally as a standalone Windows application, without Docker. Start it in a separate PowerShell terminal:

```powershell
& "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\axllent.mailpit_Microsoft.Winget.Source_8wekyb3d8bbwe\mailpit.exe"
```

Keep that terminal open while testing the application. The Mailpit inbox is available at <http://127.0.0.1:8025>, and SMTP listens on `127.0.0.1:1025`.

Alternatively, if Docker is installed, Mailpit can be started using:

```bash
docker compose up -d mailpit
```

Captured emails, such as invitations and verification codes, appear in the Mailpit inbox. Nothing is delivered to real inboxes when using this local SMTP configuration. See [`documentation/LOCAL_DEVELOPMENT.md`](documentation/LOCAL_DEVELOPMENT.md).

### 5. Run the app

```bash
python run.py                    # or: flask run
```

Open <http://127.0.0.1:5000> and log in as the Superadmin. You'll be asked to set up TOTP MFA with an authenticator app on your first login.

## Running tests

```bash
python -m pytest
```

The tests use an isolated in-memory database and a stand-in for email delivery, so they don't need `.env` secrets, Mailpit or network access.

**Latest recorded automated test result:** 169 passed, 2 warnings, in approximately 117 seconds. The warnings relate to a Flask-SQLAlchemy deprecation in the migration environment; they were not test failures.

## Main routes

| Path | Purpose |
|---|---|
| `/login`, `/logout` | Sign in / sign out |
| `/mfa/setup`, `/mfa/verify` | TOTP enrolment and verification |
| `/dashboard` | Role-scoped dashboard |
| `/profile` | Current user's profile |
| `/invitations/manage` | Send and resend invitations |
| `/invitations/<token>` | Accept an invitation and activate an account |
| `/users` | System Users management |
| `/support-requests` | List, create and view support requests |
| `/settings/manage` | Module availability settings |
| `/settings/access-groups` | Access Group management |

## Documentation

More detailed design notes are in [`documentation/`](documentation/):

- [Project overview](documentation/PROJECT_OVERVIEW.md)
- [System architecture](documentation/SYSTEM_ARCHITECTURE.md)
- [Database design](documentation/DATABASE_DESIGN.md)
- [Security implementation](documentation/SECURITY_IMPLEMENTATION.md)
- [Caching and availability](documentation/CACHING_AND_AVAILABILITY.md)
- [Testing strategy](documentation/TESTING_STRATEGY.md) and [test execution log](documentation/TEST_EXECUTION_LOG.md)
- [Local development email](documentation/LOCAL_DEVELOPMENT.md)

## Project status

Support LTU is under active development and is **not yet production-ready**. Planned work described in the documentation includes a MongoDB content store (knowledge base, FAQs, announcements), a read-only cache for when the database is unavailable, and choosing a production email provider. A password-reset and account-recovery feature has not been approved or implemented and is not currently part of the agreed scope.

The development configuration (SQLite, Mailpit, in-memory rate limiting, `debug=True`) is intended for local use only.
