# Test Execution Log

## 1. Purpose

This document records actual test executions performed during the development of Support LTU.

It preserves test outcomes, execution details, defects, corrections and regression-testing evidence. Results are recorded based on actual test executions rather than planned or expected outcomes.

Failed executions are retained as part of the development history. Corrections and subsequent retest results are recorded separately rather than replacing previous outcomes.

## 2. Test Environment

| Item | Details |
|---|---|
| Project | Support LTU |
| Language | Python 3.12.0 |
| Testing framework | pytest 9.2.0 |
| Database | SQLite |
| Environment | Project virtual environment (`.venv`) |
| Initial test execution date | 4 December 2026 |
| Latest recorded execution date | 14 December 2026 |

## 3. Initial Application Foundation Tests

Test file: `tests/test_app.py`

| Test ID | Test scenario | Result |
|---|---|---|
| UT-APP-001 | Verify that the Flask application is created | PASS |
| UT-APP-002 | Verify that the application secret key is configured | PASS |
| UT-APP-003 | Verify that the SQLite database is configured | PASS |

**Execution result:** 3 tests passed.

## 4. User Model Unit Tests

Test file: `tests/test_user_model.py`

| Test ID | Test scenario | Expected result | First execution |
|---|---|---|---|
| UT-USER-001 | Create a new user without specifying a status | Account defaults to INVITED | PASS |
| UT-USER-002 | Create an invited user without a password | Password hash remains NULL | PASS |
| UT-USER-003 | Create a user without the required encrypted email fields | Database rejects the record | PASS |
| UT-USER-004 | Assign an invalid account status | Database rejects the record | PASS |
| UT-USER-005 | Reuse an existing email lookup hash | Duplicate record is rejected | PASS |

**First execution result:** 5 tests passed.

**Defects identified:** No failures were observed in these five test scenarios during the first recorded execution.

### 4.1 Follow-up Execution

A subsequent test execution initially failed during test collection because of an `IndentationError` in `app/models/user.py` at line 81.

**Defect identified:** Incorrect Python indentation prevented the User model from being imported.

**Correction:** The indentation issue was corrected.

**Retest command:**

`python -m pytest tests/test_user_model.py -v`

**Retest result:** 5 tests passed in 1.65 seconds.

All five User model tests passed following the correction.

## 5. Initial Regression Test Execution

The complete automated test suite was executed after adding the User model tests.

| Test group | Tests | Result |
|---|---:|---|
| Application foundation | 3 | PASS |
| User model | 5 | PASS |
| **Total** | **8** | **PASS** |

**Execution date:** 4 December 2026.

**Result reported:** 8 tests passed.

### 5.1 Follow-up Regression Execution

The complete automated test suite was executed again after correcting the indentation issue in the User model.

**Command:**

`python -m pytest -v`

| Test group | Tests | Result |
|---|---:|---|
| Application foundation | 3 | PASS |
| User model | 5 | PASS |
| **Total** | **8** | **PASS** |

**Execution result:** 8 tests passed in 1.58 seconds.

**Conclusion:** All previously implemented automated tests passed following the correction. No regression failures were observed.

## 6. Role-Based Access Control Model Tests

Test file: `tests/test_role_models.py`

The initial RBAC model test execution covered role uniqueness, permission uniqueness, duplicate assignment prevention and SQLAlchemy relationship behaviour.

### 6.1 Initial RBAC Test Execution

| Test ID | Test scenario | Result |
|---|---|---|
| UT-RBAC-001 | Verify that role names must be unique | PASS |
| UT-RBAC-002 | Verify that permission names must be unique | PASS |
| UT-RBAC-003 | Prevent duplicate user-role assignments | PASS |
| UT-RBAC-004 | Prevent duplicate role-permission assignments | PASS |
| UT-RBAC-005 | Verify user-role relationships | PASS |
| UT-RBAC-006 | Verify role-permission relationships | PASS |

**Command:**

`python -m pytest tests/test_role_models.py -v`

**Execution result:** 6 tests passed in 4.16 seconds.

### 6.2 SQLite Foreign-Key Enforcement

SQLite foreign-key enforcement was initially found to be disabled.

**Initial verification command:**

`python -c "from app import create_app; from app.extensions import db; app = create_app(); ctx = app.app_context(); ctx.push(); print('SQLite foreign-key enforcement:', db.session.execute(db.text('PRAGMA foreign_keys')).scalar()); ctx.pop()"`

**Initial result:** `0` (foreign-key enforcement disabled).

**Correction:** A SQLAlchemy engine connection event was added in `app/extensions.py` to execute `PRAGMA foreign_keys=ON` for SQLite connections.

**Verification result:** `1` (foreign-key enforcement enabled).

### 6.3 Failed Test Execution Following Test-File Editing

During the addition of foreign-key tests, the existing contents of `tests/test_role_models.py` were unintentionally replaced. The file contained only the two new tests and no longer contained the original imports or `app` fixture.

**Command:**

`python -m pytest tests/test_role_models.py -v`

**Execution result:** 2 errors during test setup.

**Defect identified:** Pytest could not locate the `app` fixture because the fixture and required imports were missing from the test file.

**Correction:** The complete test file was restored with its original six tests, required imports, fixture and two additional foreign-key tests.

This failed execution is retained as part of the development and testing history.

### 6.4 Corrected RBAC Test Execution

The restored test file was executed again.

| Test ID | Test scenario | Result |
|---|---|---|
| UT-RBAC-001 | Verify that role names must be unique | PASS |
| UT-RBAC-002 | Verify that permission names must be unique | PASS |
| UT-RBAC-003 | Prevent duplicate user-role assignments | PASS |
| UT-RBAC-004 | Prevent duplicate role-permission assignments | PASS |
| UT-RBAC-005 | Verify user-role relationships | PASS |
| UT-RBAC-006 | Verify role-permission relationships | PASS |
| UT-RBAC-007 | Reject a user-role assignment referencing a nonexistent user | PASS |
| UT-RBAC-008 | Reject a role-permission assignment referencing a nonexistent permission | PASS |

**Command:**

`python -m pytest tests/test_role_models.py -v`

**Execution result:** 8 tests passed in 2.98 seconds.

**Conclusion:** All eight RBAC model tests passed after restoring the test file and enabling SQLite foreign-key enforcement.

## 7. Latest Full Regression Test Execution

The complete automated test suite was executed after the RBAC models and SQLite foreign-key enforcement were implemented.

**Execution date:** 6 December 2026.

**Command:**

`python -m pytest -v`

| Test group | Tests | Result |
|---|---:|---|
| Application foundation | 3 | PASS |
| User model | 5 | PASS |
| RBAC models | 8 | PASS |
| **Total** | **16** | **PASS** |

**Execution result:** 16 tests passed in 10.17 seconds.

**Conclusion:** All 16 automated tests passed. No failures or errors were reported in the latest complete regression execution.

## 8. Testing Limitations

The current automated tests verify application initialisation, selected User model constraints, RBAC model constraints, ORM relationships and selected SQLite foreign-key behaviours.

They do not yet verify:

- Actual AES-256-GCM email encryption and decryption.
- HMAC-SHA256 email lookup generation and verification.
- Argon2id password hashing and verification.
- Login and account activation workflows.
- Role assignment and permission-management workflows.
- Server-side RBAC authorisation and route protection.
- Session management and revocation.
- All foreign-key relationships and deletion policies.
- Persistent database migrations and upgrade behaviour.
- MongoDB integration.
- End-to-end application workflows and security behaviour.

The RBAC tests currently verify rejection of a nonexistent user in `user_roles` and a nonexistent permission in `role_permissions`. They do not establish that every possible foreign-key relationship or deletion rule has been tested.

The model tests use isolated in-memory SQLite databases. They do not constitute verification of a persistent production database.

## 9. Future Test Records

Further test executions will be added as development progresses.

Each new record should preserve:

- Test execution date and environment.
- Test command and test scope.
- Actual test scenarios and outcomes.
- Defects identified during execution.
- Corrections applied.
- Retest and regression results.
- Known limitations and untested functionality.
---

# 10. Authentication and Security Regression Testing — 7 December 2026

## 10.1 Purpose

This testing milestone verifies the authentication and security functionality implemented in the Support LTU application.

The test execution covers the existing application foundation, database models, RBAC models, email security services, password security services, email-domain validation and authentication routes.

Earlier testing records remain unchanged. This section records the latest regression result and additional authentication testing evidence.

## 10.2 Test Environment

| Item | Details |
|---|---|
| Project | Support LTU |
| Operating system | Windows |
| Python version | Python 3.12.0 |
| Test framework | pytest 9.2.0 |
| Application framework | Flask 3.1.3 |
| Database | Isolated SQLite testing database |
| Execution date | 7 December 2026 |
| Command | `python -m pytest -q` |

The test suite uses a testing configuration with an isolated database and test-specific security configuration.

## 10.3 Authentication Test Coverage

The authentication route tests cover the following scenarios:

| Test scenario | Expected behaviour |
|---|---|
| Access dashboard without authentication | Redirect to login |
| Login using valid active account credentials | Authentication succeeds |
| Submit an incorrect password | Failed-login counter increases |
| Submit five consecutive incorrect passwords | Account enters temporary lockout |
| Attempt login during active lockout | Authentication is rejected |
| Login after lockout expiry with valid credentials | Authentication succeeds |
| Logout from an authenticated session | Authentication session is terminated |
| Attempt login using an invited account | Authentication is rejected |

The tests also exercise the application's authentication flow and session handling.

## 10.4 Security Service and Validation Coverage

The overall regression suite includes the security-service and email-domain test modules.

The implemented security services include:

- Argon2id password hashing and verification.
- AES-256-GCM email encryption and decryption.
- HMAC-SHA256 email lookup hashing.
- University email-domain validation.
- Rejection of invalid email-domain inputs.

The earlier test records remain the source of detailed evidence for the individual development stages.

## 10.5 Latest Full Regression Execution

**Execution date:** 7 December 2026

**Command executed:**

```powershell
python -m pytest -q
```

**Actual terminal result:**

```text
..............................................                           [100%]
46 passed in 9.00s
```

**Result: 46 tests passed.**

The full automated regression suite completed successfully with 46 passing tests in 9.00 seconds.

No failing tests were reported in this execution.

## 10.6 Test Collection Issue and Correction

During preparation of the authentication route tests, an initial test-file version produced a collection error:

```text
NameError: name 'locked_until' is not defined
```

The cause was an incorrectly placed timezone-related statement outside the relevant test function.

The test file was corrected by moving the lockout timestamp setup into the appropriate test scope and handling SQLite datetime values consistently.

The corrected test suite subsequently completed successfully.

This was a test-code collection issue rather than a confirmed application runtime defect.

The original failure is retained here as part of the development and testing history.

## 10.7 Regression Result Summary

| Area | Latest recorded result |
|---|---|
| Application foundation | Included in full regression |
| User model | Included in full regression |
| RBAC models | Included in full regression |
| Email-domain validation | Included in full regression |
| Security services | Included in full regression |
| Authentication routes | Included in full regression |
| Full regression suite | 46 passed |

The total above represents the complete pytest execution. Individual test counts by module are not stated here because the recorded terminal output provides the overall total.

## 10.8 Remaining Testing Requirements

The following functionality still requires implementation and corresponding tests:

1. Student and Staff invitation generation and renewal.
2. Invitation token validation and account activation.
3. Activation OTP generation, verification and expiry.
4. Password-reset OTP and password recovery.
5. MFA enrolment, TOTP verification and recovery codes.
6. Complete server-side RBAC enforcement.
7. Object-level authorisation for student and support-request records.
8. Role-specific session timeout enforcement.
9. Concurrent-session limits and revocation.
10. Session revocation following password resets and account changes.
11. Audit-log creation, access control and completeness.
12. Security notification delivery and failure handling.
13. Secure file-upload validation and access restrictions.
14. Production configuration and deployment security.

These requirements must not be recorded as passing tests until their corresponding functionality has been implemented and tested.

## 10.9 Testing Evidence and Integrity

The project maintains its earlier test execution records, including initial failures, corrections and successful retests.

The latest result is recorded using the actual terminal output from the 7 December 2026 execution.

No test results have been fabricated or inferred from planned functionality.

Future test records should include:

- Execution date.
- Test environment.
- Command or test procedure.
- Actual result.
- Expected result.
- Defects identified.
- Corrective action.
- Retest outcome.
### 10.10 Latest Regression Retest — 7 December 2026

Following the documentation updates, the full automated regression suite was executed again.

**Command:**
```powershell
python -m pytest -q
```

**Actual result:**
```text
.............................................. [100%]
46 passed in 12.84s
```

**Outcome:** All 46 tests passed. No regression failures were reported.

## 9 December 2026 — Database Migration Verification

### Migration setup
- Flask-Migrate and Alembic initialised successfully.
- Initial migration generated: `e47958a1894f`.
- Five application tables detected in the initial migration.
- Migration successfully applied to SQLite.
- Migration revision verified as `e47958a1894f (head)`.

### Database verification
- Verified all five application tables.
- Verified the `alembic_version` table.
- Verified the four standard roles were created.
- No migration errors reported.

### Regression testing

Command:

`python -m pytest -q`

Result:

`46 passed in 9.61s`

Status: PASS

This execution confirms that the documentation updates did not coincide with any failing automated tests. The previous 46-test execution record remains preserved.

This preserves a traceable testing history for the project report and demonstration.

## 14 December 2026 — Latest Full Test Suite

The complete pytest suite was run using the project virtual environment. This is the latest verified full-suite result.

**Command actually run:**

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

**Actual result:**

```text
118 passed in 33.42s
```

All 118 tests passed, with no failures.

The task supplied `..venv\Scripts\python.exe -m pytest -q`, but that path did not resolve in PowerShell. The successful run used the existing `.venv` interpreter shown above. The earlier 46-test results remain in this log as historical records; this 118-test run supersedes them as the latest full-suite result.

## 14 December 2026 - MFA Security Regression Suite

After the MFA security changes, the complete test suite was run again using the project virtual environment.

**Command actually run:**

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

**Actual result:**

```text
140 passed in 26.63s
```

All 140 tests passed. Pytest reported two deprecation warnings from `migrations/env.py` calling Flask-SQLAlchemy's `get_engine()`; there were no test failures.

This is the latest full-suite result and supersedes the earlier 118-test and 46-test results as the current regression result. Those earlier executions remain recorded above as historical results.


## 14 December 2026 - Latest Full Suite Retest

After the final MFA throttle adjustment, the complete suite was run again from the project virtual environment.

**Command actually run:**

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

**Actual result:**

```text
141 passed, 2 warnings in 30.09s
```

All 141 tests passed. The two warnings are deprecation warnings from `migrations/env.py` using Flask-SQLAlchemy's `get_engine()`.

This is the latest full-suite result. It supersedes the earlier 140-, 118- and 46-test results as the current regression result; those execution records remain above as history.

## 14 December 2026 - Final Security and Dashboard Corrections

After the session, invitation-management and dashboard corrections, the complete test suite was run with the project virtual environment.

**Command:**

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

**Actual result:**

```text
144 passed, 2 warnings in 30.00s
```

All 144 tests passed. Pytest reported two deprecation warnings from `migrations/env.py` calling Flask-SQLAlchemy's `get_engine()`. This is the latest full-suite result; earlier results in this log remain as historical records.
