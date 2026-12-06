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
| Latest recorded execution date | 6 December 2026 |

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