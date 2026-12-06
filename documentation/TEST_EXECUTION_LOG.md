# Test Execution Log

## 1. Purpose

This document records actual test executions performed during the development of Support LTU.

It preserves test outcomes, execution details and regression-testing evidence. Results are recorded based on actual test executions rather than planned or expected outcomes.

## 2. Test Environment

| Item | Details |
|---|---|
| Project | Support LTU |
| Language | Python 3.12.0 |
| Testing framework | pytest 9.2.0 |
| Database | SQLite |
| Environment | Project virtual environment (`.venv`) |
| Test execution date | 4 December 2026 |

## 3. Initial Application Foundation Tests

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
### Follow-up Execution

A subsequent test execution initially failed during test collection because of an `IndentationError` in `app/models/user.py` at line 81.

**Defect identified:** Incorrect Python indentation prevented the User model from being imported.

**Correction:** The indentation issue was corrected.

**Retest command:**
`python -m pytest tests/test_user_model.py -v`

**Retest result:** 5 tests passed in 1.65 seconds.

All five User model tests passed following the correction.
## 5. Regression Test Execution

The complete automated test suite was executed after adding the User model tests.

| Test group | Tests | Result |
|---|---:|---|
| Application foundation | 3 | PASS |
| User model | 5 | PASS |
| **Total** | **8** | **PASS** |

**Execution date:** 4 December 2026.

**Result reported:** 8 tests passed.
### Follow-up Regression Execution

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
## 6. Testing Limitations

The current User model tests verify database constraints and basic model behaviour.

They do not yet verify:
- Actual AES-256-GCM email encryption and decryption.
- HMAC-SHA256 email lookup generation.
- Argon2id password hashing and verification.
- Login and account activation workflows.
- Role-based permissions.
- Session management and revocation.

These tests will be introduced when the corresponding functionality is implemented.

## 7. Future Test Records

Further test executions will be added as development progresses.