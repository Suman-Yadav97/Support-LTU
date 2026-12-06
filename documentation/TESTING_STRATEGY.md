# Testing Strategy

## 1. Purpose

This document defines the testing approach for Support LTU, a Flask-based Student Support Management System.

Testing is performed throughout development to verify that individual components work correctly, integrated components communicate as expected, and the completed application satisfies its functional and security requirements.

Testing evidence will be retained to support quality assurance, defect tracking, project evaluation and academic reporting.

## 2. Testing Objectives

The main objectives are to:

- Verify that implemented features meet their documented requirements.
- Identify defects as early as possible.
- Validate authentication, authorisation and data protection controls.
- Confirm that changes do not break previously implemented functionality.
- Maintain repeatable and traceable test evidence.
- Demonstrate the reliability and quality of the completed system.

## 3. Testing Levels

### 3.1 Unit Testing

Individual functions, classes, methods and models are tested independently.

Examples include:
- User model validation.
- Password hashing and verification.
- Email encryption and decryption.
- Account status validation.
- Permission-checking functions.

Tool: pytest.

### 3.2 Integration Testing

Tests verify that multiple application components work together correctly.

Examples include:
- Authentication services interacting with the database.
- User accounts working with role assignments.
- Support cases interacting with assignment and notification services.

### 3.3 Functional Testing

Tests verify that application features behave according to the documented requirements.

Examples include:
- User login and logout.
- Invitation acceptance.
- Password recovery.
- Support request submission and management.

### 3.4 Security Testing

Security tests verify that the system protects accounts, confidential information and restricted functionality.

Examples include:
- Password storage and verification.
- Role-based access restrictions.
- Session invalidation.
- Login rate limiting and account lockout.
- Input validation and CSRF protection.

### 3.5 System Testing

The complete application is tested as an integrated system to verify that its major workflows operate correctly.

### 3.6 User Acceptance Testing

User acceptance testing evaluates whether the application meets the needs of its intended users and stakeholders.

This will be conducted when the application has sufficient functionality for meaningful evaluation.

## 4. Testing Tools and Environment

| Tool | Purpose |
|---|---|
| Python 3.12 | Application runtime |
| pytest | Automated test execution |
| Flask testing utilities | Application and request testing |
| SQLite | Test database and relational data validation |
| Git | Version control and tracking changes |
| VS Code | Development and test execution |

Automated database tests should use isolated test databases to avoid changing development or production data.

## 5. Test Development Approach

Testing follows this process:

1. Identify the requirement or component being tested.
2. Define test scenarios and expected results.
3. Implement the relevant functionality and automated tests.
4. Execute the tests and preserve the original results.
5. Investigate and record any failures.
6. Correct identified defects.
7. Execute the relevant tests again.
8. Run regression tests where appropriate.
9. Record the final outcome.

## 6. Test Evidence and Defect Management

Test cases will have unique identifiers and record the scenario, expected result, actual result and execution status.

Original test results will be retained, including failures. Where a defect is identified, its cause, correction and retest outcome will be documented.

Only tests that have actually been executed will be marked as passed.

## 7. Regression Testing

Previously implemented tests will be rerun when changes could affect existing functionality.

The complete automated test suite will also be executed at important development milestones.

## 8. Testing Status

Testing is being carried out progressively alongside implementation.

The initial application foundation and User model have undergone automated testing. Further testing will be added as authentication, authorisation, support management and other modules are developed.

The current execution results are maintained in `TEST_EXECUTION_LOG.md`