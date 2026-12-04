# Caching and Availability Design

## 1. Purpose

This document defines the caching and availability strategy for Support LTU.

The system should allow authorised users to view selected previously retrieved support-request information when the primary SQLite database is temporarily unavailable.

The caching mechanism is intended to improve information availability during temporary outages. It must not replace SQLite as the authoritative source of operational data.

## 2. Caching Objectives

The caching mechanism will aim to:

- Preserve access to selected support-request information during temporary database outages.
- Refresh cached information once per day.
- Retain the last successfully generated snapshot if a refresh fails.
- Display when the cached information was last updated.
- Protect cached information using encryption and access controls.
- Prevent outdated cached information from overwriting current database records.
- Make it clear when users are viewing cached rather than live information.

## 3. Primary Data Source

SQLite will remain the authoritative source for operational and confidential information.

The cache will contain a limited snapshot of selected support-request information retrieved from SQLite.

The cache must not become an alternative source of truth. Any differences between cached information and the live database must be resolved in favour of the live database when it becomes available.

## 4. Daily Cache Refresh

The system will refresh the cache once per day.

The planned refresh process is:

1. Start the scheduled refresh process.
2. Check whether the primary SQLite database is accessible.
3. Retrieve the approved support-request information.
4. Validate the retrieved data.
5. Generate a new cache snapshot.
6. Protect the snapshot using the agreed encryption and access-control mechanisms.
7. Replace the previous snapshot only after the new snapshot has been generated and validated successfully.
8. Record the refresh timestamp and result.

If the refresh process fails, the system must retain the last successfully generated snapshot.

A failed refresh must never replace a valid snapshot with incomplete or corrupted data.

The refresh schedule and exact execution mechanism will be selected during implementation.

## 5. Behaviour During Database Outages

If SQLite becomes unavailable, the system should attempt to use the most recent valid cache snapshot.

During an outage:

- Only authorised users may access cached information.
- The interface must clearly indicate that the information is cached and may be outdated.
- The last successful refresh timestamp must be displayed.
- The application must not present cached information as live database data.
- The cache must remain read-only.
- The application must not attempt to overwrite authoritative records using stale cached information.

If no valid cache snapshot exists, the application must display an appropriate availability message rather than inventing or presenting incomplete information.

## 6. Read-Only Cache Policy

The initial implementation will use a read-only cache.

Users may view permitted cached information, but changes made while the primary database is unavailable will not be treated as successfully saved.

The application must not silently accept support-request updates, assignments, status changes or other operational writes during an outage.

A future enhancement could introduce a durable write queue or outbox mechanism. Such a mechanism would require additional controls for retry handling, duplicate prevention, conflict resolution and data integrity.

It is not part of the initial implementation.

## 7. Data Included in the Cache

The cache will contain only the minimum information required for the approved fallback use cases.

The exact fields and data scope will be finalised during implementation.

Potentially suitable information includes selected support-request identifiers, non-sensitive status information, permitted timestamps and limited operational summaries.

Confidential case descriptions, private staff notes, authentication credentials, MFA secrets and other unnecessary sensitive information must not be included by default.

Any sensitive information that is approved for caching must have a documented purpose, appropriate access restrictions and encryption protection.

## 8. Cache Security

The cache must be protected against unauthorised access, modification and disclosure.

The implementation will consider:

- Encryption at rest.
- Access controls consistent with the application's RBAC model.
- Restricted access to cache files or storage.
- Secure handling of encryption keys.
- Protection of cached data and backups.
- Appropriate retention and deletion policies.
- Audit logging of relevant access and administrative operations.

The cache must not expose information to users who would not be authorised to view the corresponding information in the primary database.

## 9. Recovery When SQLite Becomes Available

When SQLite becomes available again:

1. The application will reconnect to the primary database.
2. Normal live database operations will resume.
3. The application will retrieve current information from SQLite.
4. Cached information will no longer be used as a substitute for live records.
5. The next scheduled refresh will generate a new snapshot.

The cache must never automatically write stale information back into SQLite.

Any future queued-write functionality must have a separate reconciliation and conflict-resolution design.

## 10. Monitoring and Error Handling

The system should record relevant cache operations, including:

- Refresh started.
- Refresh completed successfully.
- Refresh failed.
- Previous snapshot retained.
- Cache accessed during a database outage.
- Cache unavailable or invalid.
- Primary database connection restored.

The application should record useful diagnostic information without exposing confidential student information or secrets in logs.

The user interface should communicate availability clearly and avoid displaying technical database errors to end users.

## 11. Technology Selection

The exact caching technology and storage location have not yet been finalised.

The selection will consider:

- Compatibility with the Flask application.
- Persistent storage requirements.
- Encryption and access-control capabilities.
- Deployment environment.
- Backup and recovery requirements.
- Operational complexity.
- Future scalability.

The caching mechanism will remain separate from the primary SQLite database and the MongoDB content store.

## 12. Implementation and Testing Status

The caching and availability strategy is currently a design requirement.

The current application foundation does not yet implement the cache, scheduled refresh, outage fallback or recovery process.

These features will be implemented and tested during the relevant development module.

Testing must include successful refreshes, failed refreshes, retention of the last valid snapshot, database outages, access restrictions, stale-data visibility and recovery to live database operations.