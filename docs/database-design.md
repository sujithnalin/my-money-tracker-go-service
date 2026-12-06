# Database Design

PostgreSQL migrations are versioned under `migrations/`; SQL is parameterized and compatible with pgx v5/sqlc. UUID keys and `timestamptz` are used.

Tables: `users` (normalized unique email, Argon2id hash, state, verified time, token version); `sessions`; `refresh_tokens` (digest, family, consumed/replaced/revoked times); `one_time_tokens` (digest, purpose, user, expiry, consumed/superseded); `rate_limits` (keyed pseudonymous subject and window); `audit_events` (strictly secret-free metadata); and `outbox_events` (encrypted expiring payload, lease, attempts, delivery state).

Registration, verification, refresh rotation, reset, and outbox enqueue use transactions. Constraints enforce email uniqueness, state and purpose enums, token digest uniqueness, and foreign-key lifecycle. Refresh reuse revokes the token family. Reset updates password, verified state, sessions, token version, audit, and outbox in one transaction. Outbox workers claim rows with leases and `SKIP LOCKED`.

Raw passwords and token secrets are never stored. Cleanup uses expiry/retention indexes and bounded batches so worker passes do not scan or delete unbounded tables; audit retention is deployment policy.
