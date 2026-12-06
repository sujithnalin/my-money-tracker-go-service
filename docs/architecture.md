# Architecture

The service uses clean/hexagonal boundaries: Echo transport, application use cases, domain rules, and infrastructure adapters. Domain and application packages do not depend on Echo, PostgreSQL drivers, JWT libraries, or email providers. PostgreSQL is the source of truth for users, sessions, token versions, one-time tokens, throttles, audit, and outbox.

Registration writes user, verification digest, audit, and encrypted outbox payload in one transaction. Verification consumes a purpose-bound digest once. Login creates a session and refresh digest. Refresh rotation serializes on the token row; reuse revokes its family. Reset consumes the reset digest, changes password, verifies/activates an eligible account, revokes sessions, increments token version, and writes audit/outbox atomically.

Protected identity routes validate ES256 JWT claims, then compare the token's `ver` claim to the current PostgreSQL token version. Database errors fail closed. The internal `/api/v1/internal/token-status` endpoint is reserved for authenticated service callers and returns only status/version. No downstream consumers currently exist.

Email work uses an encrypted, expiring transactional outbox. A separately scheduled Cloud Run Job leases batches and dispatches them through the configured provider. Email delivery is injected behind a port. PostgreSQL-backed keyed throttles coordinate Cloud Run instances; Redis is not used.

## Decisions

- ADR-001: Echo HTTP framework.
- ADR-002: PostgreSQL for durable identity state.
- ADR-003: SQL-first queries and pgx v5; sqlc generation is supported.
- ADR-004: Argon2id password hashing.
- ADR-005: ES256 access-token signing.
- ADR-006: Opaque refresh credentials, digest at rest, rotation and reuse detection.
- ADR-007: Clean/Hexagonal architecture.
- ADR-008: Cloud Run and Cloud SQL deployment.
- ADR-009: Password reset is in the first release.
- ADR-010: Online token-version checks provide immediate identity-service revocation.
- ADR-011: Encrypted transactional outbox delivery.
