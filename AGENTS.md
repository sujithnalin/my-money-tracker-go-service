# Agent Instructions — My Money Tracker Go Service

## Mission
Build a secure, maintainable identity/authentication service for the My Money Tracker platform using Go and Echo. Follow the project documentation as the source of truth.

## Read first
1. `README.md`
2. `docs/requirements.md`
3. `docs/architecture.md`
4. `docs/api-specification.md`
5. `docs/database-design.md`
6. `docs/security.md`
7. `docs/testing-strategy.md`
8. `docs/deployment.md`

## Stack and constraints
- Go 1.25+ (confirm toolchain availability before pinning).
- Echo HTTP framework.
- PostgreSQL, pgx v5, sqlc, migrations.
- Argon2id password hashing.
- JWT access tokens signed with ES256 (see ADR-005); validate issuer, audience, expiry, and algorithm.
- Opaque, random refresh tokens; store only hashes; rotate on use and detect reuse.
- OpenAPI 3.1; structured logs via `log/slog`; OpenTelemetry; Prometheus-compatible metrics.
- Docker; target deployment GCP Cloud Run + Cloud SQL + Secret Manager.
- Email-based password reset is in scope. It verifies pending email addresses and atomically revokes sessions and increments the access-token version. Active and pending-verification accounts are eligible; locked, disabled, suspended, and deleted accounts are not.
- Email verification remains in scope. Users must verify their email before they can log in. Successfully completing a password reset also verifies the email address.
- Reset tokens must be high-entropy, single-use, time-limited, stored only as hashes, and never logged. Reset requests must resist account enumeration and be protected against abuse.
- Email integration should be abstracted and not block core domain tests.
- Do not add Redis unless a documented requirement/ADR justifies it.
- Access-token versions are checked on every protected identity API request; fail closed if current state is unavailable. Future consumers must use the documented internal check.

## Architecture rules
- Use Clean/Hexagonal Architecture with transport, application/use-case, domain, and infrastructure boundaries.
- Keep domain/application logic independent of Echo, PostgreSQL drivers, JWT library, and email provider.
- Prefer small interfaces at dependency boundaries and constructor-based dependency injection.
- Avoid global mutable state, unnecessary frameworks, premature abstractions, and oversized packages.
- Use context.Context throughout I/O paths; use graceful shutdown.
- Return typed/domain errors and map them to stable API error responses in transport.
- Use database transactions for atomic workflows; consider transactional outbox for reliable email/event delivery.

## Security rules
- Never log passwords, raw access/refresh tokens, verification tokens, secrets, or unnecessary personal data.
- Never store plaintext passwords or raw refresh/verification tokens.
- Validate JWT issuer, audience, signature, expiry, and algorithm explicitly.
- Normalize email consistently; enforce uniqueness in database.
- Protect login/register/verification endpoints against abuse and enumeration.
- Do not implement security controls by relying only on client-side validation.
- Keep secrets out of source code and test fixtures; use env/config for local and Secret Manager for production.
- Review `docs/security.md` before changing auth/token flows.

## Engineering workflow
- Make small, reviewable changes; explain the plan before broad refactors.
- Update OpenAPI, docs, migrations, tests, and code together when behavior changes.
- Use `gofmt`, `go vet`, linting, unit tests, and integration tests as appropriate.
- Add tests for success, validation, failure, authorization, concurrency, and security edge cases.
- Never silently change API contracts or database schema.
- Add an ADR in `docs/architecture.md` or a separate ADR file for significant decisions.
- Do not claim tests ran unless they actually ran; report commands and outcomes.
