# Requirements

## First release

This backend identity API supports registration, email verification, login, refresh-token rotation, password recovery, audit, and health checks. No frontend or downstream service is included.

- Register with a normalized unique email and Argon2id password; return account identity/status only.
- Send a random single-use verification token; persist only its digest. Resend is generic and rate limited.
- Require verified, active accounts for login. Issue ES256 access JWTs and opaque rotating refresh tokens whose digests alone are stored.
- Password-reset requests return the same response for known and unknown addresses. Active and pending-verification users may reset; reset verifies email and activates pending accounts. Locked, disabled, suspended, and deleted accounts cannot reset.
- A successful reset atomically updates the password, verifies email, revokes sessions, increments token version, records audit, and queues email work.
- Protected identity routes compare JWT token version against PostgreSQL on every request and fail closed. Future consumers must use the internal revocation contract.
- Never log or persist raw passwords or token secrets. All flows use bounded input, shared database throttling, and stable error responses.

## Non-functional requirements

Go 1.25+, Echo, PostgreSQL/pgx, sqlc-compatible SQL, migrations, Argon2id, OpenAPI 3.1, `slog`, OpenTelemetry, Prometheus metrics, Docker, and a GCP Cloud Run/Cloud SQL deployment target. Protected routes require a live database check. Production latency/availability budgets and email provider settings must be set before rollout.

## Account states

`pending_verification`, `active`, `locked`, `disabled`, `suspended`, `deleted`. Only active verified accounts authenticate. Reset may transition pending verification to active; it never overrides administrative states.
