# My Money Tracker — Go Authentication Service

A standalone identity/authentication microservice for My Money Tracker, built with Go and Echo.

## Current scope
- Email registration and verification; verified email is required for login
- Login with short-lived ES256 access JWTs and rotating opaque refresh tokens
- Email-based password reset; reset links also verify the email and revoke existing sessions
- Immediate access-token revocation on protected identity API routes
- PostgreSQL-backed audit, outbox, and abuse throttling

This repository provides a backend API only. It does not include a frontend or downstream services.

## Technology
Go 1.26; Echo; PostgreSQL; pgx; sqlc; Argon2id; ES256 JWTs; OpenAPI 3.1; slog; OpenTelemetry; Prometheus-compatible metrics; Docker; GCP Cloud Run and Cloud SQL.

## Repository map
- `AGENTS.md` — instructions for coding agents
- `docs/` — architecture and engineering specifications
- `.github/copilot-instructions.md` — GitHub Copilot guidance
- `cmd/` — executable entry points
- `internal/` — application implementation (private packages)
- `pkg/` — only reusable packages that are intentionally public; keep minimal
- `migrations/` — SQL schema migrations
- `tests/` — integration and end-to-end tests

## Getting started
Run `go run ./cmd/dev-secrets` once to create a local `.env` and ES256 key, then start PostgreSQL and Mailpit with `docker compose up -d`. Apply migrations with `make migrate-up`, then start the API and outbox worker with `make run` and `make worker`. View captured messages at `http://localhost:8025`. The local SMTP connection is intentionally unencrypted and must never be used outside local development; production requires STARTTLS. Run PostgreSQL-backed tests with `TEST_DATABASE_URL` set to a disposable database.

For local troubleshooting, set `LOG_LEVEL=debug` in `.env` and restart the API with `make run`. Failed requests then include Go stack traces in the JSON logs, correlated by request ID and, when available, OpenTelemetry trace ID. Request bodies, passwords, tokens, and authorization headers are never logged. To export spans, set `OTEL_EXPORTER_OTLP_ENDPOINT` to an OTLP/HTTP collector URL.

`data/common-passwords.txt` is a small development seed list. Configure `PASSWORD_BLOCKLIST_FILE` to a maintained local compromised-password list before deployment.

## Documentation
See `docs/requirements.md`, `docs/architecture.md`, `docs/api-specification.md`, `docs/database-design.md`, `docs/security.md`, `docs/testing-strategy.md`, and `docs/deployment.md`.
