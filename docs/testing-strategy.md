# Testing Strategy

- Unit tests: email normalization, password policy/hash, account-state rules, token digests, JWT claim validation, and use-case outcomes.
- PostgreSQL integration tests: clean migrations, normalized-email uniqueness under concurrency, one-time token expiry/replay/purpose, refresh rotation/reuse races, reset atomicity and account eligibility, rate-limit coordination, and exclusive outbox leases.
- HTTP tests: request validation, stable errors, anti-enumeration, POST-body token handling, verified-login gate, JWT middleware/version checks, service authentication, health, and OpenAPI conformance.
- End-to-end: register → verify → login → refresh; reset → old session and access token rejected → login with new password; provider outage → retryable outbox.
- Security checks: secrets absent from database/audit/logs, wrong issuer/audience/algorithm rejected, dependency/container scans, bounded hashing and input sizes.
- Run `gofmt`, `go vet ./...`, `go test ./...`, `go test -race ./...`, migration integration checks, and OpenAPI validation. Production load testing must validate the protected-request database check against explicitly configured latency/availability budgets before rollout.

Use synthetic credentials. Email tests capture messages without contacting an external provider.
