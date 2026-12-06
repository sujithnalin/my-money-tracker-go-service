---
title: User Registration, Verification, Login, and Password Reset - Plan
type: feat
date: 2026-11-24
topic: registration-verification-login-password-reset
execution: code
artifact_contract: ce-unified-plan/v1
product_contract_source: ce-brainstorm
deepened: 2026-11-24
---

# User Registration, Verification, Login, and Password Reset - Plan

## Goal Capsule

- **Objective:** My Money Tracker users can create accounts, verify their email, sign in, and recover account access through the identity service.
- **Means:** A Go backend API, with no frontend work in this plan.
- **Product authority:** The user's confirmed first-release decisions govern scope. Email password reset is in scope despite older project documents that excluded it; those documents must be updated before implementation.
- **Open blockers:** None. The platform currently has no downstream JWT-consuming services, so consumer integration is deferred until one is introduced.

---

## Product Contract

### Summary

The identity API will support account registration, email verification, login, and email-based password reset. Users must verify their email before login; completing a password reset also verifies the email and permits login with the new password.

### Problem Frame

The repository has no implemented registration or login service, so client applications cannot create My Money Tracker accounts or authenticate their users through a shared identity API. Password reset is also excluded from the existing project documentation, leaving no account recovery path in the documented first release.

### Actors

- A1. **User:** Creates an account, verifies an email address, signs in, or requests account recovery.
- A2. **Client application:** Calls the identity API and presents its results to the user.
- A3. **Email delivery provider:** Delivers verification and password-reset messages through the service's email abstraction.

### Requirements

**Registration and email verification**

- R1. The API accepts registration with an email address and password, normalizes the email consistently, and prevents duplicate normalized addresses.
- R2. Successful registration creates an account with a securely hashed password and returns the user ID, email, status, and creation time without exposing credentials or tokens.
- R3. The service sends a high-entropy, single-use, time-limited verification link and stores only a hash of its token.
- R4. Users can request another verification message; the response must resist account enumeration and the flow must be rate limited.

**Login and session credentials**

- R5. The API rejects login until the user's email is verified.
- R6. Successful login issues a short-lived, asymmetrically signed access token and an opaque refresh token, following the existing project security requirements.
- R7. Refresh rotates the opaque token, stores only its hash, and detects reuse so the affected session or token family can be revoked.

**Password recovery**

- R8. A user can request password recovery by email; the API returns the same outward response whether or not an account matches, and the request is rate limited.
- R9. For a matching account, the service sends a high-entropy, single-use, time-limited reset link and stores only a hash of its token.
- R10. A valid reset link lets an active or pending-verification account set a new password; locked, disabled, suspended, or deleted accounts cannot complete reset or change status.
- R11. Successful reset verifies email and lets the user log in with the new password; a pending-verification account becomes active, while an active account remains active.
- R12. Successful password reset revokes existing sessions; the user must sign in again.

**Security and audit**

- R13. The service never logs passwords, raw access tokens, refresh tokens, verification tokens, reset tokens, or secrets.
- R14. The service records security-relevant registration, verification, login, and password-reset events without recording secret values.
- R15. Completing password reset immediately invalidates previously issued access JWTs at the identity service; any future downstream service that accepts these JWTs must check current revocation state before authorizing requests.

### Key Flows

- F1. **Register, verify, and sign in**
  - **Trigger:** A new user submits registration details through a client application.
  - **Actors:** A1, A2, A3.
  - **Steps:** The API creates the account and returns a success response; the service sends a verification link; the user verifies the email; the user signs in and receives session credentials.
  - **Outcome:** The account can log in only after email verification.
  - **Covers:** R1–R7.

- F2. **Recover account access**
  - **Trigger:** A user requests a password reset.
  - **Actors:** A1, A2, A3.
  - **Steps:** The API returns the same response for matching and non-matching email addresses; if an account matches, the service sends a reset link; the user sets a new password through a valid link.
  - **Outcome:** For an eligible account, email is verified, existing sessions are revoked, and the user can sign in with the new password.
  - **Covers:** R8–R12.
- F3. **Enforce reset revocation downstream**
  - **Trigger:** A protected request presents an access JWT issued before the account completed password reset.
  - **Actors:** A1, identity service, and any future downstream service consuming its JWTs.
  - **Steps:** The identity service advances the account's revocation state as part of reset; protected requests compare the JWT's issued revocation version with the authoritative shared state.
  - **Outcome:** A previously issued access JWT is rejected immediately after reset wherever it is consumed.
  - **Covers:** R12, R15.

```mermaid
flowchart TD
  Register[Register account] --> Pending[Email not verified]
  Pending --> Verify[Use verification link]
  Verify --> Verified[Email verified]
  Pending --> LoginAttempt{Login attempt}
  LoginAttempt -->|Unverified| LoginBlocked[Login rejected]
  Verified --> Login[Login succeeds]
  ResetRequest[Request password reset] --> GenericResponse[Generic API response]
  ResetRequest -->|Matching account| ResetEmail[Receive reset link]
  ResetEmail --> Reset[Set new password with valid link]
  Reset --> Verified
  Reset --> Revoke[Revoke existing sessions]
  Revoke --> Login
```

### Acceptance Examples

- AE1. **Verification gates login** — **Covers:** R3, R5. Given a newly registered, unverified account, when the user attempts login, the API does not issue session credentials. After the user verifies the email, valid credentials can sign in.
- AE2. **Reset response prevents enumeration** — **Covers:** R8, R9. Given either a registered or unregistered email address, when a reset is requested, the outward API response is the same; only a matching account receives a reset message.
- AE3. **Reset verifies and restores access** — **Covers:** R10–R12. Given an active or pending-verification account and a valid reset link, when the user chooses a new password, the link becomes unusable, email is verified, existing sessions are revoked, and the new password can be used to sign in; pending-verification becomes active.
- AE4. **Expired or reused tokens fail** — **Covers:** R3, R9, R10. Given an expired or previously consumed verification or reset token, when it is submitted, the service rejects it and does not change account credentials or verification state.
- AE5. **Reset invalidates existing access tokens everywhere** — **Covers:** R12, R15. Given an access JWT issued before a successful password reset, when it is presented to a protected identity-service route or any future downstream consumer after reset commits, the request is rejected; newly issued credentials after login work normally.

### Key Decisions

- Email verification gates login (session-settled: user-directed — chosen over allowing login before verification: users must verify their email before signing in). Governs R5.
- Email-based password reset is included in the first release despite its previous exclusion (session-settled: user-directed — chosen over deferring recovery: users need account recovery in this release). Governs R8–R12.
- A successful password reset also verifies the email (session-settled: user-approved — chosen over a separate verification step: using the reset link proves access to the same inbox). Governs R11.
- A successful password reset revokes existing sessions (session-settled: user-approved — chosen over retaining sessions: old sessions must not remain usable after a credential reset). Governs R12.
- A successful password reset invalidates existing access JWTs immediately across the platform (session-settled: user-directed — chosen over allowing JWTs to remain valid until expiry: old credentials must stop working as soon as reset completes). Governs R15.
- Reset is available to active and pending-verification accounts; it activates pending accounts and cannot reactivate locked, disabled, suspended, or deleted accounts (session-settled: user-approved — chosen over resetting inactive accounts: reset restores access only for eligible accounts and does not override administrative status). Governs R10, R11.
- Role and permission enforcement stays outside this plan (session-settled: user-directed — chosen over adding authorization checks: keep this work focused on registration and login).

### Scope Boundaries

- **In scope:** Backend registration, email verification, login, access and refresh token handling, email-based password reset, and immediate access-token revocation within the identity service.
- **Outside this plan:** Frontend implementation; role assignment and permission enforcement; profile operations; authenticated password change; and standalone session listing or revocation features.
- **Deferred to Follow-Up Work:** Implement revocation checks in downstream services if the platform adds consumers of identity-service JWTs; no such services currently exist.
- The broader identity-service documents may retain these separate capabilities; this plan covers only the account creation and access flows above.

### Dependencies and Assumptions

- Email delivery remains behind an interface so domain tests do not require a live provider.
- Password policy details, token lifetimes, and exact API status and error responses can be finalized during implementation planning while honoring the project security requirements.
- Password reset operates on the email address already associated with the account; this plan does not add email-address changes.
- No downstream service currently consumes identity-service JWTs; future consumers must follow R15 and KTD3 before accepting them.

### Outstanding Questions

**Deferred to Planning**

- Select concrete password length and compromised-password screening rules within the existing security guidance.
- Set verification-token, reset-token, access-token, and refresh-token lifetimes.
- Define exact response codes and messages for unverified login and verification resend while preserving account-enumeration protections.
- Select the email delivery provider and reset-link delivery configuration.

### Sources / Research

- `AGENTS.md` — current first-release decisions for email verification and password reset, including the requirement to align older documents before implementation.
- `docs/requirements.md` — registration, login, token, and verification requirements; its prior password-reset exclusion must be updated.
- `docs/api-specification.md` — proposed registration and login contract; its password-reset exclusion must be updated.
- `docs/security.md` — password hashing, token handling, JWT validation, refresh-token rotation, and account-enumeration protections; reset coverage must be added.
- `docs/database-design.md`, `docs/architecture.md`, and `docs/testing-strategy.md` — storage, email abstraction, and validation context that must be aligned with the added reset flow.

---

## Planning Contract

### Product Contract Preservation

The Product Contract's requirements and IDs are preserved. R10–R11 now state the user-approved reset eligibility policy, and R15, F3, AE5, and its governing decision record the requirement to invalidate old access JWTs immediately wherever consumed. No downstream consumers currently exist, so their implementation remains follow-up work.

### Key Technical Decisions

- KTD1. Use Echo v5 on the available Go 1.26.8 toolchain, with the module minimum kept at Go 1.25 or higher. Official Echo v5 documentation sets Go 1.25 as its minimum, while v4 is in maintenance mode.
- KTD2. Use `github.com/golang-jwt/jwt/v5` for access JWTs and pin the accepted signing algorithm in validation; record the required RS256 or ES256 choice in an ADR before implementation.
- KTD3. Represent immediate revocation with a monotonically increasing per-user token version. Include it in each access JWT, increment it in the password-reset transaction, and require protected identity-service routes and any future downstream consumer to compare it with the current authoritative value. Do not positively cache the result. (session-settled: user-directed — chosen over allowing locally validated JWTs to remain valid until expiry: old credentials must stop working as soon as reset completes). Governs R12, R15.
- KTD4. Keep revocation state in PostgreSQL and expose it through a narrowly scoped internal endpoint rather than granting downstream services database credentials. This avoids Redis while accepting an online identity-service dependency for protected requests.
- KTD5. Persist verification and reset token digests, purpose, subject, expiry, consumption, and supersession state; consume tokens and mutate credentials in one transaction. Use a transactional outbox with a short-lived encrypted delivery payload for reliable email delivery.
- KTD6. Apply shared rate limits in PostgreSQL with keyed pseudonymous account identifiers and expiry, because Cloud Run scales horizontally and process-local limits do not coordinate instances. Do not add Redis.
- KTD7. Start Argon2id at OWASP's baseline of 19 MiB memory, two iterations, and parallelism one; bound concurrent hashing and benchmark on the target Cloud Run resource profile before fixing production parameters.
- KTD8. Follow NIST SP 800-63B-4 password guidance: allow long passphrases, screen the complete password against a local compromised-password blocklist, and avoid arbitrary composition rules. Set the maximum input and deployment cost limits during implementation.
- KTD9. Put verification and reset tokens only in the URL fragment of configured client return links; clients submit tokens only in POST bodies, and the service exposes no token-consuming GET route or token-bearing query/path. This keeps tokens out of normal HTTP requests, Referer values, and infrastructure request logs. Governs R3, R9.
- KTD10. Before production rollout, set protected-request latency and availability budgets, timeout behavior, and expected peak traffic; load tests must meet those budgets for the identity service and PostgreSQL. Any future consumer must also meet its own service budgets before enabling online revocation checks.

### High-Level Technical Design

The token-version check adds an online database read to protected identity-service requests. Any future downstream consumer must use the internal revocation check and fail closed when current state is unavailable.

```mermaid
sequenceDiagram
  participant U as User
  participant I as Identity API
  participant DB as PostgreSQL
  participant D as Protected route or future consumer
  U->>I: Complete password reset with single-use token
  I->>DB: Atomically consume token, update password, verify email, revoke sessions, increment token version
  DB-->>I: Commit
  I-->>U: Reset completed
  U->>D: Request with previously issued JWT (old version)
  D->>I: Check current version (direct DB read in identity service, internal API for future consumer)
  I->>DB: Read current token version
  DB-->>I: New version
  I-->>D: Version mismatch
  D-->>U: Reject request
```

### Output Structure

```text
AGENTS.md                                  # current product and engineering constraints
README.md                                  # first-release scope and setup
docs/requirements.md                       # functional scope and settled verification/reset gates
docs/architecture.md                       # boundaries, reset transaction, revocation check, ADR index
docs/api-specification.md                  # public auth APIs and protected internal revocation API
docs/database-design.md                    # token-version, reset tokens, outbox, throttles
docs/security.md                           # reset, token revocation, internal API and abuse controls
docs/testing-strategy.md                   # account/reset/concurrency/downstream revocation coverage
docs/deployment.md                         # service credentials and revocation dependency monitoring
docs/adr/                                   # JWT algorithm, immediate revocation and email delivery decisions
api/openapi.yaml                            # OpenAPI 3.1 contract
cmd/api/main.go                             # Echo service entry point
internal/domain/                            # account, credential, session and token rules
internal/application/                       # registration, verification, login, refresh, reset and introspection
internal/ports/                             # persistence, signing, email, clock and revocation boundaries
internal/infrastructure/postgres/           # pgx/sqlc adapters and transactions
internal/infrastructure/email/               # provider adapter and outbox worker
cmd/outbox-worker/main.go                    # scheduled Cloud Run outbox dispatcher
internal/infrastructure/token/                # opaque tokens, JWT signing and key publication
internal/transport/http/                      # Echo handlers, middleware and internal endpoint authentication
migrations/                                  # reviewed PostgreSQL schema changes
tests/                                       # unit, API, PostgreSQL integration and downstream contract tests
```

### Implementation Units

#### U1. Align specifications and record architecture decisions

- **Goal:** Make project documentation describe the agreed first-release identity and immediate-revocation scope.
- **Requirements:** R1–R15; preserve F1–F3 and AE1–AE5.
- **Dependencies:** None.
- **Files:** `README.md`, `docs/requirements.md`, `docs/architecture.md`, `docs/api-specification.md`, `docs/database-design.md`, `docs/security.md`, `docs/testing-strategy.md`, `docs/deployment.md`, `AGENTS.md`, `docs/adr/`, `api/openapi.yaml`.
- **Approach:** Remove obsolete reset exclusions, specify the verification login gate, define public and internal API contracts including POST-body token submission, and record JWT algorithm and revocation decisions in ADRs.
- **Test scenarios:** Confirm no active project document excludes reset; confirm registration, verification, reset, and revocation behavior agree across documents and OpenAPI.
- **Verification:** Validate OpenAPI 3.1 syntax and cross-check endpoint and status descriptions against the requirements.

#### U2. Build persistence and security primitives

- **Goal:** Establish durable account, credential, session, token, audit, outbox, and throttle state.
- **Requirements:** R1, R3, R7, R9, R10, R12–R15.
- **Dependencies:** U1.
- **Files:** `migrations/`, `internal/domain/`, `internal/ports/`, `internal/infrastructure/postgres/`, `internal/infrastructure/token/`, `internal/config/`.
- **Approach:** Add unique normalized email, account token version, hashed purpose-bound one-time tokens, refresh rotation lineage, encrypted expiring outbox payloads with leased work records, audit records, and shared PostgreSQL throttles with constraints and indexes.
- **Test scenarios:** Concurrent duplicate normalized email inserts leave one account; expired, consumed, superseded, or wrong-purpose tokens cannot mutate state; concurrent refresh rotation has one winner and reuse revokes the family; expired throttle entries stop affecting requests; concurrent dispatchers lease each outbox item to one worker at a time.
- **Verification:** Migration and repository integration tests against PostgreSQL; assert secrets do not appear in token fields or audit metadata.

#### U3. Implement registration, verification, login, and refresh APIs

- **Goal:** Deliver account creation and credential issuance through the backend API.
- **Requirements:** R1–R7, R13–R14.
- **Dependencies:** U2.
- **Files:** `cmd/api/main.go`, `internal/application/`, `internal/transport/http/`, `internal/infrastructure/email/`, `api/openapi.yaml`, `tests/`.
- **Approach:** Implement register, verify, resend, login, and refresh contracts through injected ports; reject login for unverified or non-active accounts; send email through the outbox adapter and use KTD9 for token handoff.
- **Test scenarios:** Registration returns only agreed account fields; duplicate and malformed input follow documented errors; verification succeeds once and expired/reused tokens fail; token-consumption requests require POST bodies and reject tokens in paths or query strings; resend resists enumeration; unverified login issues no credentials; valid login issues JWT and opaque refresh credentials; refresh rotates and reuse revokes the session family; logs and traces contain no raw tokens.
- **Verification:** Unit and HTTP/API tests, PostgreSQL integration tests, OpenAPI contract validation, and race-detector coverage for refresh concurrency.

#### U4. Implement password reset and atomic revocation

- **Goal:** Restore account access while invalidating prior session and access credentials.
- **Requirements:** R8–R14; F2; AE2–AE4.
- **Dependencies:** U2, U3.
- **Files:** `internal/application/`, `internal/domain/`, `internal/infrastructure/postgres/`, `internal/infrastructure/email/`, `internal/transport/http/`, `api/openapi.yaml`, `tests/`.
- **Approach:** Add generic reset request and POST-body token submission endpoints; construct client return links per KTD9; atomically consume the reset token, update the Argon2id password hash, verify email, revoke sessions, increment token version, and write audit/outbox events.
- **Test scenarios:** Known and unknown emails receive the same response; reset tokens are single-use, expiring, hash-only, and superseded on reissue; tokens are absent from request paths and query strings; successful reset verifies email, changes password, revokes sessions, increments token version, and permits later login; pending accounts become active; locked, disabled, suspended, or deleted accounts cannot complete reset and retain status; concurrent reset submissions commit at most once; logs and traces contain no raw tokens.
- **Verification:** Transactional PostgreSQL integration tests, generic-response checks, API contract tests, secret-redaction checks, and concurrency tests.

#### U5. Enforce immediate revocation and expose future consumer check

- **Goal:** Reject old JWTs on protected identity-service routes and let future consumers check revocation without direct database access.
- **Requirements:** R15; F3; AE5.
- **Dependencies:** U2, U4.
- **Files:** `api/openapi.yaml`, `internal/application/`, `internal/ports/`, `internal/infrastructure/postgres/`, `internal/transport/http/`, `tests/`.
- **Approach:** Check current token version in identity-service authentication middleware; expose a narrowly scoped service-authenticated endpoint for future consumers; fail closed when the database or endpoint is unavailable.
- **Test scenarios:** Current-version JWTs pass protected identity-service routes; pre-reset versions fail; future-consumer checks require valid service credentials; mismatched versions and disabled accounts are rejected; database errors do not produce an allow result; responses contain no unrelated account data.
- **Verification:** Middleware and internal API authorization tests, PostgreSQL integration tests, OpenAPI validation, and identity-service/database load tests that meet KTD10 before production rollout.

#### U7. Harden, observe, and deploy end to end

- **Goal:** Verify operational readiness and security behavior for the identity service.
- **Requirements:** R1–R15 and the Product Contract's non-functional requirements.
- **Dependencies:** U3–U5.
- **Files:** `Dockerfile`, local compose configuration, `.github/workflows/`, `docs/deployment.md`, `tests/`, `cmd/outbox-worker/main.go`, observability configuration, and Cloud Scheduler configuration.
- **Approach:** Run a separate Cloud Run Job from Cloud Scheduler to lease and dispatch outbox batches; retry transient failures with bounded backoff, preserve stable event IDs for provider idempotency where supported, and alert on exhausted retries. Add graceful shutdown, health checks, redacted structured logs, metrics and traces, database-backed abuse controls, container hardening, and CI checks.
- **Test scenarios:** Email-provider outage leaves leased work retryable and alerts after retry exhaustion; dispatcher restart does not lose work and duplicate delivery uses the same token/event; identity-service database outage makes protected routes fail closed; rate limits coordinate across instances; logs and traces contain no credentials or token material; rolling deployment preserves schema and session behavior.
- **Verification:** `gofmt`, `go vet`, lint, unit/integration/API/E2E tests, OpenAPI validation, dependency/container scans, outbox retry/restart tests, and load tests that meet KTD10 before production rollout.

### System-Wide Impact

- Protected identity-service requests gain a synchronous current-version check. Any future downstream consumer must use the published internal check and fail closed when revocation state is unavailable.
- Password reset atomically changes password, verification status, session state, account token version, audit state, and email delivery work.
- Existing documents include profile, role, and session-management capabilities beyond this plan; this plan does not newly include those product capabilities.

### Risks and Dependencies

- No downstream service currently consumes identity-service JWTs; implementation remains within this repository, with a documented contract for future consumers.
- Token-version checks on each protected request add identity-service traffic and tail latency. Load tests must include protected-route concurrency and identity-service outage behavior.
- The JWT signing algorithm, provider delivery configuration, and outbox encryption/key rotation policy require concrete ADR/config values before production.
- Cloud Run horizontal scaling requires shared throttling; instance-local counters do not meet the abuse-control requirement.

### Documentation Plan

U1 updates all root specifications and replaces obsolete ADR-009 reset deferral. The API document defines the internal revocation endpoint separately from public user-facing endpoints and documents the POST-body token handoff. Deployment docs cover the outbox job, service authentication, fail-closed operation, and dependency monitoring.

### Verification Contract

- Run formatting, static analysis, lint, unit, PostgreSQL integration, HTTP/OpenAPI, race, end-to-end, and security tests defined by `docs/testing-strategy.md`.
- Validate OpenAPI 3.1 and consistency with implemented routes.
- Validate migrations against a clean PostgreSQL database and an upgrade path.
- Exercise registration-to-verification-to-login and reset-to-identity-service-denial end to end.
- Load test password hashing and revocation checks under expected Cloud Run resources and concurrency; confirm documented login, refresh, and protected-request latency targets.
- Meet the KTD10 latency and availability budgets under expected peak protected-route traffic before production rollout.
- Scan dependencies and container images and verify logs, traces, and audit events contain no secrets.

### Definition of Done

- All R1–R15 behavior is implemented in the identity service; future consumers must follow the published revocation contract.
- Reset prevents replay, verifies email, revokes refresh sessions, and advances the access-token version atomically.
- Protected identity-service routes reject previously issued access JWTs after reset and fail closed when current revocation state cannot be checked.
- Verification and reset tokens travel through client URL fragments and POST bodies, never request paths or query strings.
- The outbox dispatcher has a scheduled runtime, retry and lease behavior, monitoring, and tested recovery.
- Revocation latency and availability budgets pass under expected peak protected-route traffic before production rollout.
- Documentation, OpenAPI, ADRs, migrations, tests, deployment configuration, and observability describe the same behavior.
- Required verification gates pass and abandoned implementation attempts are removed from the final change set.

### Deferred / Open Questions

- Confirm production email provider and sender identity during deployment setup.
- Finalize token lifetimes, password maximum input length, and rate-limit thresholds against the selected deployment profile and security policy.

---

### Sources / Research

- [Echo v5 installation and supported versions](https://echo.labstack.com/guide/installation/) — Echo v5 requires Go 1.25+; this repo has Go 1.26.8 available.
- [golang-jwt/jwt v5 parser options](https://pkg.go.dev/github.com/golang-jwt/jwt/v5) — supports explicit algorithm, issuer, audience, and expiration validation.
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) — Argon2id baseline and capacity tuning.
- [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) — whole-password blocklist and password policy guidance.
- [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html) and [Email Validation and Verification Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Email_Validation_and_Verification_Cheat_Sheet.html) — single-use verification/recovery tokens, enumeration resistance, and session invalidation.
- [Cloud Run concurrency](https://docs.cloud.google.com/run/docs/about-concurrency) and [container memory limits](https://docs.cloud.google.com/run/docs/container-contract) — shared throttling and Argon2 concurrency must account for horizontally scaled instances and memory limits.
- `AGENTS.md`, `docs/architecture.md`, `docs/database-design.md`, and `/tmp/compound-engineering-1000/ce-plan-research/363e4b30/` — local stack, architecture, transaction and security research. The scratch research files are temporary context; this plan remains authoritative.
