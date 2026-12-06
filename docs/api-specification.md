# API Specification

OpenAPI 3.1 source of truth: [`../api/openapi.yaml`](../api/openapi.yaml). Base path `/api/v1`; JSON over TLS. Error body is `{code,message,request_id}`. Verification/reset tokens are accepted only in POST bodies; links place tokens in URL fragments so browsers do not send them in HTTP requests.

| Method | Path | Purpose |
|---|---|---|
| POST | `/auth/register` | Create pending account |
| POST | `/auth/verify-email` | Consume verification token |
| POST | `/auth/resend-verification` | Generic, throttled resend |
| POST | `/auth/login` | Issue access and refresh credentials |
| POST | `/auth/refresh` | Rotate refresh credential |
| POST | `/auth/password-reset/request` | Generic recovery request |
| POST | `/auth/password-reset/complete` | Consume token and reset password |
| POST | `/internal/token-status` | Service-authenticated token-version check |
| GET | `/.well-known/jwks.json` | Signing public keys |
| GET | `/health/live`, `/health/ready` | Health |
| GET | `/metrics` | Restricted operational metrics |

Registration returns `201` with user ID, email, status, and creation time only. Resend and reset request return the same `202` for matching and non-matching addresses. Login returns `401 INVALID_CREDENTIALS` for wrong credentials and `403 EMAIL_NOT_VERIFIED` for correct credentials on an unverified account. Rate limits return `429 RATE_LIMITED`; dependency failures return generic `503` responses.

No frontend routes, profile APIs, role assignment, standalone session-management API, or downstream service is implemented.
