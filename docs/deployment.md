# Deployment and Operations

Local development uses Docker Compose and PostgreSQL. Configure all secrets through environment variables locally and Secret Manager in production. Do not use secret defaults. Migrations are a controlled deployment step; readiness fails if the schema/database is unavailable.

Production target: Cloud Run API, Cloud SQL PostgreSQL, Secret Manager, Artifact Registry, Cloud Logging/Monitoring, and OpenTelemetry. A separate Cloud Run Job, invoked by Cloud Scheduler, leases and dispatches transactional outbox messages. Configure provider credentials and sender identity at deployment. Retry transient failures with bounded backoff and alert on exhaustion; preserve event IDs for provider idempotency when supported.

Run as non-root in a minimal container with bounded resources, graceful shutdown, liveness/readiness endpoints, TLS ingress, least-privilege IAM, and private database connectivity. Configure the ES256 private key, outbox encryption key, internal service credentials, database URL, issuer/audience, email provider, link base, token lifetimes, and rate limits via secret/config management.

Protected requests synchronously depend on PostgreSQL for token-version checks and fail closed during database outages. Before production, define peak traffic, protected-request latency and availability budgets, timeout behavior, and alert thresholds; load testing must meet them. Monitor DB pool saturation, request latency/errors, throttle rejections, refresh reuse, outbox backlog/age/retries, and provider failures. No downstream consumers currently exist.
