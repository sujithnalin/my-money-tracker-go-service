# ADR-005: ES256 access-token signing

- Status: Accepted
- Date: 2026-11-25

## Context

Access tokens must use asymmetric signing, support public-key publication, and validate a fixed algorithm. RSA is widely supported but uses larger keys/signatures; ES256 offers compact signatures and broad support in the selected Go JWT library and common gateways.

## Decision

Sign access JWTs with ECDSA P-256/SHA-256 (ES256). Validation pins ES256, issuer, audience, expiry, subject, token ID, and token version. Publish public keys through JWKS with stable key IDs. The private key is deployment-managed and never stored in source control.

## Consequences

Consumers must support ES256 and rotate keys by publishing old public keys until all issued tokens expire. Key loading validates curve and key use at startup. No downstream consumers currently exist.
