# ADR-010: Online token-version checks

- Status: Accepted
- Date: 2026-11-25

Password reset increments a user token version in the same transaction that revokes sessions. Every protected identity API request compares JWT `ver` to the authoritative PostgreSQL value and rejects mismatches. The service fails closed if PostgreSQL is unavailable. A minimal service-authenticated status endpoint is reserved for future consumers. This gives immediate revocation at the cost of a synchronous database dependency; production budgets and load testing are required before rollout.
