# ADR-011: Encrypted transactional email outbox

- Status: Accepted
- Date: 2026-11-25

Registration, resend, and reset enqueue email work in the same database transaction as token state. The short-lived delivery payload contains the raw email token and therefore is encrypted with authenticated encryption using a configured key. A Cloud Run Job dispatches leased rows. Keys are external configuration and key rotation policy must be set before production. Provider selection remains a deployment decision.
