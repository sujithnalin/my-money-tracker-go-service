# Security Requirements

- Hash passwords with bounded Argon2id parameters; enforce a long-passphrase policy, maximum input size, and local common/compromised-password screening. Never log credentials.
- Normalize email consistently and enforce uniqueness in PostgreSQL. Login requires verified and active state.
- Generate high-entropy opaque verification, reset, and refresh secrets. Persist only keyed digests for bearer secrets; use purpose, expiry, single-use, and supersession checks.
- Sign access JWTs with ES256. Pin algorithm and validate issuer, audience, expiry, subject, token ID, and token version. Publish public keys only. Protect the private key through deployment secret management.
- Check current token version on every protected identity request; fail closed on database failure. Internal token-status access requires service authentication and exposes minimal data.
- Refresh reuse revokes its session family. Reset atomically revokes sessions and increments token version.
- Registration, login, resend, reset, and verification are rate limited through shared PostgreSQL state. Resend/reset responses do not disclose account existence.
- Verification/reset tokens are placed only in URL fragments in configured client links and submitted in POST bodies. No token-bearing GET route, path, or query parameter exists.
- Encrypt outbox payloads with an authenticated cipher and key supplied by configuration; expire payloads and never log decrypted content.
- Log only event type, request ID, and minimized metadata. Redact authorization headers, bodies, token values, email where unnecessary, and secrets.
- Production requires HTTPS, trusted proxy configuration, least-privilege database/IAM access, bounded request bodies, secure headers, and secret-manager-backed keys.

## Account-state policy

Only active, verified accounts authenticate. Password reset is allowed for active and pending-verification accounts; success verifies email and activates only pending accounts. Locked, disabled, suspended, or deleted accounts cannot reset and retain their status.
