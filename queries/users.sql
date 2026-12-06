-- name: FindUserByNormalizedEmail :one
SELECT id::text, email, status, password_hash, token_version, created_at
FROM users
WHERE email_normalized = $1 AND deleted_at IS NULL;

-- name: GetTokenStatus :one
SELECT status = 'active' AND email_verified_at IS NOT NULL AS active, token_version
FROM users
WHERE id = $1 AND deleted_at IS NULL;
