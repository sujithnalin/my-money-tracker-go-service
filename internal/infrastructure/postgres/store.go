package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	dbgen "github.com/sujithnalin/my-money-tracker-go-service/internal/infrastructure/postgres/db"
	"github.com/sujithnalin/my-money-tracker-go-service/internal/ports"
)

var ErrNotFound = ports.ErrNotFound
var ErrConflict = ports.ErrConflict

type Store struct {
	pool    *pgxpool.Pool
	queries *dbgen.Queries
}

func New(pool *pgxpool.Pool) *Store { return &Store{pool: pool, queries: dbgen.New(pool)} }

func (s *Store) Register(ctx context.Context, email, normalized, passwordHash string, tokenHash []byte, expires time.Time, payload []byte, keyID, eventType string) (ports.User, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ports.User{}, err
	}
	defer tx.Rollback(ctx)
	var u ports.User
	err = tx.QueryRow(ctx, `INSERT INTO users(email,email_normalized,password_hash,status) VALUES($1,$2,$3,'pending_verification') RETURNING id::text,email,status,token_version,created_at`, email, normalized, passwordHash).Scan(&u.ID, &u.Email, &u.Status, &u.TokenVersion, &u.CreatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ports.User{}, ErrConflict
		}
		return ports.User{}, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO one_time_tokens(user_id,purpose,token_hash,expires_at) VALUES($1,'verify_email',$2,$3)`, u.ID, tokenHash, expires); err != nil {
		return ports.User{}, err
	}
	if err = enqueue(ctx, tx, u.ID, eventType, payload, keyID, expires); err != nil {
		return ports.User{}, err
	}
	if err = audit(ctx, tx, u.ID, "registration_succeeded"); err != nil {
		return ports.User{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return ports.User{}, err
	}
	return u, nil
}

func (s *Store) IssueOneTime(ctx context.Context, normalized string, purpose ports.OneTimePurpose, digest []byte, expires time.Time, payload []byte, keyID, eventType string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var id, status string
	err = tx.QueryRow(ctx, `SELECT id::text,status FROM users WHERE email_normalized=$1 FOR UPDATE`, normalized).Scan(&id, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if status != "pending_verification" && status != "active" {
		return nil
	}
	if purpose == ports.VerifyEmail && status != "pending_verification" {
		return nil
	}
	if _, err = tx.Exec(ctx, `UPDATE one_time_tokens SET superseded_at=now() WHERE user_id=$1 AND purpose=$2 AND consumed_at IS NULL AND superseded_at IS NULL`, id, string(purpose)); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO one_time_tokens(user_id,purpose,token_hash,expires_at) VALUES($1,$2,$3,$4)`, id, string(purpose), digest, expires); err != nil {
		return err
	}
	if err = enqueue(ctx, tx, id, eventType, payload, keyID, expires); err != nil {
		return err
	}
	if err = audit(ctx, tx, id, string(purpose)+"_requested"); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) ConsumeVerification(ctx context.Context, digest []byte) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var id, status string
	err = tx.QueryRow(ctx, `SELECT u.id::text,u.status FROM one_time_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=$1 AND t.purpose='verify_email' AND t.consumed_at IS NULL AND t.superseded_at IS NULL AND t.expires_at>now() FOR UPDATE OF t,u`, digest).Scan(&id, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if status != "pending_verification" {
		return ErrNotFound
	}
	if _, err = tx.Exec(ctx, `UPDATE one_time_tokens SET consumed_at=now() WHERE token_hash=$1`, digest); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE users SET status='active',email_verified_at=now(),updated_at=now() WHERE id=$1`, id); err != nil {
		return err
	}
	if err = audit(ctx, tx, id, "email_verified"); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) FindByEmail(ctx context.Context, normalized string) (ports.User, error) {
	row, err := s.queries.FindUserByNormalizedEmail(ctx, normalized)
	if errors.Is(err, pgx.ErrNoRows) {
		return ports.User{}, ErrNotFound
	}
	return ports.User{ID: row.ID, Email: row.Email, Status: row.Status, PasswordHash: row.PasswordHash, TokenVersion: row.TokenVersion, CreatedAt: row.CreatedAt.Time}, err
}

func (s *Store) CreateSession(ctx context.Context, userID string, expectedVersion int64, digest []byte, expires time.Time, eventType string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var status string
	var currentVersion int64
	if err = tx.QueryRow(ctx, `SELECT status,token_version FROM users WHERE id=$1 FOR UPDATE`, userID).Scan(&status, &currentVersion); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if status != "active" || currentVersion != expectedVersion {
		return ErrNotFound
	}
	var sessionID string
	if err = tx.QueryRow(ctx, `INSERT INTO sessions(user_id,expires_at) VALUES($1,$2) RETURNING id::text`, userID, expires).Scan(&sessionID); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO refresh_tokens(session_id,family_id,token_hash,expires_at) VALUES($1,$1,$2,$3)`, sessionID, digest, expires); err != nil {
		return err
	}
	if err = audit(ctx, tx, userID, eventType); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) RotateRefresh(ctx context.Context, oldDigest, newDigest []byte, expires time.Time) (ports.User, string, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ports.User{}, "", err
	}
	defer tx.Rollback(ctx)
	var u ports.User
	var sessionID, familyID, tokenID string
	var consumed *time.Time
	var tokenExpires, sessionExpires time.Time
	var revoked, sessionRevoked *time.Time
	err = tx.QueryRow(ctx, `SELECT u.id::text,u.email,u.status,u.password_hash,u.token_version,u.created_at,s.id::text,r.id::text,r.family_id::text,r.consumed_at,r.expires_at,r.revoked_at,s.expires_at,s.revoked_at FROM refresh_tokens r JOIN sessions s ON s.id=r.session_id JOIN users u ON u.id=s.user_id WHERE r.token_hash=$1 FOR UPDATE OF r,s,u`, oldDigest).Scan(&u.ID, &u.Email, &u.Status, &u.PasswordHash, &u.TokenVersion, &u.CreatedAt, &sessionID, &tokenID, &familyID, &consumed, &tokenExpires, &revoked, &sessionExpires, &sessionRevoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return u, "", ErrNotFound
	}
	if err != nil {
		return u, "", err
	}
	if consumed != nil {
		if _, err = tx.Exec(ctx, `UPDATE sessions SET revoked_at=COALESCE(revoked_at,now()) WHERE id IN (SELECT session_id FROM refresh_tokens WHERE family_id=$1)`, familyID); err != nil {
			return u, "", err
		}
		if _, err = tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at=COALESCE(revoked_at,now()) WHERE family_id=$1`, familyID); err != nil {
			return u, "", err
		}
		if err = tx.Commit(ctx); err != nil {
			return u, "", err
		}
		return u, "", ErrNotFound
	}
	if revoked != nil || sessionRevoked != nil || !tokenExpires.After(time.Now()) || !sessionExpires.After(time.Now()) {
		return u, "", ErrNotFound
	}
	if u.Status != "active" {
		return u, "", ErrNotFound
	}
	var newID string
	if err = tx.QueryRow(ctx, `INSERT INTO refresh_tokens(session_id,family_id,token_hash,expires_at) VALUES($1,$2,$3,$4) RETURNING id::text`, sessionID, familyID, newDigest, expires).Scan(&newID); err != nil {
		return u, "", err
	}
	if _, err = tx.Exec(ctx, `UPDATE refresh_tokens SET consumed_at=now(),replaced_by=$2 WHERE id=$1`, tokenID, newID); err != nil {
		return u, "", err
	}
	if _, err = tx.Exec(ctx, `UPDATE sessions SET last_used_at=now(),expires_at=$2 WHERE id=$1`, sessionID, expires); err != nil {
		return u, "", err
	}
	if err = audit(ctx, tx, u.ID, "refresh_rotated"); err != nil {
		return u, "", err
	}
	if err = tx.Commit(ctx); err != nil {
		return u, "", err
	}
	return u, sessionID, nil
}

func (s *Store) CompleteReset(ctx context.Context, digest []byte, passwordHash string, now time.Time, payload []byte, keyID, eventType string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var id, status string
	err = tx.QueryRow(ctx, `SELECT u.id::text,u.status FROM one_time_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=$1 AND t.purpose='reset_password' AND t.consumed_at IS NULL AND t.superseded_at IS NULL AND t.expires_at>$2 FOR UPDATE OF t,u`, digest, now).Scan(&id, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if status != "active" && status != "pending_verification" {
		return ErrNotFound
	}
	if _, err = tx.Exec(ctx, `UPDATE one_time_tokens SET consumed_at=$2 WHERE token_hash=$1`, digest, now); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE users SET password_hash=$2,email_verified_at=COALESCE(email_verified_at,$3),status=CASE WHEN status='pending_verification' THEN 'active' ELSE status END,token_version=token_version+1,updated_at=$3 WHERE id=$1`, id, passwordHash, now); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE sessions SET revoked_at=COALESCE(revoked_at,$2) WHERE user_id=$1`, id, now); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at=COALESCE(revoked_at,$2) WHERE session_id IN (SELECT id FROM sessions WHERE user_id=$1)`, id, now); err != nil {
		return err
	}
	if err = audit(ctx, tx, id, eventType); err != nil {
		return err
	}
	if err = enqueue(ctx, tx, id, "password_reset_notification", payload, keyID, now.Add(7*24*time.Hour)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) ResetRecipient(ctx context.Context, digest []byte) (string, error) {
	var email, status string
	err := s.pool.QueryRow(ctx, `SELECT u.email,u.status FROM one_time_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=$1 AND t.purpose='reset_password' AND t.consumed_at IS NULL AND t.superseded_at IS NULL AND t.expires_at>now() AND u.status IN ('active','pending_verification')`, digest).Scan(&email, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return email, err
}

func (s *Store) TokenStatus(ctx context.Context, id string) (bool, int64, error) {
	var uuid pgtype.UUID
	if err := uuid.Scan(id); err != nil {
		return false, 0, err
	}
	row, err := s.queries.GetTokenStatus(ctx, uuid)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, 0, nil
	}
	return row.Active.Bool, row.TokenVersion, err
}

func (s *Store) AllowRate(ctx context.Context, bucket []byte, now time.Time, limit int, window time.Duration) (bool, error) {
	seconds := int64(window.Seconds())
	if seconds < 1 || limit < 1 {
		return false, errors.New("invalid rate limit")
	}
	start := time.Unix((now.Unix()/seconds)*seconds, 0).UTC()
	expires := start.Add(window)
	var count int
	err := s.pool.QueryRow(ctx, `INSERT INTO rate_limits(bucket_hash,window_start,count,expires_at) VALUES($1,$2,1,$3) ON CONFLICT(bucket_hash,window_start) DO UPDATE SET count=rate_limits.count+1 RETURNING count`, bucket, start, expires).Scan(&count)
	return count <= limit, err
}

func (s *Store) LeaseOutbox(ctx context.Context, owner string, batch int, lease time.Duration) ([]ports.OutboxItem, error) {
	if batch < 1 || batch > 100 || owner == "" {
		return nil, errors.New("invalid outbox lease")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `WITH picked AS (SELECT id FROM outbox_events WHERE delivered_at IS NULL AND failed_at IS NULL AND expires_at>now() AND available_at<=now() AND (leased_until IS NULL OR leased_until<now()) AND attempts<8 ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT $1) UPDATE outbox_events o SET lease_owner=$2,leased_until=$3,attempts=o.attempts+1 FROM picked WHERE o.id=picked.id RETURNING o.id::text,o.event_type,o.key_id,o.payload_ciphertext,o.attempts`, batch, owner, time.Now().Add(lease))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ports.OutboxItem, 0, batch)
	for rows.Next() {
		var item ports.OutboxItem
		if err = rows.Scan(&item.ID, &item.EventType, &item.KeyID, &item.Ciphertext, &item.Attempts); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, `WITH expired AS (SELECT id FROM outbox_events WHERE delivered_at IS NULL AND failed_at IS NULL AND expires_at<=now() ORDER BY expires_at LIMIT 100 FOR UPDATE SKIP LOCKED) UPDATE outbox_events o SET failed_at=now(),last_error='delivery expired',payload_ciphertext='' FROM expired WHERE o.id=expired.id`); err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return items, nil
}

func (s *Store) Cleanup(ctx context.Context) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	statements := []string{
		`DELETE FROM rate_limits WHERE ctid IN (SELECT ctid FROM rate_limits WHERE expires_at<now() LIMIT 1000 FOR UPDATE SKIP LOCKED)`,
		`DELETE FROM one_time_tokens WHERE ctid IN (SELECT ctid FROM one_time_tokens WHERE expires_at<now()-interval '7 days' OR consumed_at<now()-interval '7 days' OR superseded_at<now()-interval '7 days' LIMIT 1000 FOR UPDATE SKIP LOCKED)`,
		`DELETE FROM refresh_tokens WHERE ctid IN (SELECT ctid FROM refresh_tokens WHERE expires_at<now()-interval '30 days' OR revoked_at<now()-interval '30 days' LIMIT 1000 FOR UPDATE SKIP LOCKED)`,
		`DELETE FROM sessions WHERE ctid IN (SELECT s.ctid FROM sessions s WHERE (s.expires_at<now()-interval '30 days' OR s.revoked_at<now()-interval '30 days') AND NOT EXISTS(SELECT 1 FROM refresh_tokens r WHERE r.session_id=s.id) LIMIT 1000 FOR UPDATE SKIP LOCKED)`,
		`DELETE FROM outbox_events WHERE ctid IN (SELECT ctid FROM outbox_events WHERE delivered_at<now()-interval '30 days' OR failed_at<now()-interval '30 days' LIMIT 1000 FOR UPDATE SKIP LOCKED)`,
	}
	for _, statement := range statements {
		if _, err = tx.Exec(ctx, statement); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
func (s *Store) MarkOutboxDelivered(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `UPDATE outbox_events SET delivered_at=now(),leased_until=NULL,lease_owner=NULL,payload_ciphertext='',last_error=NULL WHERE id=$1 AND delivered_at IS NULL`, id)
	return err
}
func (s *Store) RetryOutbox(ctx context.Context, id, errCode string, backoff time.Duration, maxAttempts int) error {
	_, err := s.pool.Exec(ctx, `UPDATE outbox_events SET leased_until=NULL,lease_owner=NULL,available_at=CASE WHEN attempts >= $4 THEN available_at ELSE $3 END,last_error=$2,failed_at=CASE WHEN attempts >= $4 THEN now() ELSE failed_at END,payload_ciphertext=CASE WHEN attempts >= $4 THEN ''::bytea ELSE payload_ciphertext END WHERE id=$1 AND delivered_at IS NULL`, id, errCode, time.Now().Add(backoff), maxAttempts)
	return err
}
func (s *Store) Ready(ctx context.Context) error { return s.pool.Ping(ctx) }

func enqueue(ctx context.Context, tx pgx.Tx, userID, eventType string, payload []byte, keyID string, expires time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO outbox_events(user_id,event_type,payload_ciphertext,key_id,expires_at) VALUES($1,$2,$3,$4,$5)`, userID, eventType, payload, keyID, expires)
	return err
}
func audit(ctx context.Context, tx pgx.Tx, userID, eventType string) error {
	requestID := ports.RequestID(ctx)
	meta, _ := json.Marshal(map[string]string{})
	_, err := tx.Exec(ctx, `INSERT INTO audit_events(user_id,event_type,request_id,metadata) VALUES($1,$2,$3,$4)`, userID, eventType, requestID, meta)
	return err
}
