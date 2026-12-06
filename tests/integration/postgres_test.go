package integration

import (
	"context"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sujithnalin/my-money-tracker-go-service/internal/infrastructure/postgres"
)

func TestPostgresRegistrationResetAndRefreshReuse(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err = pool.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	if err = postgres.Migrate(ctx, pool, "../../migrations"); err != nil {
		t.Fatal(err)
	}
	repo := postgres.New(pool)
	email := fmt.Sprintf("integration-%d@example.test", time.Now().UnixNano())
	defer cleanup(t, pool, email)
	digest := []byte("verification-digest-for-integration-test-0001")
	u, err := repo.Register(ctx, email, email, "test-hash", digest, time.Now().Add(time.Hour), []byte("ciphertext"), "test-key", "integration_test_verification")
	if err != nil {
		t.Fatal(err)
	}
	if u.Status != "pending_verification" {
		t.Fatalf("unexpected initial status %q", u.Status)
	}
	if _, err = repo.Register(ctx, email, email, "test-hash", []byte("other-digest-for-integration-test-0001"), time.Now().Add(time.Hour), []byte("ciphertext"), "test-key", "integration_test_duplicate"); err != postgres.ErrConflict {
		t.Fatalf("duplicate normalized email error=%v", err)
	}
	if _, err = pool.Exec(ctx, `UPDATE users SET status='active',email_verified_at=now() WHERE id=$1`, u.ID); err != nil {
		t.Fatal(err)
	}
	refresh := []byte("refresh-digest-for-integration-test-0001")
	if err = repo.CreateSession(ctx, u.ID, u.TokenVersion, refresh, time.Now().Add(time.Hour), "integration_test_login"); err != nil {
		t.Fatal(err)
	}
	reset := []byte("reset-digest-for-integration-test-0001")
	if _, err = pool.Exec(ctx, `INSERT INTO one_time_tokens(user_id,purpose,token_hash,expires_at) VALUES($1,'reset_password',$2,now()+interval '1 hour')`, u.ID, reset); err != nil {
		t.Fatal(err)
	}
	if err = repo.CompleteReset(ctx, reset, "new-test-password-hash", time.Now(), []byte("encrypted-notification"), "test-key", "integration_test_reset"); err != nil {
		t.Fatal(err)
	}
	active, version, err := repo.TokenStatus(ctx, u.ID)
	if err != nil || !active || version != 1 {
		t.Fatalf("after reset active=%v version=%d err=%v", active, version, err)
	}
	if _, _, err = repo.RotateRefresh(ctx, refresh, []byte("replacement-refresh-digest-0001"), time.Now().Add(time.Hour)); err == nil {
		t.Fatal("refresh token survived reset")
	}
	if _, err = pool.Exec(ctx, `UPDATE users SET status='disabled' WHERE id=$1`, u.ID); err != nil {
		t.Fatal(err)
	}
	disabledReset := []byte("disabled-reset-digest-for-integration-0001")
	if _, err = pool.Exec(ctx, `INSERT INTO one_time_tokens(user_id,purpose,token_hash,expires_at) VALUES($1,'reset_password',$2,now()+interval '1 hour')`, u.ID, disabledReset); err != nil {
		t.Fatal(err)
	}
	if _, err = repo.ResetRecipient(ctx, disabledReset); err != postgres.ErrNotFound {
		t.Fatalf("disabled account reset recipient error=%v", err)
	}
	if err = repo.CompleteReset(ctx, disabledReset, "must-not-be-applied", time.Now(), []byte("encrypted-notification"), "test-key", "integration_test_reset"); err != postgres.ErrNotFound {
		t.Fatalf("disabled account reset completion error=%v", err)
	}
	if _, err = pool.Exec(ctx, `UPDATE users SET status='active' WHERE id=$1`, u.ID); err != nil {
		t.Fatal(err)
	}

	if _, err = pool.Exec(ctx, `UPDATE users SET token_version=token_version+1 WHERE id=$1`, u.ID); err != nil {
		t.Fatal(err)
	}
	second := []byte("refresh-digest-for-integration-test-0002")
	if err = repo.CreateSession(ctx, u.ID, 2, second, time.Now().Add(time.Hour), "integration_test_login"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func(i int) {
			defer wg.Done()
			next := []byte(fmt.Sprintf("replacement-refresh-integration-%d", i))
			_, _, rotateErr := repo.RotateRefresh(ctx, second, next, time.Now().Add(time.Hour))
			results <- rotateErr
		}(i)
	}
	wg.Wait()
	close(results)
	successes := 0
	for e := range results {
		if e == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("expected one rotation winner, got %d", successes)
	}
	var revoked int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM refresh_tokens WHERE family_id=(SELECT family_id FROM refresh_tokens WHERE token_hash=$1) AND revoked_at IS NOT NULL`, second).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	if revoked == 0 {
		t.Fatal("refresh reuse did not revoke its family")
	}
}

func cleanup(t *testing.T, pool *pgxpool.Pool, email string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var id string
	err := pool.QueryRow(ctx, `SELECT id::text FROM users WHERE email_normalized=$1`, email).Scan(&id)
	if err != nil {
		return
	}
	_, _ = pool.Exec(ctx, `DELETE FROM outbox_events WHERE user_id=$1`, id)
	_, _ = pool.Exec(ctx, `DELETE FROM audit_events WHERE user_id=$1`, id)
	_, _ = pool.Exec(ctx, `DELETE FROM one_time_tokens WHERE user_id=$1`, id)
	_, _ = pool.Exec(ctx, `DELETE FROM refresh_tokens WHERE session_id IN (SELECT id FROM sessions WHERE user_id=$1)`, id)
	_, _ = pool.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1`, id)
	if _, err = pool.Exec(ctx, `DELETE FROM users WHERE id=$1`, id); err != nil {
		t.Errorf("cleanup test account: %v", err)
	}
}
