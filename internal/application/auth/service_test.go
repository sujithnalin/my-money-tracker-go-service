package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	domain "github.com/sujithnalin/my-money-tracker-go-service/internal/domain/auth"
	"github.com/sujithnalin/my-money-tracker-go-service/internal/ports"
)

type testCipher struct{}

func (testCipher) Encrypt(v []byte) ([]byte, string, error)   { return v, "test-key", nil }
func (testCipher) Decrypt(v []byte, _ string) ([]byte, error) { return v, nil }

type testSigner struct{}

func (testSigner) Sign(id string, version int64, now time.Time) (string, time.Time, error) {
	return "signed:" + id + ":" + time.Now().Format("150405"), now.Add(15 * time.Minute), nil
}

type testToken struct {
	userID   string
	purpose  ports.OneTimePurpose
	consumed bool
}
type testRepo struct {
	mu            sync.Mutex
	user          ports.User
	hashes        map[string]testToken
	sessionDigest []byte
	revoked       bool
	outbox        [][]byte
}

func newTestRepo() *testRepo { return &testRepo{hashes: map[string]testToken{}} }
func (r *testRepo) Register(_ context.Context, email, normalized, password string, d []byte, expiry time.Time, payload []byte, key, event string) (ports.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.user.ID != "" {
		return ports.User{}, ports.ErrConflict
	}
	h := string(d)
	r.hashes[h] = testToken{"user-1", ports.VerifyEmail, false}
	r.outbox = append(r.outbox, payload)
	r.user = ports.User{ID: "user-1", Email: email, Status: "pending_verification", PasswordHash: password, CreatedAt: time.Now(), TokenVersion: 0}
	return r.user, nil
}
func (r *testRepo) IssueOneTime(_ context.Context, _ string, p ports.OneTimePurpose, d []byte, _ time.Time, payload []byte, key, event string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.user.ID != "" {
		r.hashes[string(d)] = testToken{r.user.ID, p, false}
		r.outbox = append(r.outbox, payload)
	}
	return nil
}
func (r *testRepo) ConsumeVerification(_ context.Context, d []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.hashes[string(d)]
	if !ok || t.purpose != ports.VerifyEmail || t.consumed {
		return ports.ErrNotFound
	}
	t.consumed = true
	r.hashes[string(d)] = t
	r.user.Status = "active"
	return nil
}
func (r *testRepo) FindByEmail(_ context.Context, email string) (ports.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.user.Email != email {
		return ports.User{}, ports.ErrNotFound
	}
	return r.user, nil
}
func (r *testRepo) CreateSession(_ context.Context, id string, version int64, d []byte, _ time.Time, _ string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.user.ID != id || r.user.TokenVersion != version || r.user.Status != "active" {
		return ports.ErrNotFound
	}
	r.sessionDigest = d
	return nil
}
func (r *testRepo) RotateRefresh(_ context.Context, old, next []byte, _ time.Time) (ports.User, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.revoked || string(old) != string(r.sessionDigest) {
		return ports.User{}, "", ports.ErrNotFound
	}
	r.sessionDigest = next
	return r.user, "session-1", nil
}
func (r *testRepo) CompleteReset(_ context.Context, d []byte, password string, now time.Time, _ []byte, _ string, _ string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.hashes[string(d)]
	if !ok || t.purpose != ports.ResetPassword || t.consumed {
		return ports.ErrNotFound
	}
	if r.user.Status != "active" && r.user.Status != "pending_verification" {
		return ports.ErrNotFound
	}
	t.consumed = true
	r.hashes[string(d)] = t
	r.user.PasswordHash = password
	r.user.Status = "active"
	r.user.TokenVersion++
	r.revoked = true
	return nil
}
func (r *testRepo) ResetRecipient(_ context.Context, d []byte) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.hashes[string(d)]
	if !ok || t.purpose != ports.ResetPassword || t.consumed || (r.user.Status != "active" && r.user.Status != "pending_verification") {
		return "", ports.ErrNotFound
	}
	return r.user.Email, nil
}
func (r *testRepo) TokenStatus(_ context.Context, id string) (bool, int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.user.ID == id && r.user.Status == "active", r.user.TokenVersion, nil
}
func (r *testRepo) AllowRate(context.Context, []byte, time.Time, int, time.Duration) (bool, error) {
	return true, nil
}
func (r *testRepo) Ready(context.Context) error { return nil }

func setupService(t *testing.T) (*Service, *testRepo) {
	t.Helper()
	repo := newTestRepo()
	svc, err := New(repo, testCipher{}, testSigner{}, Config{TokenPepper: []byte(strings.Repeat("p", 32)), VerificationTTL: time.Hour, ResetTTL: time.Hour, RefreshTTL: time.Hour, ClientLinkBase: "https://client.example"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return svc, repo
}
func queuedToken(t *testing.T, payload []byte) string {
	t.Helper()
	var msg delivery
	if err := json.Unmarshal(payload, &msg); err != nil {
		t.Fatal(err)
	}
	var link string
	for _, field := range strings.Fields(msg.Body) {
		if strings.HasPrefix(field, "https://") {
			link = field
			break
		}
	}
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimPrefix(u.Fragment, "token=")
	if token == "" {
		t.Fatalf("link has no fragment token: %q", msg.Body)
	}
	return token
}

func TestRegistrationVerificationLoginResetRevokesCredentials(t *testing.T) {
	s, repo := setupService(t)
	ctx := context.Background()
	user, err := s.Register(ctx, "Alice@Example.com", "a sufficiently long passphrase for testing")
	if err != nil {
		t.Fatal(err)
	}
	if user.Status != "pending_verification" || user.Email != "alice@example.com" {
		t.Fatalf("unexpected account: %+v", user)
	}
	repo.mu.Lock()
	verifyPayload := append([]byte(nil), repo.outbox[0]...)
	repo.mu.Unlock()
	verifyToken := queuedToken(t, verifyPayload)
	encoded, _ := json.Marshal(user)
	if strings.Contains(string(encoded), "#token=") {
		t.Fatal("public registration response exposed token material")
	}
	if err = s.VerifyEmail(ctx, verifyToken); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Login(ctx, "alice@example.com", "wrong password value"); !errors.Is(err, ErrCredentials) {
		t.Fatalf("wrong password: %v", err)
	}
	creds, err := s.Login(ctx, "alice@example.com", "a sufficiently long passphrase for testing")
	if err != nil {
		t.Fatal(err)
	}
	oldRefresh := creds.RefreshToken
	if err = s.RequestPasswordReset(ctx, "ALICE@example.com"); err != nil {
		t.Fatal(err)
	}
	repo.mu.Lock()
	resetPayload := append([]byte(nil), repo.outbox[len(repo.outbox)-1]...)
	repo.mu.Unlock()
	resetToken := queuedToken(t, resetPayload)
	if err = s.CompletePasswordReset(ctx, resetToken, "an entirely new secure passphrase"); err != nil {
		t.Fatal(err)
	}
	active, version, err := s.TokenStatus(ctx, "user-1")
	if err != nil || !active || version != 1 {
		t.Fatalf("token status active=%v version=%d err=%v", active, version, err)
	}
	if _, err = s.Refresh(ctx, oldRefresh); !errors.Is(err, ErrCredentials) {
		t.Fatalf("old refresh accepted: %v", err)
	}
	if _, err = s.Login(ctx, "alice@example.com", "a sufficiently long passphrase for testing"); !errors.Is(err, ErrCredentials) {
		t.Fatalf("old password accepted: %v", err)
	}
	if _, err = s.Login(ctx, "alice@example.com", "an entirely new secure passphrase"); err != nil {
		t.Fatalf("new password rejected: %v", err)
	}
}

func TestResetDoesNotActivateAdministrativeAccount(t *testing.T) {
	s, repo := setupService(t)
	repo.user = ports.User{ID: "user-1", Email: "person@example.com", Status: "disabled", PasswordHash: "unused"}
	token, _ := domain.NewOpaqueToken()
	digest := domain.DigestToken(token, s.cfg.TokenPepper)
	repo.hashes[string(digest)] = testToken{"user-1", ports.ResetPassword, false}
	if err := s.CompletePasswordReset(context.Background(), token, "a valid replacement passphrase"); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("disabled account reset: %v", err)
	}
	if repo.user.Status != "disabled" {
		t.Fatalf("status changed to %s", repo.user.Status)
	}
}
