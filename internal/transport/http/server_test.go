package httptransport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/labstack/echo/v5"
	app "github.com/sujithnalin/my-money-tracker-go-service/internal/application/auth"
	tokeninfra "github.com/sujithnalin/my-money-tracker-go-service/internal/infrastructure/token"
)

type fakeAuth struct {
	status     bool
	version    int64
	statusErr  error
	rateErr    error
	registered app.Account
}

func (f *fakeAuth) Register(context.Context, string, string) (app.Account, error) {
	return f.registered, nil
}
func (*fakeAuth) ResendVerification(context.Context, string) error { return nil }
func (*fakeAuth) VerifyEmail(context.Context, string) error        { return nil }
func (*fakeAuth) Login(context.Context, string, string) (app.Credentials, error) {
	return app.Credentials{}, nil
}
func (*fakeAuth) Refresh(context.Context, string) (app.Credentials, error) {
	return app.Credentials{}, nil
}
func (*fakeAuth) RequestPasswordReset(context.Context, string) error          { return nil }
func (*fakeAuth) CompletePasswordReset(context.Context, string, string) error { return nil }
func (f *fakeAuth) TokenStatus(context.Context, string) (bool, int64, error) {
	return f.status, f.version, f.statusErr
}
func (f *fakeAuth) AllowRate(context.Context, string, string, string, int, time.Duration) error {
	return f.rateErr
}
func (*fakeAuth) Ready(context.Context) error { return nil }

func testSigner(t *testing.T) *tokeninfra.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := tokeninfra.NewSigner(key, "test-key", "issuer", "audience", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}
func perform(e *echo.Echo, method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec
}

func TestRegistrationResponseAndLogsContainNoCredentialMaterial(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	auth := &fakeAuth{registered: app.Account{ID: "user-1", Email: "alice@example.com", Status: "pending_verification", CreatedAt: time.Now()}}
	srv := New(auth, testSigner(t), "service-key", nil, logger)
	response := perform(srv.echo, http.MethodPost, "/api/v1/auth/register", `{"email":"alice@example.com","password":"a very long secret password"}`, nil)
	if response.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", response.Code, response.Body)
	}
	if strings.Contains(response.Body.String(), "password") || strings.Contains(response.Body.String(), "token") {
		t.Fatalf("credentials leaked in response: %s", response.Body)
	}
	if strings.Contains(logs.String(), "a very long secret password") {
		t.Fatal("password was logged")
	}
}

func TestRevocationMiddlewareChecksVersionAndFailsClosed(t *testing.T) {
	auth := &fakeAuth{status: true, version: 3}
	signer := testSigner(t)
	srv := New(auth, signer, "service-key", nil, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	e := echo.New()
	e.GET("/protected", func(c *echo.Context) error { return c.String(http.StatusOK, c.Get("authenticated_user_id").(string)) }, srv.RequireAccessToken())
	old, _, err := signer.Sign("user-1", 2, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	response := perform(e, http.MethodGet, "/protected", "", map[string]string{"Authorization": "Bearer " + old})
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("old token status=%d", response.Code)
	}
	current, _, err := signer.Sign("user-1", 3, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	response = perform(e, http.MethodGet, "/protected", "", map[string]string{"Authorization": "Bearer " + current})
	if response.Code != http.StatusOK || response.Body.String() != "user-1" {
		t.Fatalf("current token status=%d body=%s", response.Code, response.Body)
	}
	auth.statusErr = errors.New("database unavailable")
	response = perform(e, http.MethodGet, "/protected", "", map[string]string{"Authorization": "Bearer " + current})
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("state outage was not fail-closed: %d", response.Code)
	}
}

func TestInternalTokenStatusRequiresServiceCredentialAndReturnsMinimalState(t *testing.T) {
	auth := &fakeAuth{status: true, version: 4}
	srv := New(auth, testSigner(t), "service-key", nil, nil)
	body := `{"subject":"5e95d3a1-1f18-4f0d-8f8b-12d934f82b07","token_version":4}`
	response := perform(srv.echo, http.MethodPost, "/api/v1/internal/token-status", body, nil)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d", response.Code)
	}
	response = perform(srv.echo, http.MethodPost, "/api/v1/internal/token-status", body, map[string]string{"Authorization": "Bearer service-key"})
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body)
	}
	var result map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result) != 2 || result["active"] != true || result["token_version"] != float64(4) {
		t.Fatalf("unexpected token status body: %#v", result)
	}
}
