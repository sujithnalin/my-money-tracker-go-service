package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	domain "github.com/sujithnalin/my-money-tracker-go-service/internal/domain/auth"
	"github.com/sujithnalin/my-money-tracker-go-service/internal/ports"
)

var (
	ErrInvalid     = errors.New("invalid request")
	ErrCredentials = errors.New("invalid credentials")
	ErrUnverified  = errors.New("email not verified")
	ErrUnavailable = errors.New("account unavailable")
	ErrRateLimited = errors.New("rate limit exceeded")
	ErrConflict    = errors.New("account already exists")
)

type Signer interface {
	Sign(string, int64, time.Time) (string, time.Time, error)
}
type Config struct {
	TokenPepper                           []byte
	VerificationTTL, ResetTTL, RefreshTTL time.Duration
	ClientLinkBase                        string
	HashConcurrency                       int
}
type Service struct {
	repo      ports.Repository
	cipher    ports.Cipher
	signer    Signer
	cfg       Config
	slots     chan struct{}
	blocklist domain.PasswordBlocklist
	dummyHash string
}

func New(repo ports.Repository, cipher ports.Cipher, signer Signer, cfg Config, blocklist domain.PasswordBlocklist) (*Service, error) {
	if repo == nil || cipher == nil || signer == nil || len(cfg.TokenPepper) < 32 || cfg.VerificationTTL <= 0 || cfg.ResetTTL <= 0 || cfg.RefreshTTL <= 0 || cfg.ClientLinkBase == "" {
		return nil, errors.New("invalid auth service configuration")
	}
	if cfg.HashConcurrency <= 0 {
		cfg.HashConcurrency = 2
	}
	dummyHash, err := domain.HashEncoded("identity-service-dummy-password-never-valid")
	if err != nil {
		return nil, err
	}
	return &Service{repo: repo, cipher: cipher, signer: signer, cfg: cfg, slots: make(chan struct{}, cfg.HashConcurrency), blocklist: blocklist, dummyHash: dummyHash}, nil
}

type Account struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}
type Credentials struct {
	AccessToken  string  `json:"access_token"`
	TokenType    string  `json:"token_type"`
	ExpiresIn    int64   `json:"expires_in"`
	RefreshToken string  `json:"refresh_token"`
	User         Account `json:"user"`
}
type delivery struct {
	To      string `json:"to"`
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

func (s *Service) Register(ctx context.Context, email, password string) (Account, error) {
	normalized, err := domain.NormalizeEmail(email)
	if err != nil {
		return Account{}, ErrInvalid
	}
	if err = domain.ValidatePassword(password, s.blocklist); err != nil {
		return Account{}, ErrInvalid
	}
	hash, err := s.hash(ctx, password)
	if err != nil {
		return Account{}, err
	}
	raw, err := domain.NewOpaqueToken()
	if err != nil {
		return Account{}, err
	}
	digest := domain.DigestToken(raw, s.cfg.TokenPepper)
	expires := time.Now().UTC().Add(s.cfg.VerificationTTL)
	payload, keyID, err := s.emailPayload(normalized, "Verify your email", "verify-email", raw)
	if err != nil {
		return Account{}, err
	}
	u, err := s.repo.Register(ctx, normalized, normalized, hash, digest, expires, payload, keyID, "verification_email")
	if err != nil {
		if errors.Is(err, ports.ErrConflict) {
			return Account{}, ErrConflict
		}
		return Account{}, err
	}
	return account(u), nil
}

func (s *Service) ResendVerification(ctx context.Context, email string) error {
	normalized, err := domain.NormalizeEmail(email)
	if err != nil {
		return ErrInvalid
	}
	raw, err := domain.NewOpaqueToken()
	if err != nil {
		return err
	}
	payload, keyID, err := s.emailPayload(normalized, "Verify your email", "verify-email", raw)
	if err != nil {
		return err
	}
	return s.repo.IssueOneTime(ctx, normalized, ports.VerifyEmail, domain.DigestToken(raw, s.cfg.TokenPepper), time.Now().UTC().Add(s.cfg.VerificationTTL), payload, keyID, "verification_email")
}
func (s *Service) VerifyEmail(ctx context.Context, raw string) error {
	if raw == "" || len(raw) > 256 {
		return ErrInvalid
	}
	return s.repo.ConsumeVerification(ctx, domain.DigestToken(raw, s.cfg.TokenPepper))
}

func (s *Service) Login(ctx context.Context, email, password string) (Credentials, error) {
	normalized, err := domain.NormalizeEmail(email)
	if err != nil {
		return Credentials{}, ErrCredentials
	}
	u, err := s.repo.FindByEmail(ctx, normalized)
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			_, _ = s.verify(ctx, password, s.dummyHash)
			return Credentials{}, ErrCredentials
		}
		return Credentials{}, err
	}
	valid, err := s.verify(ctx, password, u.PasswordHash)
	if err != nil {
		return Credentials{}, err
	}
	if !valid {
		return Credentials{}, ErrCredentials
	}
	if u.Status == "pending_verification" {
		return Credentials{}, ErrUnverified
	}
	if u.Status != "active" {
		return Credentials{}, ErrUnavailable
	}
	refresh, err := domain.NewOpaqueToken()
	if err != nil {
		return Credentials{}, err
	}
	expires := time.Now().UTC().Add(s.cfg.RefreshTTL)
	if err = s.repo.CreateSession(ctx, u.ID, u.TokenVersion, domain.DigestToken(refresh, s.cfg.TokenPepper), expires, "login_succeeded"); err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			return Credentials{}, ErrCredentials
		}
		return Credentials{}, err
	}
	return s.credentials(u, refresh, time.Now().UTC())
}

func (s *Service) Refresh(ctx context.Context, refresh string) (Credentials, error) {
	if refresh == "" || len(refresh) > 256 {
		return Credentials{}, ErrCredentials
	}
	next, err := domain.NewOpaqueToken()
	if err != nil {
		return Credentials{}, err
	}
	u, _, err := s.repo.RotateRefresh(ctx, domain.DigestToken(refresh, s.cfg.TokenPepper), domain.DigestToken(next, s.cfg.TokenPepper), time.Now().UTC().Add(s.cfg.RefreshTTL))
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			return Credentials{}, ErrCredentials
		}
		return Credentials{}, err
	}
	return s.credentials(u, next, time.Now().UTC())
}

func (s *Service) RequestPasswordReset(ctx context.Context, email string) error {
	normalized, err := domain.NormalizeEmail(email)
	if err != nil {
		return ErrInvalid
	}
	raw, err := domain.NewOpaqueToken()
	if err != nil {
		return err
	}
	payload, keyID, err := s.emailPayload(normalized, "Reset your password", "password-reset", raw)
	if err != nil {
		return err
	}
	return s.repo.IssueOneTime(ctx, normalized, ports.ResetPassword, domain.DigestToken(raw, s.cfg.TokenPepper), time.Now().UTC().Add(s.cfg.ResetTTL), payload, keyID, "password_reset_email")
}

func (s *Service) CompletePasswordReset(ctx context.Context, raw, newPassword string) error {
	if raw == "" || len(raw) > 256 {
		return ErrInvalid
	}
	if err := domain.ValidatePassword(newPassword, s.blocklist); err != nil {
		return ErrInvalid
	}
	digest := domain.DigestToken(raw, s.cfg.TokenPepper)
	recipient, err := s.repo.ResetRecipient(ctx, digest)
	if err != nil {
		return err
	}
	hash, err := s.hash(ctx, newPassword)
	if err != nil {
		return err
	}
	payload, keyID, err := s.emailNotice(recipient, "Your password was changed", "Your password was changed. If this was not you, contact support immediately.")
	if err != nil {
		return err
	}
	return s.repo.CompleteReset(ctx, digest, hash, time.Now().UTC(), payload, keyID, "password_reset_completed")
}

func (s *Service) TokenStatus(ctx context.Context, id string) (bool, int64, error) {
	return s.repo.TokenStatus(ctx, id)
}
func (s *Service) AllowRate(ctx context.Context, scope, remote, account string, limit int, window time.Duration) error {
	if normalized, err := domain.NormalizeEmail(account); err == nil {
		account = normalized
	} else {
		account = strings.ToLower(strings.TrimSpace(account))
	}
	for _, subject := range []string{"ip:" + remote, "account:" + account} {
		if strings.HasSuffix(subject, ":") {
			continue
		}
		mac := hmac.New(sha256.New, s.cfg.TokenPepper)
		_, _ = mac.Write([]byte(scope + "|" + subject))
		ok, err := s.repo.AllowRate(ctx, mac.Sum(nil), time.Now().UTC(), limit, window)
		if err != nil {
			return err
		}
		if !ok {
			return ErrRateLimited
		}
	}
	return nil
}
func (s *Service) Ready(ctx context.Context) error { return s.repo.Ready(ctx) }

func (s *Service) credentials(u ports.User, refresh string, now time.Time) (Credentials, error) {
	access, expiry, err := s.signer.Sign(u.ID, u.TokenVersion, now)
	if err != nil {
		return Credentials{}, err
	}
	return Credentials{AccessToken: access, TokenType: "Bearer", ExpiresIn: int64(time.Until(expiry).Seconds()), RefreshToken: refresh, User: account(u)}, nil
}
func account(u ports.User) Account {
	return Account{ID: u.ID, Email: u.Email, Status: u.Status, CreatedAt: u.CreatedAt}
}
func (s *Service) hash(ctx context.Context, password string) (string, error) {
	select {
	case s.slots <- struct{}{}:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	defer func() { <-s.slots }()
	return domain.HashEncoded(password)
}
func (s *Service) verify(ctx context.Context, password, encoded string) (bool, error) {
	select {
	case s.slots <- struct{}{}:
	case <-ctx.Done():
		return false, ctx.Err()
	}
	defer func() { <-s.slots }()
	return domain.VerifyEncoded(password, encoded), nil
}
func (s *Service) emailPayload(email, subject, path, raw string) ([]byte, string, error) {
	base := strings.TrimRight(s.cfg.ClientLinkBase, "/")
	link := fmt.Sprintf("%s/%s#token=%s", base, path, raw)
	body := fmt.Sprintf("Use this link to continue: %s\nIf you did not request this, you can ignore this message.", link)
	return s.emailNotice(email, subject, body)
}
func (s *Service) emailNotice(email, subject, body string) ([]byte, string, error) {
	data, err := json.Marshal(delivery{To: email, Subject: subject, Body: body})
	if err != nil {
		return nil, "", err
	}
	return s.cipher.Encrypt(data)
}

func AccountDigest(value string, key []byte) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write([]byte(strings.ToLower(strings.TrimSpace(value))))
	return m.Sum(nil)
}
