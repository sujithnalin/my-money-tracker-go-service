package ports

import (
	"context"
	"errors"
	"time"
)

var ErrNotFound = errors.New("record not found")
var ErrConflict = errors.New("record conflict")

type requestIDKey struct{}

func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, id)
}
func RequestID(ctx context.Context) string { id, _ := ctx.Value(requestIDKey{}).(string); return id }

type User struct {
	ID           string
	Email        string
	Status       string
	PasswordHash string
	TokenVersion int64
	CreatedAt    time.Time
}

type OneTimePurpose string

const (
	VerifyEmail   OneTimePurpose = "verify_email"
	ResetPassword OneTimePurpose = "reset_password"
)

type Repository interface {
	Register(context.Context, string, string, string, []byte, time.Time, []byte, string, string) (User, error)
	IssueOneTime(context.Context, string, OneTimePurpose, []byte, time.Time, []byte, string, string) error
	ConsumeVerification(context.Context, []byte) error
	FindByEmail(context.Context, string) (User, error)
	CreateSession(context.Context, string, int64, []byte, time.Time, string) error
	RotateRefresh(context.Context, []byte, []byte, time.Time) (User, string, error)
	CompleteReset(context.Context, []byte, string, time.Time, []byte, string, string) error
	ResetRecipient(context.Context, []byte) (string, error)
	TokenStatus(context.Context, string) (bool, int64, error)
	AllowRate(context.Context, []byte, time.Time, int, time.Duration) (bool, error)
	Ready(context.Context) error
}

type Cipher interface {
	Encrypt([]byte) ([]byte, string, error)
	Decrypt([]byte, string) ([]byte, error)
}

type Mailer interface {
	Send(context.Context, string, string, string, string) error
}

type OutboxItem struct {
	ID, EventType, KeyID string
	Ciphertext           []byte
	Attempts             int
}
type OutboxRepository interface {
	LeaseOutbox(context.Context, string, int, time.Duration) ([]OutboxItem, error)
	Cleanup(context.Context) error
	MarkOutboxDelivered(context.Context, string) error
	RetryOutbox(context.Context, string, string, time.Duration, int) error
}
