package email

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"time"

	"github.com/sujithnalin/my-money-tracker-go-service/internal/ports"
)

type Cipher interface {
	Decrypt([]byte, string) ([]byte, error)
}
type message struct {
	To      string `json:"to"`
	Subject string `json:"subject"`
	Body    string `json:"body"`
}
type Dispatcher struct {
	repo   ports.OutboxRepository
	cipher Cipher
	mailer ports.Mailer
	logger *slog.Logger
	owner  string
}

func NewDispatcher(repo ports.OutboxRepository, cipher Cipher, mailer ports.Mailer, logger *slog.Logger, owner string) (*Dispatcher, error) {
	if repo == nil || cipher == nil || mailer == nil || owner == "" {
		return nil, errors.New("invalid outbox dispatcher configuration")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Dispatcher{repo: repo, cipher: cipher, mailer: mailer, logger: logger, owner: owner}, nil
}

func (d *Dispatcher) RunOnce(ctx context.Context) (int, error) {
	if err := d.repo.Cleanup(ctx); err != nil {
		return 0, err
	}
	items, err := d.repo.LeaseOutbox(ctx, d.owner, 50, 2*time.Minute)
	if err != nil {
		return 0, err
	}
	sent := 0
	for _, item := range items {
		plain, e := d.cipher.Decrypt(item.Ciphertext, item.KeyID)
		if e == nil {
			var msg message
			e = json.Unmarshal(plain, &msg)
			if e == nil && msg.To != "" && msg.Subject != "" && msg.Body != "" {
				e = d.mailer.Send(ctx, item.ID, msg.To, msg.Subject, msg.Body)
			} else if e == nil {
				e = errors.New("invalid delivery message")
			}
		}
		if e == nil {
			e = d.repo.MarkOutboxDelivered(ctx, item.ID)
			if e == nil {
				sent++
				continue
			}
		}
		backoff := time.Duration(math.Min(float64(30*time.Second*time.Duration(1<<min(item.Attempts-1, 10))), float64(15*time.Minute)))
		if retryErr := d.repo.RetryOutbox(ctx, item.ID, fmt.Sprintf("%T", e), backoff, 8); retryErr != nil {
			d.logger.Error("outbox_update_failed", "event_id", item.ID, "error_type", fmt.Sprintf("%T", retryErr))
		}
		d.logger.Warn("outbox_delivery_failed", "event_id", item.ID, "event_type", item.EventType, "attempt", item.Attempts, "error_type", fmt.Sprintf("%T", e))
	}
	return sent, nil
}
