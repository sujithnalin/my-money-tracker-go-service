package main

import (
	"context"
	"fmt"
	"os"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sujithnalin/my-money-tracker-go-service/internal/config"
	"github.com/sujithnalin/my-money-tracker-go-service/internal/infrastructure/email"
	"github.com/sujithnalin/my-money-tracker-go-service/internal/infrastructure/postgres"
	"github.com/sujithnalin/my-money-tracker-go-service/internal/infrastructure/token"
	"github.com/sujithnalin/my-money-tracker-go-service/internal/observability"
)

func main() {
	logger := observability.NewLogger()
	cfg, err := config.LoadWorker()
	if err != nil {
		logger.Error("worker_config_invalid", "error_type", fmt.Sprintf("%T", err))
		os.Exit(1)
	}
	pool, err := pgxpool.New(context.Background(), cfg.DatabaseURL)
	if err != nil {
		logger.Error("worker_database_unavailable", "error_type", fmt.Sprintf("%T", err))
		os.Exit(1)
	}
	defer pool.Close()
	cipher, err := token.NewOutboxCipher(cfg.OutboxKey, cfg.OutboxKeyID)
	if err != nil {
		logger.Error("worker_cipher_invalid", "error_type", fmt.Sprintf("%T", err))
		os.Exit(1)
	}
	dispatch, err := email.NewDispatcher(postgres.New(pool), cipher, email.SMTP{Address: cfg.SMTPAddress, Username: cfg.SMTPUsername, Password: cfg.SMTPPassword, From: cfg.SMTPFrom, RequireTLS: cfg.SMTPRequireTLS}, logger, "cloud-run-job")
	if err != nil {
		logger.Error("worker_setup_failed", "error_type", fmt.Sprintf("%T", err))
		os.Exit(1)
	}
	if _, err = dispatch.RunOnce(context.Background()); err != nil {
		logger.Error("outbox_batch_failed", "error_type", fmt.Sprintf("%T", err))
		os.Exit(1)
	}
}
