package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	app "github.com/sujithnalin/my-money-tracker-go-service/internal/application/auth"
	"github.com/sujithnalin/my-money-tracker-go-service/internal/config"
	"github.com/sujithnalin/my-money-tracker-go-service/internal/domain/auth"
	"github.com/sujithnalin/my-money-tracker-go-service/internal/infrastructure/postgres"
	"github.com/sujithnalin/my-money-tracker-go-service/internal/infrastructure/token"
	"github.com/sujithnalin/my-money-tracker-go-service/internal/observability"
	httptransport "github.com/sujithnalin/my-money-tracker-go-service/internal/transport/http"
)

func main() {
	logger := observability.NewLogger()
	if err := run(logger); err != nil {
		logger.Error("service_stopped", "error_type", fmt.Sprintf("%T", err))
		os.Exit(1)
	}
}
func run(logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	key, err := config.LoadECPrivateKey(cfg.JWTKeyFile)
	if err != nil {
		return err
	}
	signer, err := token.NewSigner(key, cfg.JWTKeyID, cfg.JWTIssuer, cfg.JWTAudience, cfg.AccessTTL)
	if err != nil {
		return err
	}
	cipher, err := token.NewOutboxCipher(cfg.OutboxKey, cfg.OutboxKeyID)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	shutdownTracing, err := observability.Setup(ctx, "my-money-tracker-identity")
	if err != nil {
		return err
	}
	defer func() {
		shutdownCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = shutdownTracing(shutdownCtx)
	}()
	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err = pool.Ping(ctx); err != nil {
		return err
	}
	repo := postgres.New(pool)
	blocklist, err := auth.LoadBlocklist(cfg.PasswordBlocklistFile)
	if err != nil {
		return err
	}
	service, err := app.New(repo, cipher, signer, app.Config{TokenPepper: cfg.TokenPepper, VerificationTTL: cfg.VerificationTTL, ResetTTL: cfg.ResetTTL, RefreshTTL: cfg.RefreshTTL, ClientLinkBase: cfg.ClientLinkBase, HashConcurrency: config.Int("ARGON2_CONCURRENCY", 2)}, blocklist)
	if err != nil {
		return err
	}
	e := httptransport.New(service, signer, cfg.ServiceToken, cfg.CORSOrigins, logger)
	server := &http.Server{Addr: cfg.HTTPAddress, Handler: observability.HTTPHandler(e.Handler()), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	errCh := make(chan error, 1)
	go func() { errCh <- server.ListenAndServe() }()
	select {
	case <-ctx.Done():
		shutdownCtx, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		return server.Shutdown(shutdownCtx)
	case err = <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
