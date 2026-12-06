package main

import (
	"context"
	"fmt"
	"os"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sujithnalin/my-money-tracker-go-service/internal/infrastructure/postgres"
	"github.com/sujithnalin/my-money-tracker-go-service/internal/observability"
)

func main() {
	logger := observability.NewLogger()
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		logger.Error("DATABASE_URL required")
		os.Exit(1)
	}
	pool, err := pgxpool.New(context.Background(), url)
	if err != nil {
		logger.Error("database setup failed", "error_type", fmt.Sprintf("%T", err))
		os.Exit(1)
	}
	defer pool.Close()
	if err = postgres.Migrate(context.Background(), pool, "migrations"); err != nil {
		logger.Error("migration failed", "error_type", fmt.Sprintf("%T", err))
		os.Exit(1)
	}
}
