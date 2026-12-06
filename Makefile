.PHONY: run test vet migrate-up build generate

run:
	set -a; . ./.env; set +a; go run ./cmd/api

worker:
	set -a; . ./.env; set +a; go run ./cmd/outbox-worker

test:
	go test ./...

vet:
	go vet ./...

migrate-up:
	set -a; . ./.env; set +a; go run ./cmd/migrate

build:
	go build ./cmd/api ./cmd/outbox-worker ./cmd/migrate ./cmd/dev-secrets

generate:
	go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1 generate
