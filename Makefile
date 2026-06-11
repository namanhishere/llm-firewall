.PHONY: build test lint run clean db-migrate db-reset

build:
	go build -o gateway ./cmd/gateway

test:
	go test ./...

lint:
	go vet ./...

run:
	go run ./cmd/gateway

clean:
	rm -f gateway
	rm -f data/*.db

db-migrate:
	goose -dir data/migrations sqlite3 data/gateway.db up

db-reset:
	goose -dir data/migrations sqlite3 data/gateway.db reset
