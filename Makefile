.PHONY: dev build test lint

dev:
	docker compose up --build

build:
	go build ./api/cmd/gatekeeper
	go build ./runner/cmd/runner
	go build ./reference-agent

test:
	go test ./...
