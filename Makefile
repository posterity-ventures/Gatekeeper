.PHONY: dev build test lint anton-suite security-regressions

dev:
	docker compose up --build

build:
	go build ./api/cmd/gatekeeper
	go build ./runner/cmd/runner
	go build ./reference-agent

test:
	go test ./...

anton-suite:
	GK_TEST_SUITE=anton docker compose run --rm reference-agent

security-regressions: test anton-suite
	@echo "All security regression tests passed"
