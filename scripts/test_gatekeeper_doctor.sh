#!/usr/bin/env bash
set -euo pipefail

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required for this test." >&2
  exit 1
fi

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

COMPOSE_ARGS=(-f docker-compose.yml -f docker-compose.host.yml)

docker compose "${COMPOSE_ARGS[@]}" down --remove-orphans >/dev/null 2>&1 || true
docker compose "${COMPOSE_ARGS[@]}" up -d --build

scripts/gatekeeper_doctor.sh \
  --compose-file docker-compose.yml \
  --compose-file docker-compose.host.yml \
  --openclaw-config openclaw-config/local.json

if scripts/gatekeeper_doctor.sh \
  --compose-file docker-compose.yml \
  --compose-file docker-compose.host.yml \
  --mcp-url "http://127.0.0.1:65535/mcp" >/dev/null 2>&1; then
  fail "doctor should fail on broken MCP configuration"
fi

if scripts/gatekeeper_doctor.sh \
  --compose-file docker-compose.yml \
  --compose-file docker-compose.host.yml \
  --health-url "http://127.0.0.1:65534/healthz" >/dev/null 2>&1; then
  fail "doctor should fail on broken health configuration"
fi

echo "Gatekeeper doctor test passed."
