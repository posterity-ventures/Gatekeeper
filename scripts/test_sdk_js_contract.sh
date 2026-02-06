#!/usr/bin/env bash
set -euo pipefail

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

MCP_URL="${GK_MCP_URL:-http://localhost:8081/mcp}"
API_BASE="${GK_API_BASE:-http://localhost:8080}"

wait_for_mcp() {
  local payload='{"jsonrpc":"2.0","id":0,"method":"tools/list","params":{"session_id":"sdk-health","agent_id":"sdk-health"}}'
  for _ in $(seq 1 45); do
    if curl -fsS -m 2 -H "Content-Type: application/json" -d "${payload}" "${MCP_URL}" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  fail "mcp endpoint did not become ready at ${MCP_URL}"
}

docker compose -f docker-compose.yml -f docker-compose.host.yml down --remove-orphans >/dev/null 2>&1 || true
docker compose -f docker-compose.yml -f docker-compose.host.yml up -d --build

wait_for_mcp

GK_MCP_URL="${MCP_URL}" GK_API_BASE="${API_BASE}" node --test sdk/js/integration.test.js

echo "SDK JS live contract test passed."
