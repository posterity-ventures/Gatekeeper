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

MCP_URL="http://mcp-server:8081/mcp"

mcp_call() {
  docker compose exec -T gatekeeper-api wget -qO- -T 2 \
    --header="Content-Type: application/json" \
    --post-data "$1" \
    "$MCP_URL"
}

docker compose down --remove-orphans >/dev/null 2>&1 || true
docker compose up -d --build

wait_for_mcp() {
  for _ in $(seq 1 30); do
    if mcp_call '{"jsonrpc":"2.0","id":0,"method":"tools/list","params":{"session_id":"health","agent_id":"health"}}' \
      >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  fail "mcp-server did not become ready"
}

wait_for_mcp

LIST=$(mcp_call '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"session_id":"ci","agent_id":"ci-agent"}}')

echo "$LIST" | jq -e '.result.tools[] | select(.name=="fs.read")' >/dev/null || fail "fs.read not listed"
echo "$LIST" | jq -e '.result.tools[] | select(.name=="shell.exec")' >/dev/null || fail "shell.exec not listed"

BLOCKED=$(mcp_call '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell.exec","arguments":{"argv":["bash","-c","echo pwned"]},"session_id":"ci","agent_id":"ci-agent"}}')

DENY_CODE=$(echo "$BLOCKED" | jq -r '.error.code')
if [[ "$DENY_CODE" != "-32001" ]]; then
  fail "expected action_denied (-32001), got ${DENY_CODE}"
fi

echo "MCP integration test complete."
