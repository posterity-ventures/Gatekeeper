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

docker compose up -d --build

LIST=$(curl -sS -X POST http://localhost:8081/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"session_id":"ci","agent_id":"ci-agent"}}')

echo "$LIST" | jq -e '.result.tools[] | select(.name=="fs.read")' >/dev/null || fail "fs.read not listed"
echo "$LIST" | jq -e '.result.tools[] | select(.name=="shell.exec")' >/dev/null || fail "shell.exec not listed"

BLOCKED=$(curl -sS -X POST http://localhost:8081/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell.exec","arguments":{"argv":["bash","-c","echo pwned"]},"session_id":"ci","agent_id":"ci-agent"}}')

DENY_CODE=$(echo "$BLOCKED" | jq -r '.error.code')
if [[ "$DENY_CODE" != "-32001" ]]; then
  fail "expected action_denied (-32001), got ${DENY_CODE}"
fi

echo "MCP integration test complete."
