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
API_URL="http://gatekeeper-api:8080"

mcp_call() {
  docker compose exec -T gatekeeper-api wget -qO- -T 2 \
    --header="Content-Type: application/json" \
    --post-data "$1" \
    "$MCP_URL"
}

api_post() {
  local path="$1"
  local payload="$2"
  docker compose exec -T gatekeeper-api wget -qO- -T 2 \
    --header="Content-Type: application/json" \
    --post-data "$payload" \
    "${API_URL}${path}"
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
if echo "$LIST" | jq -e '.result.tools[] | select(.name=="net.fetch")' >/dev/null; then
  fail "net.fetch should not be listed without scoped token"
fi

BLOCKED=$(mcp_call '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell.exec","arguments":{"argv":["bash","-c","echo pwned"]},"session_id":"ci","agent_id":"ci-agent"}}')

DENY_CODE=$(echo "$BLOCKED" | jq -r '.error.code')
if [[ "$DENY_CODE" != "-32001" ]]; then
  fail "expected action_denied (-32001), got ${DENY_CODE}"
fi

FETCH_BLOCKED=$(mcp_call '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"net.fetch","arguments":{"url":"https://denied.example","method":"GET"},"session_id":"ci","agent_id":"ci-agent"}}')
FETCH_DENY_CODE=$(echo "$FETCH_BLOCKED" | jq -r '.error.code')
if [[ "$FETCH_DENY_CODE" != "-32001" ]]; then
  fail "expected net.fetch action_denied (-32001), got ${FETCH_DENY_CODE}"
fi
FETCH_REASON=$(echo "$FETCH_BLOCKED" | jq -r '.error.data.reason')
if [[ "$FETCH_REASON" != "net_fetch_domain_not_allowed" ]]; then
  fail "expected net_fetch_domain_not_allowed, got ${FETCH_REASON}"
fi

FETCH_ASK=$(mcp_call '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"net.fetch","arguments":{"url":"https://mcp-server:8081/mcp","method":"GET"},"session_id":"ci-fetch","agent_id":"ci-agent"}}')
FETCH_ASK_STATUS=$(echo "$FETCH_ASK" | jq -r '.result.status')
if [[ "$FETCH_ASK_STATUS" != "approval_required" ]]; then
  fail "expected approval_required for allowlisted net.fetch, got ${FETCH_ASK_STATUS}"
fi
FETCH_APPROVAL_ID=$(echo "$FETCH_ASK" | jq -r '.result.approval_id')
if [[ -z "$FETCH_APPROVAL_ID" || "$FETCH_APPROVAL_ID" == "null" ]]; then
  fail "missing approval_id for net.fetch"
fi

FETCH_APPROVE=$(api_post "/v1/approvals/${FETCH_APPROVAL_ID}/approve" '{"mode":"scoped_grant_only","ttl_seconds":120,"uses":1,"scope":{"tool":"net.fetch","domains":["mcp-server"],"methods":["GET"],"max_response_bytes":4096}}')
FETCH_TOKEN_ID=$(echo "$FETCH_APPROVE" | jq -r '.token_id')
if [[ -z "$FETCH_TOKEN_ID" || "$FETCH_TOKEN_ID" == "null" ]]; then
  fail "expected token_id from net.fetch approval"
fi

LIST_FETCH=$(mcp_call '{"jsonrpc":"2.0","id":5,"method":"tools/list","params":{"session_id":"ci-fetch","agent_id":"ci-agent"}}')
echo "$LIST_FETCH" | jq -e '.result.tools[] | select(.name=="net.fetch")' >/dev/null || fail "net.fetch not listed after scoped grant"

FETCH_WITH_TOKEN=$(mcp_call "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"net.fetch\",\"arguments\":{\"url\":\"https://mcp-server:8081/mcp\",\"method\":\"GET\"},\"session_id\":\"ci-fetch\",\"agent_id\":\"ci-agent\",\"token\":\"${FETCH_TOKEN_ID}\"}}")
FETCH_WITH_TOKEN_CODE=$(echo "$FETCH_WITH_TOKEN" | jq -r '.error.code')
if [[ "$FETCH_WITH_TOKEN_CODE" != "-32002" ]]; then
  fail "expected upstream_error (-32002) for approved net.fetch execution, got ${FETCH_WITH_TOKEN_CODE}"
fi

echo "MCP integration test complete."
