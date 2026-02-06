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

API_URL="http://localhost:8080"
MCP_URL="http://mcp-server:8081/mcp"

api_call() {
  docker compose exec -T gatekeeper-api wget -qO- -T 2 \
    --header="Content-Type: application/json" \
    --post-data "$1" \
    "$2"
}

mcp_call() {
  docker compose exec -T gatekeeper-api wget -qO- -T 2 \
    --header="Content-Type: application/json" \
    --post-data "$1" \
    "$MCP_URL"
}

RULEPACK_DIR="/app/rulepacks/demo-egress"
docker compose down --remove-orphans >/dev/null 2>&1 || true
GK_RULEPACK_DIR="$RULEPACK_DIR" docker compose up -d --build

wait_for_mcp() {
  for _ in $(seq 1 30); do
    if mcp_call "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"tools/list\",\"params\":{\"session_id\":\"health\",\"agent_id\":\"health\"}}" \
      >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  fail "mcp-server did not become ready"
}

wait_for_mcp

SESSION="ci-netfetch"
AGENT="ci-netfetch-agent"

LIST=$(mcp_call "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{\"session_id\":\"$SESSION\",\"agent_id\":\"$AGENT\"}}")

if echo "$LIST" | jq -e '.result.tools[] | select(.name=="net.fetch")' >/dev/null; then
  fail "net.fetch listed before approval"
fi

CALL=$(mcp_call "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"net.fetch\",\"arguments\":{\"url\":\"https://example.com\",\"method\":\"GET\"},\"session_id\":\"$SESSION\",\"agent_id\":\"$AGENT\"}}")

APPROVAL_ID=$(echo "$CALL" | jq -r '.result.approval_id')
if [[ -z "$APPROVAL_ID" || "$APPROVAL_ID" == "null" ]]; then
  fail "expected approval_required for net.fetch"
fi

api_call '{"mode":"scoped_grant_only","ttl_seconds":300,"uses":1,"scope":{"tool":"net.fetch","domains":["example.com"],"methods":["GET"]}}' \
  "$API_URL/v1/approvals/$APPROVAL_ID/approve" >/dev/null

WAIT=$(mcp_call "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"approvals/wait\",\"params\":{\"approval_id\":\"$APPROVAL_ID\",\"timeout_seconds\":30}}")

TOKEN=$(echo "$WAIT" | jq -r '.result.token_id')
if [[ -z "$TOKEN" || "$TOKEN" == "null" ]]; then
  fail "expected token_id from approvals/wait"
fi

LIST2=$(mcp_call "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\",\"params\":{\"session_id\":\"$SESSION\",\"agent_id\":\"$AGENT\"}}")

echo "$LIST2" | jq -e '.result.tools[] | select(.name=="net.fetch")' >/dev/null || fail "net.fetch not listed after approval"

SUCCESS=$(mcp_call "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"net.fetch\",\"arguments\":{\"url\":\"https://example.com\",\"method\":\"GET\"},\"session_id\":\"$SESSION\",\"agent_id\":\"$AGENT\",\"token\":\"$TOKEN\"}}")

STATUS=$(echo "$SUCCESS" | jq -r '.result.status')
ERROR_CODE=$(echo "$SUCCESS" | jq -r '.error.code // empty')
if [[ "$STATUS" != "success" && "$ERROR_CODE" != "-32002" ]]; then
  fail "expected success or upstream_error calling net.fetch with token"
fi

BLOCKED=$(mcp_call "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"net.fetch\",\"arguments\":{\"url\":\"https://google.com\",\"method\":\"GET\"},\"session_id\":\"$SESSION\",\"agent_id\":\"$AGENT\",\"token\":\"$TOKEN\"}}")

DENY_CODE=$(echo "$BLOCKED" | jq -r '.error.code')
if [[ "$DENY_CODE" != "-32001" ]]; then
  fail "expected action_denied for non-allowlisted domain, got ${DENY_CODE}"
fi

echo "net.fetch integration test complete."
