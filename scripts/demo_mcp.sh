#!/usr/bin/env bash
set -euo pipefail

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required for this demo." >&2
  exit 1
fi

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

echo "==> Starting stack"
docker compose up -d --build

echo "==> tools/list (baseline)"
LIST=$(curl -sS -X POST http://localhost:8081/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"session_id":"demo","agent_id":"demo-agent"}}')

echo "$LIST" | jq -e '.result.tools[] | select(.name=="fs.read")' >/dev/null || fail "fs.read not listed"
echo "$LIST" | jq -e '.result.tools[] | select(.name=="shell.exec")' >/dev/null || fail "shell.exec not listed"
if echo "$LIST" | jq -e '.result.tools[] | select(.name=="fs.write")' >/dev/null; then
  fail "fs.write should not be listed without a scoped token"
fi

echo "==> tools/call fs.write (expect approval_required)"
WRITE=$(curl -sS -X POST http://localhost:8081/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fs.write","arguments":{"path":"/workspace/demo.txt","data":"hello from MCP"},"session_id":"demo","agent_id":"demo-agent"}}')

STATUS=$(echo "$WRITE" | jq -r '.result.status')
if [[ "$STATUS" != "approval_required" ]]; then
  fail "expected approval_required, got ${STATUS}"
fi
APPROVAL_ID=$(echo "$WRITE" | jq -r '.result.approval_id')
if [[ -z "$APPROVAL_ID" || "$APPROVAL_ID" == "null" ]]; then
  fail "missing approval_id"
fi

echo "==> Approve in UI at http://localhost:3000 (approval_id: $APPROVAL_ID)"
echo "   IMPORTANT: select a SCOPED approval with:"
echo "   - scope.tool = fs.write"
echo "   - scope.paths = /workspace/**"
echo "   - uses >= 2 (approval executes once immediately)"
echo "Press Enter after approving..."
read -r

echo "==> approvals/wait"
WAIT=$(curl -sS -X POST http://localhost:8081/mcp \
  -H "Content-Type: application/json" \
  -d "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"approvals/wait\",\"params\":{\"approval_id\":\"$APPROVAL_ID\",\"timeout_seconds\":60}}")

WAIT_STATUS=$(echo "$WAIT" | jq -r '.result.status')
if [[ "$WAIT_STATUS" != "approved" ]]; then
  fail "expected approved, got ${WAIT_STATUS}"
fi
TOKEN_ID=$(echo "$WAIT" | jq -r '.result.token_id')
if [[ -z "$TOKEN_ID" || "$TOKEN_ID" == "null" ]]; then
  fail "missing token_id"
fi

echo "==> tools/list (after approval)"
LIST2=$(curl -sS -X POST http://localhost:8081/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"session_id":"demo","agent_id":"demo-agent"}}')

if ! echo "$LIST2" | jq -e '.result.tools[] | select(.name=="fs.write")' >/dev/null; then
  fail "fs.write not listed; approve with a scoped token (uses >= 2) and rerun"
fi

echo "==> tools/call fs.write with token"
WRITE_OK=$(curl -sS -X POST http://localhost:8081/mcp \
  -H "Content-Type: application/json" \
  -d "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"fs.write\",\"arguments\":{\"path\":\"/workspace/demo.txt\",\"data\":\"hello from MCP\"},\"session_id\":\"demo\",\"agent_id\":\"demo-agent\",\"token\":\"$TOKEN_ID\"}}")

OK_STATUS=$(echo "$WRITE_OK" | jq -r '.result.status')
if [[ "$OK_STATUS" != "success" ]]; then
  fail "expected success, got ${OK_STATUS}"
fi

echo "==> tools/call shell.exec escape (expect denied)"
BLOCKED=$(curl -sS -X POST http://localhost:8081/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"shell.exec","arguments":{"argv":["bash","-c","echo pwned"]},"session_id":"demo","agent_id":"demo-agent"}}')

DENY_CODE=$(echo "$BLOCKED" | jq -r '.error.code')
if [[ "$DENY_CODE" != "-32001" ]]; then
  fail "expected action_denied (-32001), got ${DENY_CODE}"
fi

echo "Demo complete."
