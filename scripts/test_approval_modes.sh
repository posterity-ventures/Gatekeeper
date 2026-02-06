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

API_BASE="http://localhost:8080"

api_call() {
  docker compose exec -T gatekeeper-api wget -qO- -T 2 \
    --header="Content-Type: application/json" \
    --post-data "$1" \
    "$2"
}

api_get() {
  docker compose exec -T gatekeeper-api wget -qO- -T 2 "$1"
}

docker compose down --remove-orphans >/dev/null 2>&1 || true
docker compose up -d --build

READY=0
for _ in $(seq 1 30); do
  if api_get "${API_BASE}/healthz" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 1
done
if [[ "$READY" != "1" ]]; then
  fail "gatekeeper-api did not become ready"
fi

DATA_B64=$(printf "hello from approval modes" | base64 | tr -d '\n')
SESSION_ID="approval-modes"
AGENT_ID="approval-agent"

echo "==> Test 1: scoped_grant_only does not consume token"
SUBMIT=$(api_call "{\"tool\":\"fs.write\",\"path\":\"/workspace/approval-scoped.txt\",\"data_b64\":\"${DATA_B64}\",\"session_id\":\"${SESSION_ID}\",\"agent_id\":\"${AGENT_ID}\"}" \
  "${API_BASE}/v1/actions/submit")

DECISION=$(echo "$SUBMIT" | jq -r '.decision')
if [[ "$DECISION" != "ASK" ]]; then
  fail "expected ASK decision, got ${DECISION}"
fi
APPROVAL_ID=$(echo "$SUBMIT" | jq -r '.approval_id')
if [[ -z "$APPROVAL_ID" || "$APPROVAL_ID" == "null" ]]; then
  fail "missing approval_id"
fi

APPROVE=$(api_call '{"mode":"scoped_grant_only","ttl_seconds":300,"uses":1,"scope":{"tool":"fs.write","paths":["/workspace/approval-scoped.txt"]}}' \
  "${API_BASE}/v1/approvals/${APPROVAL_ID}/approve")

echo "$APPROVE" | jq -e '.executed_on_approval == false' >/dev/null || fail "expected executed_on_approval=false"
echo "$APPROVE" | jq -e '.token_consumed == false' >/dev/null || fail "expected token_consumed=false"
TOKEN_ID=$(echo "$APPROVE" | jq -r '.token_id')
if [[ -z "$TOKEN_ID" || "$TOKEN_ID" == "null" ]]; then
  fail "missing token_id"
fi
USES_REMAINING=$(echo "$APPROVE" | jq -r '.token.uses_remaining')
if [[ "$USES_REMAINING" != "1" ]]; then
  fail "expected uses_remaining=1, got ${USES_REMAINING}"
fi

TOKENS=$(api_get "${API_BASE}/v1/tokens/active?session_id=${SESSION_ID}")
COUNT=$(echo "$TOKENS" | jq -r '.tokens | length')
if [[ "$COUNT" != "1" ]]; then
  fail "expected 1 scoped token, got ${COUNT}"
fi

SUBMIT_OK=$(docker compose exec -T gatekeeper-api wget -qO- -T 2 \
  --header="Content-Type: application/json" \
  --header="X-GK-Token: ${TOKEN_ID}" \
  --post-data "{\"tool\":\"fs.write\",\"path\":\"/workspace/approval-scoped.txt\",\"data_b64\":\"${DATA_B64}\",\"session_id\":\"${SESSION_ID}\",\"agent_id\":\"${AGENT_ID}\"}" \
  "${API_BASE}/v1/actions/submit")

OK_DECISION=$(echo "$SUBMIT_OK" | jq -r '.decision')
if [[ "$OK_DECISION" != "ALLOW" ]]; then
  fail "expected ALLOW decision, got ${OK_DECISION}"
fi

TOKENS_AFTER=$(api_get "${API_BASE}/v1/tokens/active?session_id=${SESSION_ID}")
COUNT_AFTER=$(echo "$TOKENS_AFTER" | jq -r '.tokens | length')
if [[ "$COUNT_AFTER" != "0" ]]; then
  fail "expected token to be consumed after submit, got ${COUNT_AFTER}"
fi

echo "==> Test 2: one_shot_run_now consumes token and executes"
SUBMIT2=$(api_call "{\"tool\":\"fs.write\",\"path\":\"/workspace/approval-oneshot.txt\",\"data_b64\":\"${DATA_B64}\",\"session_id\":\"${SESSION_ID}\",\"agent_id\":\"${AGENT_ID}\"}" \
  "${API_BASE}/v1/actions/submit")

DECISION2=$(echo "$SUBMIT2" | jq -r '.decision')
if [[ "$DECISION2" != "ASK" ]]; then
  fail "expected ASK decision, got ${DECISION2}"
fi
APPROVAL_ID2=$(echo "$SUBMIT2" | jq -r '.approval_id')
if [[ -z "$APPROVAL_ID2" || "$APPROVAL_ID2" == "null" ]]; then
  fail "missing approval_id"
fi

APPROVE2=$(api_call '{"mode":"one_shot_run_now","ttl_seconds":300,"uses":1}' \
  "${API_BASE}/v1/approvals/${APPROVAL_ID2}/approve")

echo "$APPROVE2" | jq -e '.executed_on_approval == true' >/dev/null || fail "expected executed_on_approval=true"
echo "$APPROVE2" | jq -e '.token_consumed == true' >/dev/null || fail "expected token_consumed=true"
echo "$APPROVE2" | jq -e '.result.exit_code == 0' >/dev/null || fail "expected result exit_code=0"

TOKEN_ID2=$(echo "$APPROVE2" | jq -r '.token_id')
SUBMIT3=$(docker compose exec -T gatekeeper-api wget -qO- -T 2 \
  --header="Content-Type: application/json" \
  --header="X-GK-Token: ${TOKEN_ID2}" \
  --post-data "{\"tool\":\"fs.write\",\"path\":\"/workspace/approval-oneshot.txt\",\"data_b64\":\"${DATA_B64}\",\"session_id\":\"${SESSION_ID}\",\"agent_id\":\"${AGENT_ID}\"}" \
  "${API_BASE}/v1/actions/submit")

DECISION3=$(echo "$SUBMIT3" | jq -r '.decision')
if [[ "$DECISION3" != "ASK" ]]; then
  fail "expected token to be consumed, got decision ${DECISION3}"
fi

echo "Approval modes test complete."
