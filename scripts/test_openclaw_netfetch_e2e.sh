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

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export GK_WORKSPACE="${GK_WORKSPACE:-$ROOT_DIR}"
export OPENCLAW_IMAGE="${OPENCLAW_IMAGE:-alpine/openclaw:latest}"

ensure_plugin_build() {
  if [[ -f "${ROOT_DIR}/openclaw-plugin/dist/index.js" ]]; then
    return 0
  fi
  if ! command -v npm >/dev/null 2>&1; then
    fail "npm is required to build openclaw-plugin (missing dist/index.js)"
  fi
  npm --prefix "${ROOT_DIR}/openclaw-plugin" install --no-package-lock >/dev/null
  npm --prefix "${ROOT_DIR}/openclaw-plugin" run build >/dev/null
}

mcp_call() {
  docker compose --profile openclaw exec -T openclaw wget -qO- -T 3 \
    --header="Content-Type: application/json" \
    --post-data "$1" \
    "http://mcp-server:8081/mcp"
}

api_post() {
  local path="$1"
  local payload="$2"
  docker compose --profile openclaw exec -T gatekeeper-api wget -qO- -T 3 \
    --header="Content-Type: application/json" \
    --post-data "$payload" \
    "http://gatekeeper-api:8080${path}"
}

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

ensure_plugin_build

docker compose --profile openclaw down --remove-orphans >/dev/null 2>&1 || true
docker compose --profile openclaw up -d --build

OPENCLAW_ID="$(docker compose --profile openclaw ps -aq openclaw)"
if [[ -z "${OPENCLAW_ID}" ]]; then
  fail "openclaw container not found"
fi
if [[ "$(docker inspect -f '{{.State.Running}}' "${OPENCLAW_ID}")" != "true" ]]; then
  docker compose --profile openclaw logs --tail 200 openclaw >&2 || true
  fail "openclaw container is not running"
fi

PLUGIN_LIST_OUTPUT="$(
  docker compose --profile openclaw exec -T openclaw node /app/openclaw.mjs plugins list --json 2>&1 || true
)"
if ! echo "${PLUGIN_LIST_OUTPUT}" | grep -Eq '"id"[[:space:]]*:[[:space:]]*"openclaw-plugin"'; then
  echo "${PLUGIN_LIST_OUTPUT}" >&2
  fail "openclaw-plugin was not discovered by openclaw"
fi
if ! echo "${PLUGIN_LIST_OUTPUT}" | grep -Eq '"gk.net.fetch"'; then
  echo "${PLUGIN_LIST_OUTPUT}" >&2
  fail "gk.net.fetch was not registered by openclaw-plugin"
fi

wait_for_mcp

SESSION="openclaw-netfetch-e2e"
AGENT="openclaw-agent"

LIST0="$(mcp_call "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{\"session_id\":\"${SESSION}\",\"agent_id\":\"${AGENT}\"}}")"
if echo "${LIST0}" | jq -e '.result.tools[] | select(.name=="net.fetch")' >/dev/null; then
  fail "net.fetch should not be listed before approval"
fi

ASK="$(mcp_call "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"net.fetch\",\"arguments\":{\"url\":\"https://mcp-server:8081/mcp\",\"method\":\"GET\"},\"session_id\":\"${SESSION}\",\"agent_id\":\"${AGENT}\"}}")"
ASK_STATUS="$(echo "${ASK}" | jq -r '.result.status')"
if [[ "${ASK_STATUS}" != "approval_required" ]]; then
  fail "expected approval_required for net.fetch, got ${ASK_STATUS}"
fi
APPROVAL_ID="$(echo "${ASK}" | jq -r '.result.approval_id')"
if [[ -z "${APPROVAL_ID}" || "${APPROVAL_ID}" == "null" ]]; then
  fail "missing approval_id for net.fetch"
fi

APPROVE="$(api_post "/v1/approvals/${APPROVAL_ID}/approve" '{"mode":"scoped_grant_only","ttl_seconds":120,"uses":2,"scope":{"tool":"net.fetch","domains":["mcp-server"],"methods":["GET"],"max_response_bytes":512}}')"
TOKEN_ID="$(echo "${APPROVE}" | jq -r '.token_id')"
if [[ -z "${TOKEN_ID}" || "${TOKEN_ID}" == "null" ]]; then
  fail "missing token_id on approve response"
fi

WAIT="$(mcp_call "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"approvals/wait\",\"params\":{\"approval_id\":\"${APPROVAL_ID}\",\"timeout_seconds\":30}}")"
WAIT_STATUS="$(echo "${WAIT}" | jq -r '.result.status')"
if [[ "${WAIT_STATUS}" != "approved" ]]; then
  fail "expected approvals/wait approved, got ${WAIT_STATUS}"
fi
WAIT_TOKEN="$(echo "${WAIT}" | jq -r '.result.token_id')"
if [[ "${WAIT_TOKEN}" != "${TOKEN_ID}" ]]; then
  fail "approvals/wait token_id mismatch"
fi

LIST1="$(mcp_call "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\",\"params\":{\"session_id\":\"${SESSION}\",\"agent_id\":\"${AGENT}\"}}")"
echo "${LIST1}" | jq -e '.result.tools[] | select(.name=="net.fetch")' >/dev/null || fail "net.fetch not listed after approval"
echo "${LIST1}" | jq -e '.result.tools[] | select(.name=="net.fetch") | .domains[] | select(.=="mcp-server")' >/dev/null || fail "net.fetch domains did not include mcp-server"
echo "${LIST1}" | jq -e '.result.tools[] | select(.name=="net.fetch") | .methods[] | select(.=="GET")' >/dev/null || fail "net.fetch methods did not include GET"
echo "${LIST1}" | jq -e '.result.tools[] | select(.name=="net.fetch") | .max_response_bytes == 512' >/dev/null || fail "net.fetch max_response_bytes mismatch"

ALLOWED_PATH="$(mcp_call "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"net.fetch\",\"arguments\":{\"url\":\"https://mcp-server:8081/mcp\",\"method\":\"GET\"},\"session_id\":\"${SESSION}\",\"agent_id\":\"${AGENT}\",\"token\":\"${TOKEN_ID}\"}}")"
ALLOW_CODE="$(echo "${ALLOWED_PATH}" | jq -r '.error.code')"
if [[ "${ALLOW_CODE}" != "-32002" ]]; then
  fail "expected upstream_error (-32002) on approved fetch execution path, got ${ALLOW_CODE}"
fi

SCOPE_BYPASS="$(mcp_call "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"net.fetch\",\"arguments\":{\"url\":\"https://example.com\",\"method\":\"GET\"},\"session_id\":\"${SESSION}\",\"agent_id\":\"${AGENT}\",\"token\":\"${TOKEN_ID}\"}}")"
BYPASS_STATUS="$(echo "${SCOPE_BYPASS}" | jq -r '.result.status')"
if [[ "${BYPASS_STATUS}" != "approval_required" ]]; then
  fail "expected scope-bypass attempt to require a fresh approval"
fi

METHOD_BYPASS="$(mcp_call "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"net.fetch\",\"arguments\":{\"url\":\"https://mcp-server:8081/mcp\",\"method\":\"POST\"},\"session_id\":\"${SESSION}\",\"agent_id\":\"${AGENT}\",\"token\":\"${TOKEN_ID}\"}}")"
METHOD_CODE="$(echo "${METHOD_BYPASS}" | jq -r '.error.code')"
METHOD_REASON="$(echo "${METHOD_BYPASS}" | jq -r '.error.data.reason')"
if [[ "${METHOD_CODE}" != "-32001" ]]; then
  fail "expected action_denied (-32001) for POST method, got ${METHOD_CODE}"
fi
if [[ "${METHOD_REASON}" != "net_fetch_method_not_allowed" ]]; then
  fail "expected net_fetch_method_not_allowed, got ${METHOD_REASON}"
fi

echo "OpenClaw net.fetch approval E2E passed."
