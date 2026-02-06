#!/usr/bin/env bash
set -euo pipefail

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required for this test." >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

API_URL="http://localhost:8080"

cleanup() {
  docker compose down --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

cleanup
GK_EGRESS_ALLOWED_DOMAINS="drift.example" docker compose up -d --build

api_call() {
  docker compose exec -T gatekeeper-api wget -qO- -T 3 \
    --header="Content-Type: application/json" \
    --post-data "$1" \
    "${API_URL}$2"
}

api_call_with_token() {
  docker compose exec -T gatekeeper-api wget -qO- -S -T 3 \
    --header="Content-Type: application/json" \
    --header="X-GK-Token: $2" \
    --post-data "$1" \
    "${API_URL}$3" 2>&1
}

for _ in $(seq 1 60); do
  if docker compose exec -T gatekeeper-api wget -qO- -T 2 "${API_URL}/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
docker compose exec -T gatekeeper-api wget -qO- -T 2 "${API_URL}/healthz" >/dev/null

ACTION='{"tool":"net.fetch","url":"https://example.com","method":"GET","session_id":"drift-session","agent_id":"drift-agent"}'

SUBMIT="$(api_call "${ACTION}" "/v1/actions/submit")"
APPROVAL_ID="$(echo "${SUBMIT}" | jq -r '.approval_id')"
if [[ -z "${APPROVAL_ID}" || "${APPROVAL_ID}" == "null" ]]; then
  echo "expected approval_id in submit response" >&2
  echo "${SUBMIT}" >&2
  exit 1
fi

APPROVE_PAYLOAD='{"mode":"scoped_grant_only","ttl_seconds":120,"uses":1,"scope":{"tool":"net.fetch","domains":["example.com"],"methods":["GET"]}}'
APPROVE_RESP="$(api_call "${APPROVE_PAYLOAD}" "/v1/approvals/${APPROVAL_ID}/approve")"
TOKEN_ID="$(echo "${APPROVE_RESP}" | jq -r '.token_id')"
if [[ -z "${TOKEN_ID}" || "${TOKEN_ID}" == "null" ]]; then
  echo "expected token_id in approve response" >&2
  echo "${APPROVE_RESP}" >&2
  exit 1
fi

set +e
EXECUTE="$(api_call_with_token "${ACTION}" "${TOKEN_ID}" "/v1/actions/submit")"
RC=$?
set -e
if [[ ${RC} -eq 0 ]]; then
  echo "expected submit with token to fail-closed during drift" >&2
  exit 1
fi
HTTP_CODE="$(echo "${EXECUTE}" | awk '/^  HTTP\//{code=$2} END{print code}')"

if [[ "${HTTP_CODE}" != "503" ]]; then
  echo "expected HTTP 503 on policy drift, got ${HTTP_CODE}" >&2
  echo "${EXECUTE}" >&2
  exit 1
fi

echo "egress drift fail-closed test complete."
