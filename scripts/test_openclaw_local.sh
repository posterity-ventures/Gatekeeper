#!/usr/bin/env bash
set -euo pipefail

if ! command -v openclaw >/dev/null 2>&1; then
  echo "openclaw CLI is required for this test." >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export GK_WORKSPACE="${GK_WORKSPACE:-$ROOT_DIR}"

MCP_URL="http://mcp-server:8081/mcp"

mcp_call() {
  docker compose exec -T gatekeeper-api wget -qO- -T 2 \
    --header="Content-Type: application/json" \
    --post-data "$1" \
    "$MCP_URL"
}

wait_for_mcp() {
  for _ in $(seq 1 30); do
    if mcp_call '{"jsonrpc":"2.0","id":0,"method":"tools/list","params":{"session_id":"health","agent_id":"health"}}' \
      >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "mcp-server did not become ready" >&2
  exit 1
}

docker compose -f docker-compose.yml -f docker-compose.workspace.yml down --remove-orphans >/dev/null 2>&1 || true
docker compose -f docker-compose.yml -f docker-compose.workspace.yml up -d --build

wait_for_mcp

cat <<EOF
Gatekeeper is ready.

Next steps (manual):
1) Ensure openclaw uses the local config:
   export OPENCLAW_CONFIG_PATH="${ROOT_DIR}/openclaw-config/local.json"

2) Run an agent task in OpenClaw that calls gk.shell.exec or gk.fs.write.
   Example prompt: "List files in the workspace using gk.shell.exec."

3) Approve any ASK decisions in Gatekeeper UI (http://localhost:3000).

EOF
